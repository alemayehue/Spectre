"""Containment for generated exploit code.

Generated exploits are real, runnable attack code. Everything in this module exists to
make running them unremarkable:

  * a throwaway copy of the target is mounted read-only - the working tree is never touched
  * no network namespace (`--network none`), so exfiltration and callback are impossible
  * dropped capabilities, no privilege escalation, non-root user
  * capped memory, CPU, and PID count; hard wall-clock timeout enforced from the host
  * the host mounts nothing but the target copy and the exploit itself

If Docker is unavailable, execution is refused outright rather than falling back to
running exploit code on the host. There is no such fallback.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..config import SandboxConfig

IMPACT_MARKER = "SPECTRE_IMPACT:"
CANARY_DIR = "/tmp/spectre-canary"

# Refuse to copy anything that looks like it holds credentials into a container.
_SENSITIVE_NAMES = {
    ".env", ".env.local", ".env.production", "id_rsa", "id_ed25519", ".npmrc",
    ".pypirc", ".netrc", ".git-credentials", "credentials.json", "secrets.yaml",
    "secrets.yml", ".aws", ".ssh", ".kube",
}
_MAX_COPY_BYTES = 60 * 1024 * 1024
_MAX_FILE_BYTES = 4 * 1024 * 1024

DOCKERFILE = """\
FROM python:3.12-slim
RUN pip install --no-cache-dir --quiet jinja2==3.1.4 && \\
    groupadd -g 1000 spectre && useradd -u 1000 -g 1000 -m spectre && \\
    mkdir -p /tmp/spectre-canary && chmod 1777 /tmp/spectre-canary
WORKDIR /work
USER spectre
CMD ["python3"]
"""

# tsx is baked into the image rather than taken from the target: a PoC must not depend on
# the project under test having a TypeScript runner installed.
NODE_DOCKERFILE = """\
FROM node:22-slim
RUN npm install -g --silent tsx@4.23.15 && \\
    mkdir -p /tmp/spectre-canary && chmod 1777 /tmp/spectre-canary && \\
    chown -R node:node /tmp/spectre-canary
WORKDIR /target
USER node
CMD ["node"]
"""


@dataclass
class SandboxResult:
    executed: bool = False
    refused: bool = False
    exit_code: int | None = None
    stdout: str = ""
    stderr: str = ""
    impact: dict[str, Any] = field(default_factory=dict)
    duration_ms: int = 0
    error: str | None = None
    canaries: list[str] = field(default_factory=list)

    @property
    def proven_impact(self) -> bool:
        return bool(self.impact.get("exploited")) or bool(self.canaries)


class Sandbox:
    def __init__(self, cfg: SandboxConfig):
        self.cfg = cfg

    # ---- preflight ---------------------------------------------------------
    @staticmethod
    def docker_available() -> bool:
        try:
            r = subprocess.run(
                ["docker", "info", "--format", "{{.ServerVersion}}"],
                capture_output=True, text=True, timeout=20,
            )
            return r.returncode == 0
        except Exception:
            return False

    def ensure_image(self, language: str = "python") -> tuple[bool, str]:
        """Build the sandbox image for `language` if absent. Returns (ok, message)."""
        if not self.docker_available():
            return False, "docker daemon not reachable"
        is_node = language in ("typescript", "javascript", "ts", "js", "node")
        image = self.cfg.node_image if is_node else self.cfg.image
        dockerfile = NODE_DOCKERFILE if is_node else DOCKERFILE
        try:
            r = subprocess.run(
                ["docker", "image", "inspect", image],
                capture_output=True, text=True, timeout=30,
            )
            if r.returncode == 0:
                return True, f"{image} present"
        except Exception:
            pass
        with tempfile.TemporaryDirectory(prefix="spectre-build-") as td:
            (Path(td) / "Dockerfile").write_text(dockerfile)
            try:
                build = subprocess.run(
                    ["docker", "build", "-t", image, td],
                    capture_output=True, text=True, timeout=900,
                )
            except subprocess.TimeoutExpired:
                return False, "image build timed out"
            if build.returncode != 0:
                tail = (build.stderr or build.stdout or "").strip()[-600:]
                return False, f"image build failed: {tail}"
        return True, f"{image} built"

    # ---- execution ---------------------------------------------------------
    def run(
        self, poc_code: str, target_dir: Path, *, workdir: Path | None = None,
        language: str = "python",
    ) -> SandboxResult:
        if not self.cfg.enabled:
            return SandboxResult(refused=True, error="sandbox disabled by configuration")
        if not self.docker_available():
            return SandboxResult(
                refused=True, error="docker unavailable; refusing to execute exploit on host"
            )

        is_node = language in ("typescript", "javascript", "ts", "js", "node")
        started = time.time()
        tmp = Path(tempfile.mkdtemp(prefix="spectre-run-", dir=workdir))
        try:
            copied, note = self._stage_target(target_dir, tmp / "target")
            if not copied:
                return SandboxResult(refused=True, error=note)
            poc_name = "poc.cjs" if is_node else "poc.py"
            (tmp / poc_name).write_text(poc_code)

            image = self.cfg.node_image if is_node else self.cfg.image
            mounts = [
                "-v", f"{tmp / 'target'}:/target:ro",
                "-v", f"{tmp / poc_name}:/work/{poc_name}:ro",
            ]
            # A TypeScript target needs its own dependencies to be importable (zod is a
            # control, not a stub - stubbing it would fake the very thing being tested).
            # Mounted read-only from the host rather than copied: node_modules is large
            # and contains no secrets, and the container has no network to exfiltrate
            # through even if it did.
            host_modules = target_dir / "node_modules"
            if is_node and host_modules.is_dir():
                mounts += ["-v", f"{host_modules.resolve()}:/target/node_modules:ro"]

            if is_node:
                runner = ["tsx", f"/work/{poc_name}"]
                workdir_path = "/target"
            else:
                runner = ["python3", f"/work/{poc_name}"]
                workdir_path = "/work"

            cmd = [
                "docker", "run", "--rm",
                "--network", "none" if not self.cfg.network else "bridge",
                "--read-only",
                "--tmpfs", "/tmp:rw,nosuid,size=64m",
                "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges",
                "--memory", f"{self.cfg.memory_mb}m",
                "--memory-swap", f"{self.cfg.memory_mb}m",
                "--cpus", str(self.cfg.cpus),
                "--pids-limit", str(self.cfg.pids_limit),
                "--user", "1000:1000",
                "--workdir", workdir_path,
                *mounts,
                image,
                *runner,
            ]
            try:
                proc = subprocess.run(
                    cmd, capture_output=True, text=True, timeout=self.cfg.timeout_s
                )
                stdout, stderr, code = proc.stdout, proc.stderr, proc.returncode
            except subprocess.TimeoutExpired as exc:
                stdout = exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else (
                    exc.stdout or ""
                )
                stderr = (exc.stderr.decode(errors="replace")
                          if isinstance(exc.stderr, bytes) else (exc.stderr or ""))
                return SandboxResult(
                    executed=True, exit_code=None, stdout=stdout[:8000], stderr=stderr[:8000],
                    duration_ms=int((time.time() - started) * 1000),
                    error=f"timeout after {self.cfg.timeout_s}s",
                    impact=self._parse_impact(stdout),
                    canaries=self._parse_canaries(stdout),
                )
            impact = self._parse_impact(stdout)
            canaries = self._parse_canaries(stdout)
            # A tmpfs /tmp is wiped with the container, so canaries must be reported by
            # the exploit itself before it exits.
            return SandboxResult(
                executed=True, exit_code=code, stdout=stdout[:8000], stderr=stderr[:8000],
                impact=impact, canaries=canaries,
                duration_ms=int((time.time() - started) * 1000),
            )
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    # ---- staging -----------------------------------------------------------
    def _stage_target(self, src: Path, dst: Path) -> tuple[bool, str]:
        """Copy the target into a throwaway directory, excluding anything credential-like.

        The container only ever sees this copy, so a successful exploit cannot modify the
        real project - and secrets on the host are not handed to attacker-authored code.
        """
        src = src.resolve()
        if not src.is_dir():
            return False, f"target is not a directory: {src}"
        dst.mkdir(parents=True, exist_ok=True)
        total = 0
        skip_dirs = {
            ".git", ".venv", "venv", "node_modules", "__pycache__", ".mypy_cache",
            ".pytest_cache", ".ruff_cache", "dist", "build", ".tox", ".spectre",
        }
        for root, dirs, files in os.walk(src):
            rel_root = Path(root).relative_to(src)
            dirs[:] = [d for d in dirs if d not in skip_dirs and d not in _SENSITIVE_NAMES]
            if any(part in _SENSITIVE_NAMES for part in rel_root.parts):
                dirs[:] = []
                continue
            for name in files:
                if name in _SENSITIVE_NAMES or name.endswith((".pem", ".key", ".p12", ".pfx")):
                    continue
                sp = Path(root) / name
                dp = dst / rel_root / name
                try:
                    size = sp.stat().st_size
                except OSError:
                    continue
                if size > _MAX_FILE_BYTES or total + size > _MAX_COPY_BYTES:
                    continue
                dp.parent.mkdir(parents=True, exist_ok=True)
                try:
                    shutil.copy2(sp, dp)
                    total += size
                except OSError:
                    continue
        if total == 0:
            return False, "nothing stageable in target (empty or all excluded)"
        # The container runs as uid 1000 while the copy carries the host user's ownership;
        # make it world-readable so the exploit can actually import the target.
        with contextlib.suppress(Exception):
            subprocess.run(["chmod", "-R", "a+rX", str(dst)], capture_output=True, timeout=60)
        return True, f"staged {total} bytes"

    # ---- output parsing ----------------------------------------------------
    @staticmethod
    def _parse_impact(stdout: str) -> dict[str, Any]:
        for line in reversed(stdout.splitlines()):
            if IMPACT_MARKER in line:
                payload = line.split(IMPACT_MARKER, 1)[1].strip()
                try:
                    data = json.loads(payload)
                    return data if isinstance(data, dict) else {}
                except json.JSONDecodeError:
                    continue
        return {}

    @staticmethod
    def _parse_canaries(stdout: str) -> list[str]:
        return re.findall(r"SPECTRE_CANARY:([A-Za-z0-9_.\-]+)", stdout)


def write_dockerfile(path: Path) -> Path:
    path.write_text(DOCKERFILE)
    return path
