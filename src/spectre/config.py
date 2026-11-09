"""Configuration and hybrid model routing.

Routing is tiered so that the cheap majority of calls (triage, dedup, digesting) go to
a local Ollama model while the rare hard calls (exploit authoring, final judging) can go
to a paid API. Both tiers fall back to a deterministic/replay backend when no model is
reachable, so the harness always runs.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field

Tier = Literal["triage", "reason"]


class ModelRoute(BaseModel):
    backend: Literal["ollama", "openai", "replay", "none"] = "ollama"
    model: str = "qwen2.5-coder:3b"
    base_url: str = "http://127.0.0.1:11434"
    api_key_env: str = ""
    temperature: float = 0.2
    max_tokens: int = 1024
    timeout_s: float = 120.0


class SandboxConfig(BaseModel):
    enabled: bool = True
    image: str = "spectre-sandbox:latest"
    node_image: str = "spectre-sandbox-node:latest"
    network: bool = False  # never grant egress to exploit code
    memory_mb: int = 512
    cpus: float = 1.0
    timeout_s: int = 90
    pids_limit: int = 128


class Config(BaseModel):
    root: Path = Field(default_factory=lambda: Path.cwd())
    # Paths a scan is allowed to read. Empty = any path may be scanned (execution stays
    # sandboxed regardless); populate to lock the harness down.
    allowed_paths: list[str] = Field(default_factory=list)
    workdir: Path = Field(default_factory=lambda: Path(".spectre"))
    routes: dict[Tier, ModelRoute] = Field(
        default_factory=lambda: {"triage": ModelRoute(), "reason": ModelRoute()}
    )
    cache_llm: bool = True
    cache_graph: bool = True
    semgrep: bool = True
    osv: bool = True
    sandbox: SandboxConfig = Field(default_factory=SandboxConfig)
    max_slices_per_round: int = 40
    max_exploits_per_round: int = 12

    # ---- derived paths -------------------------------------------------------
    @property
    def cache_dir(self) -> Path:
        return self.workdir / "cache"

    @property
    def run_dir(self) -> Path:
        return self.workdir / "runs"

    @property
    def knowledge_dir(self) -> Path:
        return self.workdir / "knowledge"

    @property
    def db_path(self) -> Path:
        return self.cache_dir / "graph.db"

    @property
    def ledger_path(self) -> Path:
        return self.workdir / "ledger.jsonl"

    @property
    def tactics_path(self) -> Path:
        return self.knowledge_dir / "tactics.jsonl"

    @property
    def signatures_path(self) -> Path:
        return self.knowledge_dir / "signatures.jsonl"

    @property
    def blue_playbook(self) -> Path:
        return self.knowledge_dir / "blue_playbook.md"

    @property
    def red_playbook(self) -> Path:
        return self.knowledge_dir / "red_playbook.md"

    def ensure_dirs(self) -> None:
        for p in (self.cache_dir, self.run_dir, self.knowledge_dir):
            p.mkdir(parents=True, exist_ok=True)

    def route(self, tier: Tier) -> ModelRoute:
        return self.routes.get(tier, ModelRoute(backend="none"))

    # ---- loading -------------------------------------------------------------
    @classmethod
    def load(cls, path: str | Path | None = None) -> Config:
        candidates = (
            [Path(path)]
            if path
            else [Path("spectre.yaml"), Path(".spectre/config.yaml"), Path("config.yaml")]
        )
        for cand in candidates:
            if cand and cand.exists():
                raw = yaml.safe_load(cand.read_text()) or {}
                raw = _stringify_paths(raw)
                return cls.model_validate(raw)
        return cls()

    @classmethod
    def from_env(cls) -> Config:
        """Build config from SPECTRE_* env vars, overlaying spectre.yaml if present."""
        cfg = cls.load(os.environ.get("SPECTRE_CONFIG"))
        if v := os.environ.get("SPECTRE_TRIAGE_MODEL"):
            cfg.routes["triage"].model = v
        if v := os.environ.get("SPECTRE_REASON_MODEL"):
            cfg.routes["reason"].model = v
        if v := os.environ.get("SPECTRE_REASON_BACKEND"):
            cfg.routes["reason"].backend = v  # type: ignore[assignment]
        if v := os.environ.get("SPECTRE_REASON_BASE_URL"):
            cfg.routes["reason"].base_url = v
        if os.environ.get("SPECTRE_NO_SANDBOX") == "1":
            cfg.sandbox.enabled = False
        return cfg


def _stringify_paths(raw: dict) -> dict:
    for key in ("root", "workdir"):
        if key in raw:
            raw[key] = Path(raw[key])
    return raw


DEFAULT_CONFIG_YAML = """\
# Spectre configuration.
# Hybrid routing: a small local model pays for the cheap 90% of calls, and a paid
# API is used only for exploit authoring and final judging.

allowed_paths: []          # empty = any path scannable; execution is always sandboxed
workdir: .spectre
cache_llm: true
cache_graph: true
semgrep: true
osv: true

routes:
  triage:                  # classify, dedupe, digest -> local, cheap
    backend: ollama
    model: qwen2.5-coder:1.5b
    base_url: http://127.0.0.1:11434
    temperature: 0.0
    max_tokens: 512
  reason:                  # author exploits, judge ambiguous outcomes -> strongest model
    backend: ollama
    model: qwen2.5-coder:3b
    base_url: http://127.0.0.1:11434
    temperature: 0.4
    max_tokens: 2048
    # To route hard reasoning to a paid API instead:
    #   backend: openai
    #   model: <model-name>
    #   base_url: https://api.openai.com/v1
    #   api_key_env: OPENAI_API_KEY

sandbox:
  enabled: true
  image: spectre-sandbox:latest
  network: false           # exploit code never gets egress
  memory_mb: 512
  cpus: 1.0
  timeout_s: 90
  pids_limit: 128

max_slices_per_round: 40
max_exploits_per_round: 12
"""
