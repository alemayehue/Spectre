"""Deterministic checkers over the property graph.

None of these spend tokens. They convert graph facts into candidate findings and attach
the evidence the LLM triage step (or a human) will need later.
"""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import Any

from .. import taxonomy as tax
from .. import taxonomy_ts as tax_ts
from ..graph.builder import CodeGraph
from ..graph.query import GraphQuery
from ..models import EdgeKind, Finding, Severity, SymbolKind, TaintSlice, _uid

# Controls strong enough to dismiss an injection finding without asking a model.
# `allowlist-guard` belongs here for the injection classes: a membership test against a
# literal set with a reject path genuinely neutralises them, and it is the only possible
# control for SQL identifier interpolation, where parameterisation does not apply.
STRONG_CONTROLS = {
    "CWE-89": {"parameterized-query", "allowlist-guard"},
    "CWE-78": {"argv-list", "shell-false", "no-shell-true", "allowlist-guard"},
    "CWE-502": {"safe-loader", "integrity-checked"},
    "CWE-1336": {"sandboxed-env", "allowlist-guard"},
    "CWE-22": {"canonicalised-path", "is_relative_to", "basename", "allowlist-guard"},
    "CWE-918": {"host-allowlist", "allowlist-guard"},
    "CWE-601": {"host-allowlist", "scheme-or-host-checked", "allowlist-guard"},
    "CWE-95": {"allowlist-guard"},
}
# Controls that reduce confidence but do not prove safety on their own.
PARTIAL_CONTROLS = {
    "regex-validation", "length-validation", "prefix-check",
    "timeout", "output-encoded", "url-parsed", "escaped", "shlex-quote",
}

# The TypeScript builder emits its own control vocabulary (schema-validated, argv-array,
# path-confined, ...). Merge it in so the triage policy is one table rather than two that
# can drift - blue consults this module, not the per-language taxonomy.
for _cwe, _names in tax_ts.STRONG_CONTROLS.items():
    STRONG_CONTROLS.setdefault(_cwe, set()).update(_names)
PARTIAL_CONTROLS |= tax_ts.PARTIAL_CONTROLS

# Routes that are public by convention. Flagging /login as "missing authentication" is
# pure noise and trains reviewers to ignore the checker.
PUBLIC_ROUTE_NAMES = {
    "login", "logout", "signin", "signout", "signup", "register", "auth", "authenticate",
    "token", "refresh", "password_reset", "forgot_password", "reset_password",
    "health", "healthz", "live", "ready", "status", "ping_status", "metrics",
    "index", "home", "static", "favicon", "openid", "callback", "webhook",
}
# Next.js App Router files that render a page rather than serve an API. A public page is
# normal; only `route.ts` handlers are API endpoints where absent auth is a finding.
RENDERED_PAGE_FILES = {
    "page.tsx", "page.ts", "page.jsx", "page.js",
    "layout.tsx", "layout.ts", "template.tsx", "not-found.tsx", "error.tsx",
}
# Only these weakness classes make an unauthenticated route worth flagging on their own.
AUTH_SENSITIVE_CWES = {
    "CWE-89", "CWE-78", "CWE-95", "CWE-502", "CWE-22", "CWE-918", "CWE-1336", "CWE-798",
}

CRYPTO_CALLS = {
    "hashlib.md5": ("CWE-327", "Broken hash (MD5)", "high"),
    "hashlib.sha1": ("CWE-327", "Broken hash (SHA-1)", "medium"),
    "md5": ("CWE-327", "Broken hash (MD5)", "high"),
    "sha1": ("CWE-327", "Broken hash (SHA-1)", "medium"),
    "Crypto.Cipher.DES": ("CWE-327", "Weak cipher (DES)", "high"),
    "Crypto.Cipher.ARC4": ("CWE-327", "Weak cipher (RC4)", "high"),
    "random.random": ("CWE-338", "Insecure PRNG for a security value", "medium"),
    "random.randint": ("CWE-338", "Insecure PRNG for a security value", "medium"),
    "random.choice": ("CWE-338", "Insecure PRNG for a security value", "medium"),
    "random.randrange": ("CWE-338", "Insecure PRNG for a security value", "medium"),
    "jwt.decode": ("CWE-347", "JWT decoded - verify algorithm and signature", "medium"),
    # Node / TypeScript. `createHash:<alg>` is emitted by the TS builder, which bakes the
    # algorithm argument into the edge name - bare `createHash` is not a weakness.
    "createHash:md5": ("CWE-327", "Broken hash (MD5)", "high"),
    "createHash:sha1": ("CWE-327", "Broken hash (SHA-1)", "medium"),
    "createHash:md4": ("CWE-327", "Broken hash (MD4)", "high"),
    "createHash:ripemd160": ("CWE-327", "Broken hash (RIPEMD-160)", "medium"),
    "createCipher": ("CWE-327", "Deprecated cipher (createCipher)", "high"),
    "createDecipher": ("CWE-327", "Deprecated decipher (createDecipher)", "high"),
    "Math.random": ("CWE-338", "Insecure PRNG for a security value", "medium"),
}
# Words that indicate a weak-crypto call is being used for something security-bearing.
SECURITY_CONTEXT = re.compile(
    r"(?i)token|secret|session|password|passwd|salt|nonce|csrf|otp|api_?key|auth|sign|cert"
)


class Checker:
    id = "base"

    def run(self, graph: CodeGraph, query: GraphQuery, root: Path) -> list[Finding]:
        raise NotImplementedError


def _sev(name: str) -> Severity:
    try:
        return Severity(name)
    except ValueError:
        return Severity.medium


class TaintChecker(Checker):
    """Turns source->sink taint slices into findings, scored by exposure and controls."""

    id = "taint"

    def run(self, graph: CodeGraph, query: GraphQuery, root: Path) -> list[Finding]:
        exposed = query.exposed_symbols()
        out: list[Finding] = []
        for sl in graph.slices:
            sym = graph.symbols.get(sl.symbol_id)
            sink_meta = self._sink_meta(sl.sink)
            sev = _sev(sink_meta.get("sev", "high"))
            is_exposed = sl.symbol_id in exposed
            controls = set((sl.sanitizer or "").split(",")) - {""}
            strong = controls & STRONG_CONTROLS.get(sl.cwe, set())
            partial = controls & PARTIAL_CONTROLS

            confidence = 0.9
            if strong:
                confidence -= 0.6
            if partial and not strong:
                confidence -= 0.2 * min(2, len(partial))
            if not is_exposed:
                confidence -= 0.25
            if sym and sym.has_auth_decorator:
                confidence -= 0.1
            confidence = round(max(0.02, min(0.99, confidence)), 2)

            if sev.rank >= Severity.high.rank and is_exposed and not controls:
                sev = Severity.critical if sl.cwe in ("CWE-78", "CWE-95", "CWE-502") else sev

            evidence = (
                f"taint: {sl.source} -> {sl.sink}; "
                f"flow vars: {', '.join(sl.flow) or 'n/a'}; "
                f"controls: {', '.join(sorted(controls)) or 'none detected'}; "
                f"exposed: {is_exposed}"
            )
            out.append(Finding(
                id=_uid("find", sl.id, self.id),
                cwe=sl.cwe,
                title=sink_meta.get("title", f"{sl.cwe} via {sl.sink}"),
                severity=sev, confidence=confidence,
                file=sl.file, line=sl.sink_line, symbol_id=sl.symbol_id,
                checker=self.id, evidence=evidence, slice_id=sl.id,
                reachable_from_entrypoint=is_exposed,
            ))
        return out

    @staticmethod
    def _sink_meta(sink: str) -> dict[str, Any]:
        meta = tax.SINKS.get(sink)
        if meta:
            return meta
        tail = sink.rsplit(".", 1)[-1]
        for k, v in tax.SINKS.items():
            if k.rsplit(".", 1)[-1] == tail:
                return v
        return {}


class LiteralChecker(Checker):
    """Secrets, debug flags, insecure config - detected during parse."""

    id = "literal"

    def run(self, graph: CodeGraph, query: GraphQuery, root: Path) -> list[Finding]:
        out: list[Finding] = []
        seen: set[tuple[str, int, str]] = set()
        for lit in graph.literals:
            key = (lit["file"], lit["line"], lit["cwe"])
            if key in seen:
                continue
            seen.add(key)
            out.append(Finding(
                id=_uid("find", *key, self.id),
                cwe=lit["cwe"], title=lit["title"], severity=_sev(lit.get("sev", "medium")),
                confidence=0.85 if lit["cwe"] != "CWE-798" else 0.75,
                file=lit["file"], line=lit["line"], symbol_id=lit.get("symbol_id", ""),
                checker=self.id, evidence=lit.get("text", "")[:300],
            ))
        return out


def _public_route(sym) -> bool:
    """True for routes that are unauthenticated by design.

    Judged on the route path and the handler name, not just the name, so `/login` and
    `def login()` are both exempt while `/admin/login_audit` is not.
    """
    route = (sym.route or "").strip("/").lower()
    parts = [p for p in re.split(r"[/_\-]", route) if p and not p.startswith("<")]
    if parts and parts[0] in PUBLIC_ROUTE_NAMES:
        return True
    stem = sym.name.lower().removesuffix("_view").removesuffix("_handler")
    return stem in PUBLIC_ROUTE_NAMES


class MissingAuthChecker(Checker):
    """CWE-862: an HTTP entrypoint that mutates or reads data with no auth decorator.

    Deliberately narrow - only flags routes that reach a dangerous sink or a data store,
    which keeps the false-positive rate low enough to be actionable.
    """

    id = "missing-auth"

    def run(self, graph: CodeGraph, query: GraphQuery, root: Path) -> list[Finding]:
        sensitive: dict[str, TaintSlice] = {}
        for s in graph.slices:
            if s.cwe in AUTH_SENSITIVE_CWES:
                cur = sensitive.get(s.symbol_id)
                if cur is None or s.sink_line < cur.sink_line:
                    sensitive[s.symbol_id] = s
        # A thin route handler rarely holds the sink itself - it delegates to a library
        # module. Walk the callers transitively, or every App Router handler looks clean.
        reaches: set[str] = set(sensitive)
        for sid in list(sensitive):
            reaches |= query.blast_radius(sid)

        out: list[Finding] = []
        for sym in graph.entrypoints():
            if sym.entrypoint_kind != "http" or sym.has_auth_decorator:
                continue
            if _public_route(sym):
                continue
            if Path(sym.file).name in RENDERED_PAGE_FILES:
                continue  # a rendered page, not an API endpoint
            reaches_sensitive = sym.id in reaches
            body = self._symbol_text(root, sym) or ""
            mutates = bool(re.search(
                r"\b(DELETE\s+FROM|UPDATE\s+\w+\s+SET|INSERT\s+INTO|DROP\s+TABLE|"
                r"\.commit\(|os\.remove|os\.unlink|shutil\.rmtree|\.delete\s*\(|"
                r"\.destroy\s*\(|\bremove\s*\()\b", body, re.I,
            ))
            if not (reaches_sensitive or mutates):
                continue
            cwe_of_slice = sensitive[sym.id].cwe if sym.id in sensitive else ""
            out.append(Finding(
                id=_uid("find", sym.id, self.id),
                cwe="CWE-862",
                title=f"Unauthenticated route {sym.route or sym.name}",
                severity=Severity.high if mutates else Severity.medium,
                confidence=0.6 if mutates else 0.45,
                file=sym.file, line=sym.line_start, symbol_id=sym.id, checker=self.id,
                evidence=(
                    f"route={sym.route} auth_guards=none "
                    f"reaches_dangerous_sink={reaches_sensitive}({cwe_of_slice}) "
                    f"mutating={mutates}"
                ),
                reachable_from_entrypoint=True,
            ))
        return out

    @staticmethod
    def _symbol_text(root: Path, sym) -> str | None:
        try:
            lines = (root / sym.file).read_text(errors="replace").split("\n")
        except OSError:
            return None
        return "\n".join(lines[max(0, sym.line_start - 1): sym.line_end])


class CryptoChecker(Checker):
    """Weak crypto / insecure PRNG, only where the surrounding code is security-bearing."""

    id = "crypto"

    def run(self, graph: CodeGraph, query: GraphQuery, root: Path) -> list[Finding]:
        out: list[Finding] = []
        for e in graph.edges:
            if e.kind != EdgeKind.call:
                continue
            name = e.dst[6:] if e.dst.startswith("call::") else None
            if not name:
                continue
            meta = CRYPTO_CALLS.get(name) or CRYPTO_CALLS.get(name.rsplit(".", 1)[-1])
            if not meta:
                continue
            cwe, title, sev = meta
            owner = graph.symbols.get(e.src)
            if owner is None:
                continue
            context = f"{owner.name} {owner.signature} {owner.doc}".lower()
            security_bearing = bool(SECURITY_CONTEXT.search(context))
            # A weak hash or an insecure PRNG used for a cache key, a content id, or a
            # test fixture is not a vulnerability. Require security-bearing context for
            # both classes - flagging `hashlib.sha1` in an id generator is noise that
            # teaches reviewers to skip the report.
            if not security_bearing and cwe in ("CWE-338", "CWE-327"):
                continue
            out.append(Finding(
                id=_uid("find", e.src, name, e.line, self.id),
                cwe=cwe, title=title, severity=_sev(sev),
                confidence=0.7 if security_bearing else 0.35,
                file=e.file, line=e.line, symbol_id=e.src, checker=self.id,
                evidence=f"{name}() called in {owner.qualified}; context matched "
                         f"security terms: {security_bearing}",
            ))
        return self._dedupe(out)

    @staticmethod
    def _dedupe(findings: list[Finding]) -> list[Finding]:
        best: dict[str, Finding] = {}
        for f in findings:
            k = f"{f.file}:{f.symbol_id}:{f.cwe}"
            if k not in best or f.confidence > best[k].confidence:
                best[k] = f
        return list(best.values())


class DependencyChecker(Checker):
    """Known-vulnerable dependencies via the OSV REST API (no token cost, optional)."""

    id = "dependencies"

    MANIFESTS = ("requirements.txt", "pyproject.toml", "Pipfile", "setup.py", "poetry.lock")
    _REQ_RE = re.compile(r"^\s*([A-Za-z0-9_.\-\[\]]+)\s*(?:[=<>!~]=?|==)\s*([0-9][^\s;,]*)")

    def __init__(self, enabled: bool = True):
        self.enabled = enabled

    def run(self, graph: CodeGraph, query: GraphQuery, root: Path) -> list[Finding]:
        if not self.enabled:
            return []
        deps = self._collect(root)
        if not deps:
            return []
        try:
            import httpx
        except ImportError:
            return []
        out: list[Finding] = []
        try:
            with httpx.Client(timeout=20.0) as client:
                for name, version in deps[:80]:
                    try:
                        r = client.post(
                            "https://api.osv.dev/v1/query",
                            json={"package": {"name": name, "ecosystem": "PyPI"},
                                  "version": version},
                        )
                        if r.status_code != 200:
                            continue
                        for vuln in (r.json().get("vulns") or [])[:3]:
                            aliases = ",".join(vuln.get("aliases", [])[:3])
                            out.append(Finding(
                                id=_uid("find", name, version, vuln.get("id"), self.id),
                                cwe="CWE-1104",
                                title=f"{name}=={version}: {vuln.get('id')} {aliases}",
                                severity=self._cvss_sev(vuln), confidence=0.95,
                                file="requirements.txt", line=1, symbol_id="",
                                checker=self.id,
                                evidence=(vuln.get("summary") or "")[:300],
                            ))
                    except Exception:
                        continue
        except Exception:
            return []
        return out

    def _collect(self, root: Path) -> list[tuple[str, str]]:
        deps: list[tuple[str, str]] = []
        req = root / "requirements.txt"
        if req.exists():
            for line in req.read_text(errors="replace").split("\n"):
                if line.strip().startswith(("#", "-")):
                    continue
                if m := self._REQ_RE.match(line):
                    deps.append((re.sub(r"\[.*\]", "", m.group(1)), m.group(2)))
                elif re.match(r"^\s*[A-Za-z0-9_.\-]+\s*$", line):
                    deps.append((line.strip(), ""))
        pyproject = root / "pyproject.toml"
        if pyproject.exists():
            for m in re.finditer(
                r"['\"]([A-Za-z0-9_.\-]+)\s*(?:\[[^\]]*\])?\s*(?:[><=~!]+)?\s*([0-9][^'\"]*)?['\"]",
                pyproject.read_text(errors="replace"),
            ):
                if m.group(2):
                    deps.append((m.group(1), m.group(2).strip()))
        return [(n, v) for n, v in deps if n and not n.startswith("python")]

    @staticmethod
    def _cvss_sev(vuln: dict) -> Severity:
        for sev in vuln.get("severity", []):
            score_str = sev.get("score", "")
            m = re.search(r"/([0-9.]+)$", score_str)
            try:
                if (score := float(m.group(1) if m else 0)) >= 9:
                    return Severity.critical
                if score >= 7:
                    return Severity.high
                if score >= 4:
                    return Severity.medium
            except (ValueError, AttributeError):
                continue
        return Severity.medium


class SemgrepChecker(Checker):
    """Optional second opinion from Semgrep, mapped into the same finding model."""

    id = "semgrep"

    def __init__(self, enabled: bool = True, config: str = "p/security-audit"):
        self.enabled = enabled
        self.config = config

    @staticmethod
    def available() -> bool:
        try:
            r = subprocess.run(["semgrep", "--version"], capture_output=True, timeout=15)
            return r.returncode == 0
        except Exception:
            return False

    def run(self, graph: CodeGraph, query: GraphQuery, root: Path) -> list[Finding]:
        if not self.enabled or not self.available():
            return []
        cmd = [
            "semgrep", "scan", "--config", self.config, "--json", "--quiet",
            "--error", "--no-git-ignore", str(root),
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
        except Exception:
            return []
        try:
            data = json.loads(proc.stdout or "{}")
        except json.JSONDecodeError:
            return []
        out: list[Finding] = []
        for r in data.get("results", []) or []:
            meta = r.get("extra", {})
            rule = r.get("check_id", "unknown")
            cwe = self._extract_cwe(meta)
            sev = str(meta.get("severity", "WARNING")).lower()
            severity = {"error": "high", "warning": "medium", "info": "low"}.get(sev, "medium")
            path = r.get("path", "")
            try:
                rel = str(Path(path).resolve().relative_to(root.resolve()))
            except ValueError:
                rel = path
            out.append(Finding(
                id=_uid("find", rule, rel, r.get("start", {}).get("line"), self.id),
                cwe=cwe, title=rule.split(".")[-1].replace("-", " ").title(),
                severity=_sev(severity), confidence=0.6,
                file=rel, line=int(r.get("start", {}).get("line", 0) or 0),
                symbol_id=self._nearest_symbol(graph, rel, int(r.get("start", {}).get("line", 0) or 0)),
                checker=self.id,
                evidence=(meta.get("message") or "")[:300],
            ))
        return out

    @staticmethod
    def _extract_cwe(meta: dict) -> str:
        for c in meta.get("metadata", {}).get("cwe", []) or []:
            if m := re.search(r"CWE-\d+", str(c)):
                return m.group(0)
        raw = meta.get("metadata", {}).get("cwe")
        if isinstance(raw, str) and (m := re.search(r"CWE-\d+", raw)):
            return m.group(0)
        return "CWE-Other"

    @staticmethod
    def _nearest_symbol(graph: CodeGraph, rel: str, line: int) -> str:
        best, best_dist = "", 10**9
        for sid, sym in graph.symbols.items():
            if sym.file != rel or sym.kind == SymbolKind.module:
                continue
            if sym.line_start <= line <= sym.line_end:
                dist = line - sym.line_start
                if dist < best_dist:
                    best, best_dist = sid, dist
        return best


class LearnedChecker(Checker):
    """Detections the learning loop promoted into knowledge/signatures.jsonl.

    This is how blue actually gets stronger between rounds: a regex or graph predicate
    that explained a successful exploit becomes a permanent, token-free check.
    """

    id = "learned"

    def __init__(self, path: Path):
        self.path = path

    def _load(self) -> list[dict]:
        if not self.path.exists():
            return []
        out = []
        for line in self.path.read_text(errors="replace").split("\n"):
            line = line.strip()
            if not line:
                continue
            try:
                sig = json.loads(line)
            except json.JSONDecodeError:
                continue
            if sig.get("enabled", True):
                out.append(sig)
        return out

    def run(self, graph: CodeGraph, query: GraphQuery, root: Path) -> list[Finding]:
        out: list[Finding] = []
        for sig in self._load():
            pattern = sig.get("pattern")
            scope = sig.get("scope", "line")
            if not pattern:
                continue
            try:
                rx = re.compile(pattern, re.I if sig.get("ignore_case", True) else 0)
            except re.error:
                continue
            for rel in graph.files:
                try:
                    text = (root / rel).read_text(errors="replace")
                except OSError:
                    continue
                lines = text.split("\n")
                for i, line in enumerate(lines, 1):
                    haystack = line if scope == "line" else text
                    if not rx.search(haystack):
                        continue
                    if scope != "line":
                        break
                    out.append(Finding(
                        id=_uid("find", sig.get("id", "learned"), rel, i),
                        cwe=sig.get("cwe", "CWE-Other"),
                        title=sig.get("title", "Learned detection"),
                        severity=_sev(sig.get("severity", "medium")),
                        confidence=float(sig.get("confidence", 0.6)),
                        file=rel, line=i,
                        symbol_id=self._nearest_symbol(graph, rel, i),
                        checker=self.id,
                        evidence=f"learned:{sig.get('id')} :: {line.strip()[:200]} :: "
                                 f"{sig.get('rationale', '')[:120]}",
                    ))
        return out

    @staticmethod
    def _nearest_symbol(graph: CodeGraph, rel: str, line: int) -> str:
        return SemgrepChecker._nearest_symbol(graph, rel, line)


ALL_CHECKERS: list[type[Checker]] = [
    TaintChecker, LiteralChecker, MissingAuthChecker, CryptoChecker,
]


def _stable(obj: Any) -> Any:
    """Normalise into a form whose JSON is byte-identical across processes.

    Sets must be sorted: `json.dumps` cannot serialise them and falls back to `str(set)`,
    whose element order depends on PYTHONHASHSEED. Left unsorted, the taxonomy fingerprint
    changes on every process and the checker cache can never hit across runs - which
    silently defeats the whole point of caching.
    """
    if isinstance(obj, dict):
        return {str(k): _stable(v) for k, v in sorted(obj.items(), key=lambda kv: str(kv[0]))}
    if isinstance(obj, (set, frozenset)):
        return sorted(_stable(x) for x in obj)
    if isinstance(obj, (list, tuple)):
        return [_stable(x) for x in obj]
    return obj


def _taxonomy_fingerprint() -> str:
    """Hash of the detection knowledge itself.

    Checker results are cached against this, so editing the taxonomy or bumping the
    parser invalidates every cached finding instead of silently serving stale ones.
    """
    import hashlib

    h = hashlib.sha256()
    h.update(graph_parser_version().encode())
    for table in (tax.SOURCES, tax.SINKS, tax.SANITIZERS, tax.INSECURE_CONFIG,
                  tax.CWE_TECHNIQUES):
        h.update(json.dumps(_stable(table), sort_keys=True).encode())
    h.update(tax.SECRET_ASSIGN_RE.encode())
    return h.hexdigest()[:16]


def graph_parser_version() -> str:
    from ..cache import PARSER_VERSION

    return PARSER_VERSION


PARSER_FINGERPRINT = _taxonomy_fingerprint()
