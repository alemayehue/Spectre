"""Red team orchestration.

For each planned candidate the engine materialises an exploit, executes it in the sandbox,
adjudicates the observed impact, and writes the result to the ledger. When every stocked
technique for a finding fails or is blocked, the reason-tier model is asked once for a
bypass aimed at the specific control that held - that is the adversarial adaptation step,
and it is the only place the red team spends meaningful tokens.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..config import Config
from ..graph.builder import CodeGraph
from ..graph.query import GraphQuery
from ..llm.budget import Budget
from ..llm.client import Router
from ..loop.ledger import Ledger
from ..models import Attempt, Exploit, Finding, Outcome, Symbol, TaintSlice, _uid
from .arsenal import STATIC_ONLY_CWES, Arsenal, discover_env_vars, extract_injection_point
from .arsenal_ts import (
    STATIC_ONLY_CWES as TS_STATIC_ONLY_CWES,
)
from .arsenal_ts import (
    TSArsenal,
    TSContext,
    build_entropy_poc,
)
from .arsenal_ts import discover_env_vars as ts_discover_env_vars
from .arsenal_ts import module_path_for as ts_module_path_for
from .judge import Judge, Verdict
from .sandbox import Sandbox, SandboxResult
from .strategy import Candidate, RedStrategy

BYPASS_SYSTEM = """You are an offensive security engineer. A stock exploit against a known \
weakness was blocked by a specific defensive control. Propose ONE alternative payload that \
avoids that control while still reaching the same sink.

Rules:
- Output a single payload string. No explanation outside the JSON.
- The payload must work against the code shown, not against an imaginary version of it.
- If the control genuinely neutralises the weakness, say so instead of inventing a bypass.
- Never target hosts, paths, or services outside the code under test.

Reply with JSON only:
{"payload":"<string>","rationale":"<=25 words","control_is_sufficient":true|false}"""

BYPASS_PROMPT = """Weakness: {cwe}  Sink: {sink}
Control that held: {control}
Techniques already tried: {tried}

{digest}

Propose one alternative payload (JSON only):"""

# Demonstrates that a security value drawn from an insecure PRNG has too little entropy to
# resist enumeration: call the generator repeatedly and measure the realised keyspace.
ENTROPY_HARNESS = '''\
"""Spectre PoC: insecure-random token enumeration. Generated."""
import importlib, inspect, json, math, os, sys, types
from collections import Counter

TARGET_ROOT = "/target"
MODULE, FUNC = {module!r}, {func!r}
ENV = {env_dummies!r}
RESULT = {{"outcome": "failed", "exploited": False, "reasons": []}}

for _k, _v in ENV.items():
    os.environ.setdefault(_k, _v)
sys.path.insert(0, TARGET_ROOT)


def emit():
    print("SPECTRE_IMPACT:" + json.dumps(RESULT, default=str))


def _install_import_stubs():
    """Just enough framework surface for the module to import.

    Unlike the injection harness this one never serves attacker input - it only needs the
    target module to load so the token generator can be called. Without these stubs the
    import fails on `from flask import ...` and the run reports an error instead of a
    measurement.
    """
    class _Bag(dict):
        def get(self, k, default=None):
            return dict.get(self, k, default)

    class _Req:
        method = "GET"
        args = _Bag()
        form = _Bag()
        values = _Bag()
        cookies = _Bag()
        headers = _Bag()
        json = {{}}
        data = b""
        view_args = _Bag()

        def get_json(self, *a, **k):
            return self.json

    class _Resp:
        def __init__(self, body="", status=200):
            self.status_code = status
            self.body = body

        def get_data(self, *a, **k):
            return str(self.body)

    class _Abort(Exception):
        def __init__(self, code=400, *a, **k):
            super().__init__(str(code))
            self.code = code

    class _App:
        def __init__(self, *a, **k):
            self.config = {{}}
            self.secret_key = None
            self.debug = False
            self.extensions = {{}}

        def route(self, *a, **k):
            return lambda f: f

        def before_request(self, f):
            return f

        def after_request(self, f):
            return f

        def errorhandler(self, *a, **k):
            return lambda f: f

        def run(self, *a, **k):
            pass

        def register_blueprint(self, *a, **k):
            pass

        def test_client(self, *a, **k):
            return None

    class _BP:
        def __init__(self, *a, **k):
            pass

        def route(self, *a, **k):
            return lambda f: f

    if "flask" not in sys.modules:
        m = types.ModuleType("flask")
        m.Flask = _App
        m.Blueprint = _BP
        m.request = _Req()
        m.redirect = lambda loc, code=302, **k: _Resp("", code)
        m.jsonify = lambda *a, **k: _Resp(json.dumps(a[0] if len(a) == 1 else (a or k),
                                                     default=str))
        m.abort = _Abort
        m.send_file = lambda p, *a, **k: _Resp(str(p))
        m.send_from_directory = lambda d, p, **k: _Resp(os.path.join(str(d), str(p)))
        m.render_template = lambda t, **k: _Resp("")
        m.render_template_string = lambda t, **k: _Resp(str(t))
        m.Response = _Resp
        m.make_response = lambda b="", s=200: _Resp(b, s)
        m.url_for = lambda e, **k: "/" + str(e)
        m.escape = __import__("html").escape
        m.Markup = lambda s: s
        m.session = {{}}
        m.g = types.SimpleNamespace()
        m.flash = lambda *a, **k: None
        sys.modules["flask"] = m

    for name in ("requests", "httpx"):
        if name in sys.modules:
            continue
        mod = types.ModuleType(name)

        def _noop(*a, **k):
            return _Resp("stubbed")

        mod.get = mod.post = mod.put = mod.delete = mod.head = _noop
        mod.request = _noop
        mod.Session = lambda: types.SimpleNamespace(
            get=_noop, post=_noop, request=_noop, close=lambda: None, headers={{}}
        )
        mod.exceptions = types.SimpleNamespace(RequestException=Exception, HTTPError=Exception)
        sys.modules[name] = mod


try:
    _install_import_stubs()
    mod = importlib.import_module(MODULE)
except Exception as exc:
    RESULT.update(outcome="error", error="%s: %s" % (type(exc).__name__, exc))
    emit()
    raise SystemExit(0)

fn = getattr(mod, FUNC, None)
if fn is None:
    RESULT.update(outcome="error", error="generator %r not found" % FUNC)
    emit()
    raise SystemExit(0)

try:
    sig = inspect.signature(fn)
    positional = [p for p in sig.parameters.values()
                  if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)]
except Exception:
    positional = []

samples = []
try:
    for _i in range(400):
        samples.append(str(fn(1) if positional else fn()))
except Exception as exc:
    RESULT.update(outcome="error", error="%s: %s" % (type(exc).__name__, exc))
    emit()
    raise SystemExit(0)

counts = Counter(samples)
distinct = len(counts)
total = len(samples) or 1
entropy = math.log2(distinct) if distinct > 1 else 0.0
RESULT.update(samples=total, distinct=distinct, entropy_bits=round(entropy, 2),
              most_common=[(str(k), v) for k, v in counts.most_common(3)])
if distinct < 1000 or entropy < 40:
    RESULT.update(
        outcome="exploited", exploited=True,
        reasons=["generator produced only %d distinct values in %d calls (%.1f bits); "
                 "the token space is enumerable almost instantly" % (distinct, total, entropy)],
    )
else:
    RESULT["reasons"] = ["realised keyspace %d (%.1f bits)" % (distinct, entropy)]
emit()
'''


@dataclass
class RedReport:
    round: int = 0
    attempts: list[Attempt] = field(default_factory=list)
    exploits: list[Exploit] = field(default_factory=list)
    verdicts: dict[str, Verdict] = field(default_factory=dict)
    bypasses_requested: int = 0
    bypasses_succeeded: int = 0
    budget: Budget = field(default_factory=Budget)

    @property
    def exploited(self) -> list[Attempt]:
        return [a for a in self.attempts if a.outcome == Outcome.exploited]

    def summary(self) -> dict[str, Any]:
        outcomes: dict[str, int] = {}
        by_cwe: dict[str, dict[str, int]] = {}
        for a in self.attempts:
            outcomes[a.outcome.value] = outcomes.get(a.outcome.value, 0) + 1
            d = by_cwe.setdefault(a.cwe, {"tries": 0, "exploited": 0})
            d["tries"] += 1
            d["exploited"] += 1 if a.outcome == Outcome.exploited else 0
        return {
            "round": self.round,
            "attempts": len(self.attempts),
            "outcomes": outcomes,
            "exploited": len(self.exploited),
            "by_cwe": by_cwe,
            "bypasses_requested": self.bypasses_requested,
            "bypasses_succeeded": self.bypasses_succeeded,
            "tokens_spent": self.budget.total_tokens,
        }


@dataclass
class _Target:
    """Everything the engine needs to address one finding inside the container."""

    module: str
    func: str
    symbol: Symbol | None
    slice: TaintSlice | None
    features: dict[str, Any]
    inject_kind: str
    inject_param: str
    # TypeScript only: which positional parameter carries the taint, and how many the
    # function expects. The Node harness fills the rest with recording stubs.
    param_index: int = 0
    param_arity: int = 1


def _benign_payload(inject_kind: str) -> Any:
    """Well-formed, harmless input for the injection surface.

    Used by the missing-authorisation test, where the question is whether an
    unauthenticated caller gets through at all - not whether they can inject anything.
    """
    import pickle

    if inject_kind == "body":
        return pickle.dumps({"user": "alice", "id": 1})
    if inject_kind == "json":
        return {"user": "alice"}
    if inject_kind == "argv":
        return "--help"
    return "1"


# Small models frequently answer a request for a payload with a schema placeholder rather
# than an actual attack string. Running one costs a container start-up and records a
# misleading "failed" that the strategy then treats as evidence about the technique.
_PLACEHOLDER_RE = re.compile(
    r"""(?ix)^\s*(?:
          <[^>]{0,40}>            # <string>, <payload>, <insert here>
        | \{[^}]{0,40}\}          # {payload}
        | \[[^\]]{0,40}\]         # [payload]
        | (?:todo|tbd|n/?a|none|null|nil|example|placeholder|your[_-]?payload)\b.*
        | \.{3}                   # ...
        | x{2,}                   # xxxx
        | -{1,}
        )\s*$""",
)


def _is_placeholder_payload(payload: str) -> bool:
    """True when the 'payload' is a stand-in rather than something worth executing."""
    p = payload.strip()
    if len(p) < 2:
        return True
    if _PLACEHOLDER_RE.match(p):
        return True
    # A payload with no metacharacter, separator, or traversal element cannot alter the
    # behaviour of any sink in the arsenal.
    return not re.search(r"""['";`|&$<>\\/%{}\[\]()=*+\-\s]""", p)


class RedTeam:
    def __init__(
        self,
        cfg: Config,
        ledger: Ledger,
        *,
        root: Path,
        router: Router | None = None,
        budget: Budget | None = None,
        sandbox: Sandbox | None = None,
        language: str = "python",
    ):
        self.cfg = cfg
        self.ledger = ledger
        self.root = root
        self.router = router
        self.budget = budget or Budget()
        self.sandbox = sandbox or Sandbox(cfg.sandbox)
        self.judge = Judge(router=router, budget=self.budget)
        self.language = language
        self.is_node = language in ("typescript", "javascript", "ts", "js", "node")
        # Both arsenals expose `for_cwe` and share the `Template` type, so the strategy,
        # ledger, and learning loop work identically on either language.
        self.arsenal = TSArsenal() if self.is_node else Arsenal()
        self.strategy = RedStrategy(ledger, self.arsenal, cfg)
        self._sandbox_ready: bool | None = None
        self._env_dummies: dict[str, str] = {}

    # ---- main entry --------------------------------------------------------
    def attack(
        self,
        findings: list[Finding],
        graph: CodeGraph,
        *,
        round_no: int = 1,
        run_id: str = "",
        limit: int | None = None,
    ) -> RedReport:
        query = GraphQuery(graph)
        report = RedReport(round=round_no, budget=self.budget)
        candidates = self.strategy.plan(findings, graph, query, limit=limit)
        if not candidates:
            return report

        self._env_dummies = (ts_discover_env_vars(self.root) if self.is_node
                             else discover_env_vars(self.root))
        sandbox_ready = self._ensure_sandbox(run_id)
        finding_index = {f.id: f for f in findings}
        per_finding_tried: dict[str, list[str]] = {}

        for cand in candidates:
            target = self._resolve_target(cand, graph)
            if self.is_node:
                exploit = self.arsenal.build(
                    cand.finding, cand.template,
                    TSContext(module_path=target.module, func=target.func,
                              param_index=target.param_index, param_arity=target.param_arity),
                    hypothesis=cand.template.summary, author_model="arsenal",
                    structure_features=target.features,
                )
            else:
                exploit = self.arsenal.build(
                    cand.finding, cand.template, slice_=target.slice,
                    module=target.module, func=target.func,
                    inject_kind=target.inject_kind, inject_param=target.inject_param,
                    hypothesis=cand.template.summary, author_model="arsenal",
                    structure_features=target.features, env_dummies=self._env_dummies,
                    benign_payload=_benign_payload(target.inject_kind),
                )
            report.exploits.append(exploit)
            attempt, verdict = self._execute(
                exploit, cand.finding, target, sandbox_ready, round_no, run_id
            )
            report.attempts.append(attempt)
            report.verdicts[attempt.id] = verdict
            per_finding_tried.setdefault(cand.finding.id, []).append(cand.template.technique)

        self._attempt_bypasses(
            report, per_finding_tried, graph, query, finding_index, round_no, run_id
        )
        report.budget = self.budget
        return report

    # ---- resolution --------------------------------------------------------
    def _resolve_target(self, cand: Candidate, graph: CodeGraph) -> _Target:
        ctx = RedStrategy.context(cand)
        sym: Symbol | None = ctx.get("symbol") or graph.symbols.get(cand.finding.symbol_id)
        sl: TaintSlice | None = ctx.get("slice")
        finding = cand.finding
        if self.is_node:
            # The Node harness requires the file by absolute in-container path and calls
            # the exported function directly, injecting at the parameter position the
            # interprocedural join identified.
            rel = sym.file if sym is not None else finding.file
            func = sym.name if sym is not None else finding.symbol_id
            arity = sl.param_arity if (sl and sl.param_arity) else None
            return _Target(
                module=ts_module_path_for(rel), func=func, symbol=sym, slice=sl,
                features=ctx.get("features") or {}, inject_kind="argv", inject_param="",
                param_index=int(sl.param_index) if (sl and sl.param_index is not None) else 0,
                param_arity=int(arity) if arity else 1,
            )
        if sym is not None:
            module = sym.file.replace("/", ".").removesuffix(".py")
            func = RedStrategy._func_name(sym, graph)
        else:
            module = finding.file.replace("/", ".").removesuffix(".py")
            func = finding.symbol_id
        kind, param = extract_injection_point(sl, finding)
        return _Target(
            module=module, func=func, symbol=sym, slice=sl,
            features=ctx.get("features") or {}, inject_kind=kind, inject_param=param,
        )

    def _ensure_sandbox(self, run_id: str) -> bool:
        if self._sandbox_ready is not None:
            return self._sandbox_ready
        if not self.cfg.sandbox.enabled:
            self._sandbox_ready = False
            return False
        ok, msg = self.sandbox.ensure_image(self.language)
        self._sandbox_ready = ok
        self.ledger.record_event(run_id, "red.sandbox", msg, ok=ok)
        return ok

    # ---- execution ---------------------------------------------------------
    def _execute(
        self, exploit: Exploit, finding: Finding, target: _Target,
        sandbox_ready: bool, round_no: int, run_id: str,
        payload_override: str | None = None,
    ) -> tuple[Attempt, Verdict]:
        started = time.time()
        code = exploit.code
        if payload_override is not None:
            code = self._substitute_payload(code, payload_override)

        if finding.cwe in self._static_only_cwes():
            result = self._static_verify(finding, target, sandbox_ready)
        elif not sandbox_ready:
            result = SandboxResult(
                refused=True,
                error="sandbox unavailable; refusing to execute exploit outside containment",
            )
        else:
            result = self.sandbox.run(code, self.root, language=self.language)

        verdict = self.judge.verdict(result, exploit, finding)
        attempt = Attempt(
            id=_uid("att", exploit.id, round_no, payload_override or "", started),
            exploit_id=exploit.id, signature=exploit.signature(),
            outcome=verdict.outcome, impact=verdict.impact, evidence=verdict.evidence,
            sandbox_log=(result.stdout or result.stderr)[-1500:],
            exit_code=result.exit_code,
            duration_ms=result.duration_ms or int((time.time() - started) * 1000),
            round=round_no, cwe=exploit.cwe, technique=exploit.technique,
            finding_id=finding.id, file=finding.file,
            symbol=(target.symbol.qualified if target.symbol else finding.symbol_id),
            line=finding.line, severity=finding.severity.value, title=finding.title,
            # Record the payload that was actually sent, not the template's: a bypass
            # attempt overwrites it, and that variant is the interesting one.
            payload=(payload_override if payload_override is not None
                     else exploit.payload)[:600],
            structure_features=target.features,
        )
        self.ledger.record_attempt(run_id, attempt)
        return attempt, verdict

    def _static_only_cwes(self) -> set[str]:
        return TS_STATIC_ONLY_CWES if self.is_node else STATIC_ONLY_CWES

    def _static_verify(
        self, finding: Finding, target: _Target, sandbox_ready: bool
    ) -> SandboxResult:
        """CWE classes whose impact is proven by the source text itself, or by measuring
        the realised keyspace of a security value."""
        if finding.cwe == "CWE-338" and sandbox_ready and target.func:
            if self.is_node:
                code = build_entropy_poc(
                    TSContext(module_path=target.module, func=target.func,
                              param_index=0, param_arity=0)
                )
            else:
                code = ENTROPY_HARNESS.format(
                    module=target.module, func=target.func, env_dummies=self._env_dummies
                )
            return self.sandbox.run(code, self.root, language=self.language)
        if finding.cwe == "CWE-798" and (secret := self._extract_secret(finding)):
            return SandboxResult(
                executed=False, exit_code=0,
                impact={
                    "exploited": True, "outcome": "exploited",
                    "reasons": [
                        f"credential '{secret[0]}' recovered verbatim from source; anyone "
                        "with read access to the repository holds it"
                    ],
                },
            )
        return SandboxResult(
            executed=False, exit_code=0,
            impact={
                "exploited": False, "outcome": "not_weaponised", "not_weaponised": True,
                "reasons": [
                    "weakness confirmed statically; this class has no automated "
                    "weaponisation in the arsenal"
                ],
            },
        )

    @staticmethod
    def _extract_secret(finding: Finding) -> tuple[str, str] | None:
        evidence = finding.evidence or ""
        value = re.search(r"['\"]([A-Za-z0-9_\-./+=]{8,})['\"]", evidence)
        if not value:
            return None
        name = re.search(
            r"(?i)\b(\w*(?:key|secret|token|password|passwd|dsn|url)\w*)\b", evidence
        )
        return (name.group(1) if name else "secret", value.group(1))

    def _substitute_payload(self, code: str, payload: str) -> str:
        """Swap the payload literal in a generated PoC, in either language's syntax."""
        if self.is_node:
            from .arsenal_ts import _js_literal

            return re.sub(r"^const PAYLOAD = .*$",
                          f"const PAYLOAD = {_js_literal(payload)};",
                          code, count=1, flags=re.M)
        return re.sub(r"^PAYLOAD = .*$", f"PAYLOAD = {payload!r}", code, count=1, flags=re.M)

    # ---- adversarial adaptation -------------------------------------------
    def _attempt_bypasses(
        self, report: RedReport, per_finding_tried: dict[str, list[str]],
        graph: CodeGraph, query: GraphQuery, finding_index: dict[str, Finding],
        round_no: int, run_id: str,
    ) -> None:
        """One model-authored bypass per finding whose stocked techniques all failed."""
        if not (self.router and self.router.available("reason")):
            return
        if not self._ensure_sandbox(run_id):
            return

        by_finding: dict[str, list[Attempt]] = {}
        for a in report.attempts:
            by_finding.setdefault(a.finding_id, []).append(a)

        for fid, attempts in by_finding.items():
            if any(a.outcome == Outcome.exploited for a in attempts):
                continue
            base = next(
                (a for a in attempts if a.outcome in (Outcome.blocked, Outcome.failed)), None
            )
            if base is None:
                continue
            finding = finding_index.get(fid)
            if not finding or finding.cwe in self._static_only_cwes():
                continue
            exploit = next((e for e in report.exploits if e.id == base.exploit_id), None)
            if exploit is None:
                continue

            sl = query.slice_by_id(finding.slice_id or "")
            control = (sl.sanitizer if sl and sl.sanitizer else "unspecified")
            if base.outcome == Outcome.blocked and base.impact:
                control = f"{control}; observed: {base.impact[:160]}"

            prompt = BYPASS_PROMPT.format(
                cwe=finding.cwe, sink=(sl.sink if sl else finding.title),
                control=control, tried=", ".join(per_finding_tried.get(fid, [])) or "none",
                digest=query.digest(finding.symbol_id, sl),
            )
            resp = self.router.complete(
                "reason", prompt, system=BYPASS_SYSTEM, json_mode=True,
                stage="red.bypass", ref=fid,
            )
            self.budget.add("red.bypass", "reason", resp.model, resp.prompt_tokens,
                            resp.completion_tokens, resp.cached)
            report.bypasses_requested += 1
            data = resp.json() if resp.text else None
            if not isinstance(data, dict):
                continue
            if data.get("control_is_sufficient"):
                self.ledger.record_event(
                    run_id, "red.bypass",
                    f"model judged the control sufficient for {finding.cwe} at "
                    f"{finding.file}:{finding.line}: {str(data.get('rationale', ''))[:160]}",
                    finding_id=fid,
                )
                continue
            payload = data.get("payload")
            if not isinstance(payload, str) or not payload.strip():
                continue
            payload = payload.strip()[:600]
            if _is_placeholder_payload(payload):
                self.ledger.record_event(
                    run_id, "red.bypass",
                    f"model returned a placeholder rather than a payload "
                    f"({payload[:40]!r}) for {finding.cwe}; skipped",
                    finding_id=fid,
                )
                continue

            target = _Target(
                module=(graph.symbols[finding.symbol_id].file.replace("/", ".").removesuffix(".py")
                        if finding.symbol_id in graph.symbols else finding.file),
                func=(RedStrategy._func_name(graph.symbols[finding.symbol_id], graph)
                      if finding.symbol_id in graph.symbols else finding.symbol_id),
                symbol=graph.symbols.get(finding.symbol_id), slice=sl,
                features=exploit.structure_features,
                inject_kind=extract_injection_point(sl, finding)[0],
                inject_param=extract_injection_point(sl, finding)[1],
            )
            mutated = Exploit(
                id=_uid("exp", fid, "bypass", payload[:40]),
                finding_id=fid, cwe=exploit.cwe,
                technique=f"{exploit.technique}+bypass",
                hypothesis=str(data.get("rationale", ""))[:300],
                code=exploit.code, payload=payload, author_model=resp.model,
                structure_features=exploit.structure_features,
            )
            report.exploits.append(mutated)
            attempt, verdict = self._execute(
                mutated, finding, target, True, round_no, run_id, payload_override=payload
            )
            report.attempts.append(attempt)
            report.verdicts[attempt.id] = verdict
            if attempt.outcome == Outcome.exploited:
                report.bypasses_succeeded += 1
