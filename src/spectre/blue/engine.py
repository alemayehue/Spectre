"""Blue team orchestration and the token-spending triage policy.

The policy is the cost control. A finding only reaches a model when the deterministic
layer genuinely cannot decide it:

  * strong control present and no external reachability  -> auto-dismiss  (0 tokens)
  * exposed entrypoint, dangerous sink, no control        -> auto-confirm  (0 tokens)
  * everything else                                       -> LLM triage on the slice digest

On the reference fixtures this routes 100% of decisions deterministically; on real
codebases the ambiguous middle is where the budget goes.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..cache import Cache
from ..config import Config
from ..graph.builder import CodeGraph
from ..graph.query import GraphQuery
from ..llm.budget import Budget
from ..llm.client import Router
from ..models import Finding, Severity, TaintSlice
from . import checkers as C

TRIAGE_SYSTEM = """You are a senior application-security engineer triaging a static-analysis \
finding. You are shown a minimal taint slice, not the whole file, plus the structural \
exposure of the enclosing symbol.

Decide whether this is a real, exploitable weakness or a false positive. Be strict about \
false positives: a finding you confirm will be handed to an attacker agent that will try \
to exploit it, and confirming noise wastes everyone's budget.

Controls already detected mechanically are listed. Judge whether they actually neutralise \
THIS sink for THIS data flow - a length check does not stop SQL injection, and an \
allowlist only helps if the allowlisted set is genuinely safe.

Reply with JSON only:
{"verdict":"confirmed|false_positive|needs_review","severity":"info|low|medium|high|critical","confidence":0.0,"reason":"<=30 words"}"""

TRIAGE_PROMPT = """Finding: {title}
Weakness: {cwe}   Checker: {checker}   Location: {file}:{line}
Mechanically-detected controls: {controls}
Exposure: reachable_from_entrypoint={reachable}

{digest}

{playbook}
Verdict (JSON only):"""


@dataclass
class TriageDecision:
    finding_id: str
    verdict: str
    severity: Severity
    confidence: float
    reason: str
    source: str = "deterministic"  # deterministic | llm | playbook
    tokens: int = 0


@dataclass
class BlueReport:
    findings: list[Finding] = field(default_factory=list)
    dismissed: list[Finding] = field(default_factory=list)
    decisions: list[TriageDecision] = field(default_factory=list)
    triaged_by_llm: int = 0
    triaged_deterministically: int = 0
    budget: Budget = field(default_factory=Budget)
    graph_stats: dict[str, Any] = field(default_factory=dict)
    cache_stats: dict[str, Any] = field(default_factory=dict)

    @property
    def confirmed(self) -> list[Finding]:
        return [f for f in self.findings if f.status in ("open", "confirmed")]

    def summary(self) -> dict[str, Any]:
        by_sev: dict[str, int] = {}
        by_cwe: dict[str, int] = {}
        for f in self.confirmed:
            by_sev[f.severity.value] = by_sev.get(f.severity.value, 0) + 1
            by_cwe[f.cwe] = by_cwe.get(f.cwe, 0) + 1
        return {
            "confirmed": len(self.confirmed),
            "dismissed": len(self.dismissed),
            "by_severity": by_sev,
            "by_cwe": dict(sorted(by_cwe.items(), key=lambda kv: -kv[1])),
            "triaged_deterministically": self.triaged_deterministically,
            "triaged_by_llm": self.triaged_by_llm,
            "tokens_spent": self.budget.total_tokens,
            "graph": self.graph_stats,
            "cache": self.cache_stats,
        }


class BlueTeam:
    def __init__(
        self,
        cfg: Config,
        router: Router | None = None,
        cache: Cache | None = None,
        budget: Budget | None = None,
    ):
        self.cfg = cfg
        self.router = router
        self.cache = cache
        self.budget = budget or Budget()
        self._playbook = ""

    # ---- playbook ----------------------------------------------------------
    def load_playbook(self) -> str:
        if self._playbook:
            return self._playbook
        p = self.cfg.blue_playbook
        if p.exists():
            text = p.read_text(errors="replace").strip()
            # Cap it: an unbounded playbook would quietly undo all the token savings.
            self._playbook = text[:3000]
        return self._playbook

    def _learned_signatures(self) -> list[dict]:
        p = self.cfg.signatures_path
        if not p.exists():
            return []
        out = []
        for line in p.read_text(errors="replace").split("\n"):
            if line.strip():
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        return out

    # ---- run ---------------------------------------------------------------
    def analyse(
        self, graph: CodeGraph, root: Path, *, use_llm: bool = True
    ) -> BlueReport:
        query = GraphQuery(graph)
        report = BlueReport(graph_stats=graph.stats())

        checkers: list[C.Checker] = [
            C.TaintChecker(),
            C.LiteralChecker(),
            C.MissingAuthChecker(),
            C.CryptoChecker(),
            C.DependencyChecker(enabled=self.cfg.osv),
            C.SemgrepChecker(enabled=self.cfg.semgrep),
            C.LearnedChecker(self.cfg.signatures_path),
        ]

        raw: list[Finding] = []
        fingerprint = self._graph_fingerprint(graph)
        for chk in checkers:
            cached = None
            if self.cache:
                cached = self.cache.get_checker(chk.id, fingerprint)
            if cached is not None:
                raw.extend(Finding.model_validate(f) for f in cached)
                continue
            try:
                found = chk.run(graph, query, root)
            except Exception as exc:  # a broken optional checker must not kill the run
                found = []
                report.decisions.append(TriageDecision(
                    finding_id="", verdict="error", severity=Severity.info, confidence=0,
                    reason=f"{chk.id} failed: {type(exc).__name__}: {exc}"[:200],
                ))
            raw.extend(found)
            if self.cache:
                self.cache.put_checker(
                    chk.id, fingerprint, [f.model_dump(mode="json") for f in found]
                )

        merged = self._merge(raw)
        # Honour `# spectre-ignore` annotations across every checker, not just the ones
        # that happen to run during parsing.
        merged = [
            f for f in merged
            if not (f.line and graph.is_suppressed(f.file, f.line, f.cwe))
        ]
        slice_index = {s.id: s for s in graph.slices}

        for f in merged:
            sl = slice_index.get(f.slice_id or "")
            decision = self._decide(f, sl, query, use_llm=use_llm)
            report.decisions.append(decision)
            # Count where the decision came from before branching on the verdict, or a
            # model-driven dismissal is attributed to nobody and the cost report lies.
            if decision.source == "llm":
                report.triaged_by_llm += 1
            else:
                report.triaged_deterministically += 1
            if decision.verdict == "false_positive":
                f.status = "false_positive"
                f.confidence = min(f.confidence, decision.confidence)
                report.dismissed.append(f)
                continue
            # A model may raise severity but never lower it on a finding that is not being
            # dismissed. Small models are unreliable severity raters, and one that quietly
            # relabels a confirmed reachable injection as "low" is worse than no triage at
            # all - the deterministic sink taxonomy is the floor.
            if decision.severity.rank > f.severity.rank:
                f.severity = decision.severity
            if decision.confidence:
                f.confidence = max(f.confidence, decision.confidence)
            f.status = "confirmed" if decision.verdict == "confirmed" else "open"
            f.triage_model = decision.source
            report.findings.append(f)

        report.findings.sort(
            key=lambda f: (-f.severity.rank, -f.confidence, -int(f.reachable_from_entrypoint))
        )
        report.budget = self.budget
        if self.cache:
            report.cache_stats = self.cache.stats.as_dict()
        return report

    # ---- triage ------------------------------------------------------------
    def _decide(
        self, f: Finding, sl: TaintSlice | None, query: GraphQuery, *, use_llm: bool
    ) -> TriageDecision:
        controls = set((sl.sanitizer or "").split(",")) - {""} if sl else set()
        strong = controls & C.STRONG_CONTROLS.get(f.cwe, set())

        # 1. A recognised strong control actually neutralises the sink - reachability
        #    changes how bad it would have been, not whether the control works. Dismiss
        #    without spending a token; keep a slightly higher residual confidence when
        #    the sink is exposed so it still surfaces in a review list.
        if strong:
            return TriageDecision(
                f.id, "false_positive", Severity.info,
                0.2 if f.reachable_from_entrypoint else 0.05,
                f"neutralised by control(s): {', '.join(sorted(strong))}",
            )

        # 2. A literal finding is a fact about the source text - the line IS the evidence.
        #    Asking a model whether `SECRET_KEY = "changeme"` is a hardcoded secret buys
        #    nothing, so these never reach the triage tier.
        if f.checker == "literal":
            return TriageDecision(
                f.id, "confirmed", f.severity, f.confidence,
                "literal pattern present in source; no interpretation required",
            )

        # 3. Exposed, dangerous, undefended: confirm without spending a token. Severity
        #    does not gate this - an undefended reachable flow is confirmed either way,
        #    the rating only decides how loudly it is reported.
        if (
            f.reachable_from_entrypoint
            and not controls
            and f.checker == "taint"
        ):
            return TriageDecision(
                f.id, "confirmed", f.severity, 0.9,
                "externally reachable, dangerous sink, no control detected",
            )

        if not use_llm or not self._llm_ready():
            # Partial controls only: cannot decide mechanically, no model to ask.
            return TriageDecision(
                f.id, "needs_review", f.severity, f.confidence,
                f"ambiguous (controls: {', '.join(sorted(controls)) or 'none'}) "
                "and no model available",
            )

        # 3. Ambiguous -> ask the model, showing it only the digest.
        return self._llm_triage(f, sl, query)

    def _llm_ready(self) -> bool:
        return bool(self.router and self.router.available("triage"))

    def _llm_triage(
        self, f: Finding, sl: TaintSlice | None, query: GraphQuery
    ) -> TriageDecision:
        assert self.router is not None
        digest = query.digest(f.symbol_id, sl) if f.symbol_id else (
            f.evidence[:1200] if f.evidence else "(no context)"
        )
        playbook = self.load_playbook()
        pb = f"Blue playbook notes:\n{playbook}\n" if playbook else ""
        prompt = TRIAGE_PROMPT.format(
            title=f.title, cwe=f.cwe, checker=f.checker,
            file=f.file, line=f.line,
            controls=(sl.sanitizer if sl and sl.sanitizer else "none"),
            reachable=f.reachable_from_entrypoint, digest=digest, playbook=pb,
        )
        resp = self.router.complete(
            "triage", prompt, system=TRIAGE_SYSTEM, json_mode=True,
            stage="blue.triage", ref=f.id,
        )
        self.budget.add("blue.triage", "triage", resp.model,
                        resp.prompt_tokens, resp.completion_tokens, resp.cached)
        data = resp.json() if resp.text else None
        if not isinstance(data, dict):
            return TriageDecision(
                f.id, "needs_review", f.severity, f.confidence,
                f"model unusable ({resp.error or 'unparseable JSON'})", source="deterministic",
            )
        verdict = str(data.get("verdict", "needs_review")).lower()
        if verdict not in ("confirmed", "false_positive", "needs_review"):
            verdict = "needs_review"
        try:
            sev = Severity(str(data.get("severity", f.severity.value)).lower())
        except ValueError:
            sev = f.severity
        try:
            conf = float(data.get("confidence", f.confidence))
        except (TypeError, ValueError):
            conf = f.confidence
        return TriageDecision(
            f.id, verdict, sev, round(min(1.0, max(0.0, conf)), 2),
            str(data.get("reason", ""))[:200], source="llm", tokens=resp.tokens,
        )

    # ---- merging -----------------------------------------------------------
    @staticmethod
    def _merge(findings: list[Finding]) -> list[Finding]:
        """Collapse duplicates, keeping the highest-severity / highest-confidence view.

        Different checkers frequently report the same underlying bug; without this the
        red team would burn a round attacking the same sink three times.
        """
        best: dict[str, Finding] = {}
        for f in findings:
            key = f"{f.file}:{f.line}:{f.cwe}" if f.line else f"{f.file}:{f.symbol_id}:{f.cwe}"
            cur = best.get(key)
            if cur is None:
                best[key] = f
                continue
            if (f.severity.rank, f.confidence) > (cur.severity.rank, cur.confidence):
                merged_evidence = cur.evidence if cur.evidence in f.evidence else (
                    f"{f.evidence} | also: {cur.checker}: {cur.evidence}"
                )
                f.evidence = merged_evidence[:600]
                best[key] = f
            else:
                cur.evidence = f"{cur.evidence} | also: {f.checker}"[:600]
        # Same sink, same CWE, different lines in one symbol -> keep the most severe.
        by_symbol: dict[str, list[str]] = {}
        for key, f in best.items():
            if f.symbol_id and f.cwe in ("CWE-862",):
                by_symbol.setdefault(f"{f.symbol_id}:{f.cwe}", []).append(key)
        for keys in by_symbol.values():
            if len(keys) > 1:
                keep = max(keys, key=lambda k: (best[k].severity.rank, best[k].confidence))
                for k in keys:
                    if k != keep:
                        best.pop(k, None)
        return list(best.values())

    def _graph_fingerprint(self, graph: CodeGraph) -> str:
        """Cache key for checker results.

        Includes the learned-signature set, not just source hashes: otherwise a detection
        promoted by the learning loop would be masked by a cached checker result computed
        before it existed.
        """
        import hashlib

        h = hashlib.sha256()
        for path in sorted(graph.file_sha):
            h.update(f"{path}:{graph.file_sha[path]}".encode())
        for sig in self._learned_signatures():
            h.update(json.dumps(sig, sort_keys=True).encode())
        h.update(C.PARSER_FINGERPRINT.encode())
        return h.hexdigest()[:32]
