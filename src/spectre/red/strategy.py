"""Red team tactic selection, driven by what has actually worked before.

The ledger turns "which techniques work on which structures" into arithmetic. A technique
that repeatedly failed against authenticated, non-exposed helpers is deprioritised; one
that succeeded against exposed HTTP handlers is promoted. Signatures already proven are
skipped entirely, so the round's budget always goes somewhere new.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from ..config import Config
from ..graph.builder import CodeGraph
from ..graph.query import GraphQuery
from ..loop.ledger import Ledger
from ..models import Exploit, Finding
from .arsenal import Arsenal, Template, sql_context

# Weights are deliberately coarse. The point is a stable, explainable ordering - not a
# tuned model - and every contribution is recorded so a human can see why an attack ran.
W_SEVERITY = 2.0
W_CONFIDENCE = 3.0
W_EXPOSED = 5.0
W_NOVEL = 2.5
W_TECHNIQUE_PRIOR = 6.0
W_STRUCTURE_PRIOR = 4.0
PENALTY_REPEAT_FAILURE = 3.5
MAX_REPEATS = 4


@dataclass
class Candidate:
    finding: Finding
    template: Template
    signature: str
    score: float
    reasons: list[str] = field(default_factory=list)
    prior_tries: int = 0
    prior_best: str = ""


class RedStrategy:
    def __init__(self, ledger: Ledger, arsenal: Arsenal, cfg: Config):
        self.ledger = ledger
        self.arsenal = arsenal
        self.cfg = cfg
        self._tactics = ledger.tactic_stats()
        self._history = ledger.signature_history()
        self._retired = self._load_retired(cfg)

    @staticmethod
    def _load_retired(cfg: Config) -> set[tuple[str, str]]:
        """Techniques the learning loop retired after repeated failure.

        Read from knowledge/tactics.jsonl, not from the ledger, so retirement survives a
        ledger rotation and is auditable as an explicit decision.
        """
        path = cfg.tactics_path
        if not path.exists():
            return set()
        retired: set[tuple[str, str]] = set()
        promoted: set[tuple[str, str]] = set()
        for line in path.read_text(errors="replace").split("\n"):
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            key = (rec.get("cwe"), rec.get("technique"))
            if rec.get("retired"):
                retired.add(key)
            elif rec.get("promoted"):
                promoted.add(key)
                retired.discard(key)  # a later promotion overrides an earlier retirement
        return retired

    def is_retired(self, cwe: str, technique: str) -> bool:
        return (cwe, technique) in self._retired

    # ---- planning ----------------------------------------------------------
    def plan(
        self,
        findings: list[Finding],
        graph: CodeGraph,
        query: GraphQuery,
        *,
        limit: int | None = None,
        allow_repeats: bool = False,
    ) -> list[Candidate]:
        limit = limit or self.cfg.max_exploits_per_round
        slice_index = {s.id: s for s in graph.slices}
        out: list[Candidate] = []

        for f in findings:
            if f.status == "false_positive":
                continue
            if not self.arsenal.for_cwe(f.cwe):
                continue
            sl = slice_index.get(f.slice_id or "")
            sym = graph.symbols.get(f.symbol_id)
            features = query.structure_features(f.symbol_id, sl)
            func = self._func_name(sym, graph) if sym else ""
            # SQL payloads are context-sensitive; classifying the interpolation site from
            # the slice is free and avoids runs that fail on syntax rather than on a control.
            context = sql_context(sl, f) if f.cwe == "CWE-89" else ""

            for tpl in self.arsenal.for_cwe(f.cwe, context):
                if self.is_retired(f.cwe, tpl.technique) and not allow_repeats:
                    continue
                probe = Exploit(
                    id="", finding_id=f.id, cwe=f.cwe, technique=tpl.technique,
                    hypothesis="", code="",
                )
                sig = probe.signature()
                hist = self._history.get(sig)
                tries = int(hist["tries"]) if hist else 0
                best = str(hist["best"]) if hist else ""

                if best == "exploited" and not allow_repeats:
                    continue  # already proven; re-running proves nothing new
                if tries >= MAX_REPEATS and not allow_repeats:
                    continue

                score, reasons = self._score(f, tpl, features, tries, best)
                out.append(Candidate(
                    finding=f, template=tpl, signature=sig, score=round(score, 3),
                    reasons=reasons, prior_tries=tries, prior_best=best,
                ))
                # Stash what the engine needs so it does not recompute the graph query.
                out[-1].__dict__["_ctx"] = {
                    "slice": sl, "symbol": sym, "features": features, "func": func,
                }

        out.sort(key=lambda c: -c.score)
        # Spread the round across distinct findings rather than exhausting every technique
        # against one bug: coverage teaches the loop more than depth does.
        return self._round_robin(out, limit)

    @staticmethod
    def _round_robin(cands: list[Candidate], limit: int) -> list[Candidate]:
        picked: list[Candidate] = []
        by_finding: dict[str, list[Candidate]] = {}
        for c in cands:
            by_finding.setdefault(c.finding.id, []).append(c)
        queues = list(by_finding.values())
        while len(picked) < limit and any(queues):
            for q in list(queues):
                if not q:
                    queues.remove(q)
                    continue
                picked.append(q.pop(0))
                if len(picked) >= limit:
                    break
        return picked

    # ---- scoring -----------------------------------------------------------
    def _score(
        self, f: Finding, tpl: Template, features: dict[str, Any],
        tries: int, best: str,
    ) -> tuple[float, list[str]]:
        reasons: list[str] = []
        score = 0.0

        score += f.severity.rank * W_SEVERITY
        score += f.confidence * W_CONFIDENCE
        if f.reachable_from_entrypoint:
            score += W_EXPOSED
            reasons.append(f"exposed (+{W_EXPOSED})")

        if tries == 0:
            score += W_NOVEL
            reasons.append(f"untried technique (+{W_NOVEL})")
        else:
            pen = PENALTY_REPEAT_FAILURE * min(tries, 3)
            score -= pen
            reasons.append(f"{tries} prior tries, best={best or 'none'} (-{pen:.1f})")

        key = f"{f.cwe}|{tpl.technique}"
        # `scored` excludes attempts on classes the arsenal cannot weaponise; a prior
        # built on those would be measuring the harness's limits, not the technique's odds.
        prior = self._tactics.get(key)
        prior_n = prior.get("scored", prior["tries"]) if prior else 0
        if prior and prior_n >= 2:
            delta = (prior["win_rate"] - 0.2) * W_TECHNIQUE_PRIOR
            score += delta
            reasons.append(
                f"technique prior {prior['win_rate']:.0%} over {prior_n} scored "
                f"({delta:+.1f})"
            )

        # Structure-conditioned prior: did this technique work on code shaped like this?
        for feature in ("is_entrypoint", "reachable_from_entrypoint", "has_auth"):
            if feature not in features:
                continue
            skey = f"{key}|{feature}={features[feature]}"
            sp = self._tactics.get(skey)
            sp_n = sp.get("scored", sp["tries"]) if sp else 0
            if sp and sp_n >= 2:
                delta = (sp["win_rate"] - 0.2) * W_STRUCTURE_PRIOR
                score += delta
                reasons.append(
                    f"{feature}={features[feature]} prior {sp['win_rate']:.0%} "
                    f"over {sp_n} scored ({delta:+.1f})"
                )
                break  # one structure signal is enough; more just double-counts

        if features.get("has_auth") and f.cwe != "CWE-862":
            score -= 1.5
            reasons.append("handler is auth-gated (-1.5)")

        return max(0.0, score), reasons

    # ---- helpers -----------------------------------------------------------
    @staticmethod
    def _func_name(sym, graph: CodeGraph) -> str:
        """Dotted name relative to its module, so the harness can getattr it."""
        module = sym.file.replace("/", ".").removesuffix(".py")
        qual = sym.qualified
        if qual.startswith(module + "."):
            return qual[len(module) + 1:]
        return sym.name

    @staticmethod
    def context(cand: Candidate) -> dict[str, Any]:
        return cand.__dict__.get("_ctx", {})
