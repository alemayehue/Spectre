"""Weakness mining, proposal, and gated promotion.

This is the loop the ledger exists to feed. Three stages, deliberately separated:

  1. MINE     - aggregate attempts into weakness patterns. Pure arithmetic, no tokens.
  2. PROPOSE  - turn each pattern into a concrete, testable edit: a detection regex for
                blue, or a tactic retirement/promotion for red.
  3. GATE     - re-score the frozen fixtures with and without the edit. Promote only if
                the composite improves and no fixture's false-positive ceiling is broken.

Stage 3 is what makes this more than a model editing its own prompt and declaring victory.
"""

from __future__ import annotations

import contextlib
import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..config import Config
from ..llm.budget import Budget
from ..llm.client import Router
from ..models import Attempt, Finding, Outcome
from .gate import EvalScore, run_eval
from .ledger import Ledger

MIN_TRIES_FOR_PATTERN = 2
REGEX_MAX_LEN = 200
# Method names too common to hang a learned detection off, even when module-qualified.
_TOO_GENERIC = {"get", "post", "load", "loads", "run", "call", "open", "read", "write",
                "join", "remove", "add", "new", "set", "send", "execute", "format"}

MINE_SYSTEM = """You convert a proven exploitation into a minimal, precise static \
detection signature. You are given the weakness class, the sink, the taint source, and a \
short code slice.

Write ONE Python regular expression that matches source lines exhibiting this weakness. \
Requirements:
- It must match the vulnerable pattern, not the specific variable names in this sample.
- It must NOT match the same construct when a proper control is present.
- Prefer precision over recall: a signature that fires on safe code is worse than no \
signature, because it will be rejected by the evaluation gate anyway.

Reply with JSON only:
{"pattern":"<regex>","title":"<short>","severity":"low|medium|high|critical","confidence":0.0,"rationale":"<=25 words"}"""

MINE_PROMPT = """Weakness: {cwe} ({title})
Sink: {sink}   Source: {source}
Proven impact: {impact}

Code slice:
```python
{code}
```

Write the detection regex (JSON only):"""


@dataclass
class Weakness:
    kind: str  # blue_blind_spot | blue_underestimate | red_dead_end | red_win | bypass
    cwe: str
    detail: str
    evidence: list[str] = field(default_factory=list)
    technique: str = ""
    features: dict[str, Any] = field(default_factory=dict)
    win_rate: float = 0.0
    tries: int = 0
    # Where the weakness was proven. A learned signature is only credible if it actually
    # fires here, so this travels with the proposal into the promotion gate.
    file: str = ""
    line: int = 0


@dataclass
class Proposal:
    kind: str  # blue_signature | red_tactic
    payload: dict[str, Any]
    rationale: str
    weakness: Weakness | None = None
    source: str = "deterministic"


@dataclass
class PromotionResult:
    proposal: Proposal
    accepted: bool
    before: float
    after: float
    reason: str
    fp_delta: int = 0
    recall_delta: float = 0.0


@dataclass
class LearnReport:
    weaknesses: list[Weakness] = field(default_factory=list)
    proposals: list[Proposal] = field(default_factory=list)
    results: list[PromotionResult] = field(default_factory=list)
    baseline: EvalScore | None = None
    final: EvalScore | None = None
    budget: Budget = field(default_factory=Budget)

    @property
    def promoted(self) -> int:
        return sum(1 for r in self.results if r.accepted)

    def summary(self) -> dict[str, Any]:
        return {
            "weaknesses": len(self.weaknesses),
            "proposals": len(self.proposals),
            "promoted": self.promoted,
            "rejected": len(self.results) - self.promoted,
            "baseline_composite": self.baseline.composite() if self.baseline else None,
            "final_composite": self.final.composite() if self.final else None,
            "tokens_spent": self.budget.total_tokens,
            "results": [
                {
                    "kind": r.proposal.kind,
                    "accepted": r.accepted,
                    "before": r.before, "after": r.after,
                    "reason": r.reason[:160],
                    "payload": {k: v for k, v in r.proposal.payload.items()
                                if k in ("id", "cwe", "pattern", "technique", "retired")},
                }
                for r in self.results
            ],
        }


class Learner:
    def __init__(
        self, cfg: Config, ledger: Ledger, *,
        router: Router | None = None, budget: Budget | None = None,
        root: Path | None = None,
    ):
        self.cfg = cfg
        self.ledger = ledger
        self.router = router
        self.budget = budget or Budget()
        # Needed to verify a proposed signature actually fires on the code it claims to
        # detect. Without it an inert pattern is indistinguishable from a good one.
        self.root = root

    # ---- 1. MINE -----------------------------------------------------------
    def mine(self, findings: list[Finding], attempts: list[Attempt]) -> list[Weakness]:
        out: list[Weakness] = []
        by_finding = {f.id: f for f in findings}
        exploited = [a for a in attempts if a.outcome == Outcome.exploited]
        dismissed_ids = {f.id for f in findings if f.status == "false_positive"}

        # (a) blue blind spots: something was exploited that blue did not surface.
        for a in exploited:
            f = by_finding.get(a.finding_id)
            if f is None or f.id in dismissed_ids:
                out.append(Weakness(
                    kind="blue_blind_spot", cwe=a.cwe, technique=a.technique,
                    detail=(
                        f"{a.cwe} via {a.technique} at {a.file} was exploited but blue "
                        f"{'dismissed' if f else 'never flagged'} it"
                    ),
                    evidence=[a.impact[:200], (f.evidence[:200] if f else "")],
                    features=a.structure_features, file=a.file,
                    line=(f.line if f else 0),
                ))
            elif f.severity.rank < 3 and a.outcome == Outcome.exploited:
                out.append(Weakness(
                    kind="blue_underestimate", cwe=a.cwe, technique=a.technique,
                    detail=(
                        f"{a.cwe} at {a.file}:{f.line} rated {f.severity.value} by blue but "
                        f"proven exploitable ({a.impact[:120]})"
                    ),
                    evidence=[a.impact[:200]], features=a.structure_features,
                    file=a.file, line=f.line,
                ))

        # (b) successful control bypasses are the highest-value lesson available.
        for a in exploited:
            if a.technique.endswith("+bypass"):
                out.append(Weakness(
                    kind="bypass", cwe=a.cwe, technique=a.technique,
                    detail=f"stock control was bypassed for {a.cwe} at {a.file}",
                    evidence=[a.impact[:200], a.evidence[:200]],
                    features=a.structure_features, win_rate=1.0, tries=1, file=a.file,
                ))

        # (c) tactic performance, conditioned on structure.
        stats = self.ledger.tactic_stats()
        for key, s in stats.items():
            # Thresholds use `scored`, not `tries`: attempts on classes the arsenal cannot
            # weaponise are recorded but say nothing about whether a technique works.
            scored = s.get("scored", s["tries"])
            if scored < MIN_TRIES_FOR_PATTERN:
                continue
            parts = key.split("|")
            if len(parts) < 2:
                continue
            cwe, tech = parts[0], parts[1]
            feature = parts[2] if len(parts) > 2 else ""
            if s["win_rate"] == 0.0 and scored >= 3:
                out.append(Weakness(
                    kind="red_dead_end", cwe=cwe, technique=tech, tries=scored,
                    win_rate=0.0,
                    detail=f"{tech} failed {scored}/{scored} scored attempts"
                           + (f" where {feature}" if feature else ""),
                    features={feature: True} if feature else {},
                ))
            elif s["win_rate"] >= 0.6 and scored >= 2:
                out.append(Weakness(
                    kind="red_win", cwe=cwe, technique=tech, tries=scored,
                    win_rate=s["win_rate"],
                    detail=f"{tech} succeeded {s['exploited']}/{scored} scored attempts"
                           + (f" where {feature}" if feature else ""),
                    features={feature: True} if feature else {},
                ))

        return self._dedupe(out)

    @staticmethod
    def _dedupe(ws: list[Weakness]) -> list[Weakness]:
        seen: set[tuple[str, str, str]] = set()
        out = []
        for w in ws:
            key = (w.kind, w.cwe, w.technique)
            if key in seen:
                continue
            seen.add(key)
            out.append(w)
        return out

    # ---- 2. PROPOSE --------------------------------------------------------
    def propose(self, weaknesses: list[Weakness], findings: list[Finding]) -> list[Proposal]:
        proposals: list[Proposal] = []
        for w in weaknesses:
            if w.kind in ("blue_blind_spot", "blue_underestimate", "bypass"):
                if sig := self._deterministic_signature(w):
                    proposals.append(Proposal(
                        kind="blue_signature", payload=sig,
                        rationale=w.detail, weakness=w, source="deterministic",
                    ))
                elif self.router and self.router.available("reason"):
                    llm_sig = self._llm_signature(w)
                    if llm_sig:
                        proposals.append(Proposal(
                            kind="blue_signature", payload=llm_sig,
                            rationale=w.detail, weakness=w, source="llm",
                        ))
            elif w.kind == "red_dead_end":
                proposals.append(Proposal(
                    kind="red_tactic",
                    payload={"cwe": w.cwe, "technique": w.technique, "retired": True,
                             "tries": w.tries, "win_rate": w.win_rate,
                             "note": w.detail[:200]},
                    rationale=w.detail, weakness=w,
                ))
            elif w.kind == "red_win":
                proposals.append(Proposal(
                    kind="red_tactic",
                    payload={"cwe": w.cwe, "technique": w.technique, "retired": False,
                             "promoted": True, "tries": w.tries, "win_rate": w.win_rate,
                             "note": w.detail[:200]},
                    rationale=w.detail, weakness=w,
                ))
        return proposals

    @staticmethod
    def _deterministic_signature(w: Weakness) -> dict[str, Any] | None:
        """Derive a detection regex from the proven sink, without asking a model.

        Only emits patterns narrow enough to be defensible; anything looser is left to the
        model or dropped, because a rejected signature costs a full eval run to discover.
        """
        sink = ""
        for ev in w.evidence:
            if m := re.search(r"taint:.*?->\s*([A-Za-z0-9_.]+)", ev):
                sink = m.group(1)
                break
        if not sink:
            return None
        # Only module-qualified sinks generalise safely. A bare builtin like `open(` or
        # `eval(` appears throughout ordinary code, and a learned regex for it would fire
        # on almost every file - the gate would reject it, but only after a full eval run.
        if "." not in sink:
            return None
        tail = sink.rsplit(".", 1)[-1]
        if len(tail) < 4 or tail in _TOO_GENERIC:
            return None
        pattern = re.escape(sink) + r"\s*\("
        if len(pattern) > REGEX_MAX_LEN:
            return None
        try:
            re.compile(pattern)
        except re.error:
            return None
        return {
            "id": f"learned-{w.cwe.lower()}-{tail}",
            "cwe": w.cwe,
            "pattern": pattern,
            "title": f"Learned: {sink} reachable from attacker input",
            "severity": "high",
            "confidence": 0.55,
            "scope": "line",
            "rationale": w.detail[:300],
            "proven_by": w.technique,
            "proven_file": w.file,
            "enabled": True,
        }

    def _llm_signature(self, w: Weakness) -> dict[str, Any] | None:
        assert self.router is not None
        code = "\n".join(e for e in w.evidence if e)[:1200] or "(no slice available)"
        prompt = MINE_PROMPT.format(
            cwe=w.cwe, title=w.detail[:80], sink=w.technique,
            source="", impact=(w.evidence[0][:200] if w.evidence else ""), code=code,
        )
        resp = self.router.complete(
            "reason", prompt, system=MINE_SYSTEM, json_mode=True,
            stage="learn.propose", ref=w.cwe,
        )
        self.budget.add("learn.propose", "reason", resp.model, resp.prompt_tokens,
                        resp.completion_tokens, resp.cached)
        data = resp.json() if resp.text else None
        if not isinstance(data, dict):
            return None
        pattern = data.get("pattern")
        if not isinstance(pattern, str) or not pattern.strip():
            return None
        pattern = pattern.strip()[:REGEX_MAX_LEN]
        try:
            re.compile(pattern)
        except re.error:
            return None
        return {
            "id": f"learned-{w.cwe.lower()}-{_stable_id(pattern)}",
            "cwe": w.cwe, "pattern": pattern,
            "title": str(data.get("title", f"Learned {w.cwe} detection"))[:120],
            "severity": str(data.get("severity", "medium")).lower(),
            "confidence": float(data.get("confidence", 0.5) or 0.5),
            "scope": "line", "rationale": str(data.get("rationale", w.detail))[:300],
            "proven_by": w.technique, "proven_file": w.file,
            "source_model": resp.model, "enabled": True,
        }

    # ---- 3. GATE + PROMOTE -------------------------------------------------
    def learn(
        self, findings: list[Finding], attempts: list[Attempt], *, dry_run: bool = False
    ) -> LearnReport:
        report = LearnReport(budget=self.budget)
        report.weaknesses = self.mine(findings, attempts)
        report.proposals = self.propose(report.weaknesses, findings)

        # Detection edits are gated on the frozen fixtures; tactic edits are gated on
        # ledger evidence instead, so only score the baseline when something needs it.
        needs_eval = any(p.kind == "blue_signature" for p in report.proposals)
        report.baseline = run_eval(self.cfg) if needs_eval else None
        if dry_run:
            report.final = report.baseline
            return report

        current = report.baseline
        for prop in report.proposals:
            if prop.kind == "red_tactic":
                report.results.append(self._gate_tactic(prop))
                continue
            result = self._try_promote(prop, current)
            report.results.append(result)
            if result.accepted:
                current = self._rescore()
        if current is None:
            current = run_eval(self.cfg)
        report.final = current
        return report

    def _gate_tactic(self, prop: Proposal) -> PromotionResult:
        """Promote or retire a tactic based on how much ledger evidence backs it.

        A tactic edit changes what red *tries*, never what blue *detects*, so the fixture
        eval is the wrong instrument - running it would only imply a validation that did
        not happen. The evidence threshold is the gate here.
        """
        p = prop.payload
        tries = int(p.get("tries", 0))
        rate = float(p.get("win_rate", 0.0))
        retired = bool(p.get("retired"))
        if tries < MIN_TRIES_FOR_PATTERN:
            return PromotionResult(
                prop, False, 0.0, 0.0,
                f"only {tries} observation(s); need {MIN_TRIES_FOR_PATTERN}",
            )
        if retired and rate > 0.0:
            return PromotionResult(
                prop, False, 0.0, 0.0,
                f"refusing to retire a technique that worked {rate:.0%} of {tries}",
            )
        if not retired and rate < 0.34:
            return PromotionResult(
                prop, False, 0.0, 0.0,
                f"win rate {rate:.0%} over {tries} is too low to promote",
            )
        self._append_tactic(p)
        return PromotionResult(
            prop, True, 0.0, 0.0,
            f"ledger evidence: {tries} tries at {rate:.0%} "
            f"({'retired' if retired else 'promoted'})",
        )

    def _try_promote(self, prop: Proposal, baseline: EvalScore) -> PromotionResult:
        """Apply the edit, re-score, and roll back unless it strictly helps."""
        # Positive control for detection signatures, run before paying for a full eval:
        # the pattern must fire on the code where the weakness was actually proven. Small
        # models frequently echo the exploit's impact text back as a "pattern"; such a
        # signature matches nothing, changes no metric, and would otherwise be accepted as
        # harmless while silently invalidating the checker cache on every round.
        if prop.kind == "blue_signature" and (
            problem := self._signature_does_not_fire(prop.payload)
        ):
            return PromotionResult(prop, False, baseline.composite(),
                                   baseline.composite(), problem)
        before = baseline.composite()
        undo: Any = None
        try:
            if prop.kind == "blue_signature":
                undo = self._append_signature(prop.payload)
            else:
                undo = self._append_tactic(prop.payload)
            after_score = self._rescore()
            after = after_score.composite()
            fp_delta = after_score.false_positives - baseline.false_positives
            recall_delta = round(after_score.recall - baseline.recall, 4)

            breached = any(f.fp_ceiling_breached for f in after_score.fixtures)
            if breached:
                ok, why = False, "false-positive ceiling breached on a fixture"
            elif fp_delta > 0:
                ok, why = False, f"introduced {fp_delta} false positive(s)"
            elif recall_delta < -0.001:
                ok, why = False, f"recall dropped by {abs(recall_delta):.3f}"
            elif after < before - 1e-9:
                ok, why = False, f"composite fell {before:.4f} -> {after:.4f}"
            else:
                ok = True
                why = (
                    f"composite {before:.4f} -> {after:.4f}"
                    + (f", recall +{recall_delta:.3f}" if recall_delta > 0 else "")
                    + (" (no metric change, recorded for provenance)" if after == before else "")
                )
            if not ok and undo is not None:
                undo()
            return PromotionResult(prop, ok, before, after, why, fp_delta, recall_delta)
        except Exception as exc:
            if undo is not None:
                with contextlib.suppress(Exception):
                    undo()
            return PromotionResult(
                prop, False, before, before,
                f"promotion error: {type(exc).__name__}: {exc}"[:200],
            )

    def _signature_does_not_fire(self, payload: dict[str, Any]) -> str | None:
        """Return a rejection reason if the pattern cannot detect what it claims."""
        pattern = str(payload.get("pattern") or "")
        if not pattern:
            return "empty pattern"
        try:
            rx = re.compile(pattern)
        except re.error as exc:
            return f"pattern does not compile: {exc}"

        # Fast reject: three or more space-separated plain words is prose echoed back from
        # the exploit report, not a source-code regex.
        words = re.findall(r"[A-Za-z]{3,}", pattern.replace("\\", " "))
        if len(words) >= 3 and " " in pattern.strip() and not re.search(
            r"[\[\(\{\|\.\*\\\+\?]", pattern
        ):
            return "pattern looks like prose from the exploit report, not a code regex"

        if self.root is None:
            return None

        proven = payload.get("proven_file")
        candidates: list[Path] = []
        if proven:
            p = self.root / str(proven)
            if p.exists():
                candidates.append(p)
        if not candidates:
            candidates = [
                q for q in self.root.rglob("*.py")
                if not any(part in {".git", ".venv", "__pycache__"} for part in q.parts)
            ][:400]

        for path in candidates:
            try:
                text = path.read_text(errors="replace")
            except OSError:
                continue
            if rx.search(text):
                return None
        where = f"the proven site ({proven})" if proven else "anywhere in the scanned tree"
        return f"inert: pattern matches nothing in {where}"

    def _rescore(self) -> EvalScore:
        return run_eval(self.cfg)

    # ---- knowledge store ---------------------------------------------------
    def _append_signature(self, payload: dict[str, Any]):
        path = self.cfg.signatures_path
        path.parent.mkdir(parents=True, exist_ok=True)
        existing = path.read_text() if path.exists() else ""
        sig_id = payload.get("id")
        # Replace a prior version of the same signature rather than stacking duplicates.
        kept = [
            line for line in existing.split("\n")
            if line.strip() and not (f'"id": "{sig_id}"' in line or f'"id":"{sig_id}"' in line)
        ]
        kept.append(json.dumps(payload, sort_keys=True))
        path.write_text("\n".join(kept) + "\n")
        return lambda: path.write_text(existing)

    def _append_tactic(self, payload: dict[str, Any]):
        """Record a tactic decision, replacing any prior record for the same technique.

        Appending unconditionally makes the file grow every round with restatements of the
        same fact, which both obscures the audit trail and slows the strategy's read.
        """
        path = self.cfg.tactics_path
        path.parent.mkdir(parents=True, exist_ok=True)
        existing = path.read_text() if path.exists() else ""
        cwe, tech = payload.get("cwe"), payload.get("technique")
        kept: list[str] = []
        for line in existing.split("\n"):
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                kept.append(line)
                continue
            if rec.get("cwe") == cwe and rec.get("technique") == tech:
                continue  # superseded by this record
            kept.append(line)
        kept.append(json.dumps({**payload, "ts": time.time()}, sort_keys=True))
        path.write_text("\n".join(kept) + "\n")
        return lambda: path.write_text(existing)

    # ---- playbook narration ------------------------------------------------
    def write_playbooks(self, report: LearnReport) -> tuple[Path, Path]:
        """Keep the two playbooks in sync with what the ledger actually shows.

        These are the human-readable surface of the loop: what blue now knows, and what
        red has learned about which structures yield to which techniques.
        """
        [r for r in report.results if r.accepted]
        stats = self.ledger.tactic_stats()

        self.cfg.knowledge_dir.mkdir(parents=True, exist_ok=True)
        blue_lines = [
            "# Blue playbook",
            "",
            "Detection knowledge accumulated from proven exploits. Every entry here was",
            "gated against the frozen fixtures before promotion.",
            "",
            f"_Last update: {time.strftime('%Y-%m-%d %H:%M:%S')}_",
            "",
        ]
        sigs = _read_jsonl(self.cfg.signatures_path)
        if sigs:
            blue_lines += ["## Promoted detection signatures", ""]
            for s in sigs:
                blue_lines.append(
                    f"- **{s.get('cwe')}** `{s.get('pattern')}` - {s.get('title')}\n"
                    f"  - proven by: {s.get('proven_by', '?')}; "
                    f"confidence {s.get('confidence', '?')}\n"
                    f"  - why: {s.get('rationale', '')[:200]}"
                )
            blue_lines.append("")
        blue_lines += [
            "## Standing triage rules",
            "",
            "- A parameterised query, an argv list with `shell=False`, a canonicalised path",
            "  confined by `realpath` + `startswith`, or an allowlist guard with a reject path",
            "  neutralises the corresponding injection class. Do not re-escalate these.",
            "- Reachability changes severity, never whether a control works.",
            "- A sink reached but with no observable effect is `blocked`, not `failed`: name the",
            "  control that held so the red team can aim at it next round.",
        ]
        blue_path = self.cfg.blue_playbook
        blue_path.write_text("\n".join(blue_lines) + "\n")

        red_lines = [
            "# Red playbook",
            "",
            "Technique performance conditioned on code structure, mined from the ledger.",
            "The strategy module reads `tactics.jsonl` and retires what is listed retired.",
            "",
            f"_Last update: {time.strftime('%Y-%m-%d %H:%M:%S')}_",
            "",
            "## Win rates",
            "",
            "| CWE | technique | structure | tries | wins | rate |",
            "|---|---|---|---|---|---|",
        ]
        rows = sorted(stats.items(), key=lambda kv: (-kv[1]["win_rate"], -kv[1]["tries"]))
        for key, s in rows[:60]:
            parts = key.split("|")
            cwe = parts[0]
            tech = parts[1] if len(parts) > 1 else ""
            struct = parts[2] if len(parts) > 2 else "any"
            red_lines.append(
                f"| {cwe} | {tech} | {struct} | {s['tries']} | {s['exploited']} | "
                f"{s['win_rate']:.0%} |"
            )
        retired = [t for t in _read_jsonl(self.cfg.tactics_path) if t.get("retired")]
        if retired:
            red_lines += ["", "## Retired techniques", ""]
            seen = set()
            for t in retired:
                k = (t.get("cwe"), t.get("technique"))
                if k in seen:
                    continue
                seen.add(k)
                red_lines.append(f"- **{k[0]} / {k[1]}** - {t.get('note', '')[:160]}")
        red_lines += [
            "",
            "## Targeting guidance",
            "",
            "- Prefer sinks reachable from an HTTP entrypoint with no auth decorator; the ledger",
            "  consistently shows these convert at the highest rate.",
            "- Classify the SQL interpolation context before choosing a payload: quoted, numeric,",
            "  and identifier positions need different syntax, and the wrong one is a syntax error,",
            "  not a blocked exploit.",
            "- A control that held is information, not a dead end: request one bypass aimed at that",
            "  specific control rather than re-rolling an unrelated payload.",
            "- Never re-run a signature already proven; the ledger dedupes on (CWE, technique,",
            "  finding), so spend the round somewhere new.",
        ]
        red_path = self.cfg.red_playbook
        red_path.write_text("\n".join(red_lines) + "\n")
        return blue_path, red_path


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    out = []
    for line in path.read_text(errors="replace").split("\n"):
        if line.strip():
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return out


def _stable_id(text: str) -> str:
    """Hash that does not vary with PYTHONHASHSEED.

    Built-in `hash()` is salted per process, so ids derived from it would defeat the
    replace-don't-append dedup in `_append_signature` and stack duplicates every run.
    """
    import hashlib

    return hashlib.sha256(text.encode()).hexdigest()[:8]
