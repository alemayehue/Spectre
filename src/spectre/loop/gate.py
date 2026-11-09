"""Frozen evaluation gate.

A self-improving harness that cannot be scored is unfalsifiable: every change looks like
progress to the thing making it. This module runs the blue team against fixtures whose
ground truth is committed to the repo, and reports recall, false positives, and the
severity calibration - so a proposed playbook edit is only promoted if it moves those
numbers in the right direction.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..blue import BlueTeam
from ..cache import Cache
from ..config import Config
from ..graph import builder_for
from ..models import Finding, Severity

FIXTURE_ROOT = Path(__file__).resolve().parents[3] / "evals" / "fixtures"


@dataclass
class FixtureScore:
    name: str
    expected: int = 0
    matched: int = 0
    missed: list[dict[str, str]] = field(default_factory=list)
    false_positives: list[dict[str, str]] = field(default_factory=list)
    max_acceptable_fp: int | None = None
    fp_ceiling_breached: bool = False
    total_findings: int = 0
    critical_or_high: int = 0

    @property
    def recall(self) -> float:
        return (self.matched / self.expected) if self.expected else 1.0

    @property
    def false_positive_count(self) -> int:
        return len(self.false_positives)

    def as_dict(self) -> dict[str, Any]:
        return {
            "fixture": self.name,
            "expected": self.expected,
            "matched": self.matched,
            "recall": round(self.recall, 4),
            "false_positives": self.false_positive_count,
            "max_acceptable_fp": self.max_acceptable_fp,
            "fp_ceiling_breached": self.fp_ceiling_breached,
            "missed": self.missed,
            "critical_or_high": self.critical_or_high,
        }


@dataclass
class EvalScore:
    fixtures: list[FixtureScore] = field(default_factory=list)
    must_exploit_cwes: list[str] = field(default_factory=list)
    exploited_cwes: list[str] = field(default_factory=list)
    attempted_cwes: list[str] = field(default_factory=list)
    tokens_spent: int = 0
    # Red coverage is only meaningful when the red team actually ran against the fixtures.
    # A blue-only eval - or a loop pointed at some other target - must not be marked FAIL
    # for lacking exploit results it never had the opportunity to produce.
    red_evaluated: bool = False

    @property
    def recall(self) -> float:
        exp = sum(f.expected for f in self.fixtures)
        got = sum(f.matched for f in self.fixtures)
        return (got / exp) if exp else 1.0

    @property
    def false_positives(self) -> int:
        return sum(f.false_positive_count for f in self.fixtures)

    @property
    def required_cwes(self) -> list[str]:
        """Required exploitations that red actually had a chance to attempt."""
        if not self.red_evaluated or not self.must_exploit_cwes:
            return []
        attempted = set(self.attempted_cwes)
        return [c for c in self.must_exploit_cwes if not attempted or c in attempted]

    @property
    def red_coverage(self) -> float:
        required = self.required_cwes
        if not required:
            return 1.0
        hit = sum(1 for c in required if c in self.exploited_cwes)
        return hit / len(required)

    @property
    def passed(self) -> bool:
        return (
            self.recall >= 0.9
            and self.false_positives <= 2
            and self.red_coverage >= 0.99
            and not any(f.fp_ceiling_breached for f in self.fixtures)
        )

    def composite(self) -> float:
        """Single scalar for comparing two harness revisions.

        Weighted so that a false positive costs more than a missed finding: noise is what
        makes a security tool get ignored, and an ignored tool finds nothing at all.
        """
        return round(
            self.recall * 0.5
            + self.red_coverage * 0.35
            + max(0.0, 0.15 - 0.08 * self.false_positives),
            4,
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "composite": self.composite(),
            "recall": round(self.recall, 4),
            "false_positives": self.false_positives,
            "red_coverage": round(self.red_coverage, 4),
            "must_exploit": self.must_exploit_cwes,
            "attempted": self.attempted_cwes,
            "exploited": self.exploited_cwes,
            "tokens_spent": self.tokens_spent,
            "fixtures": [f.as_dict() for f in self.fixtures],
        }


def _symbol_name(graph, symbol_id: str) -> str:
    sym = graph.symbols.get(symbol_id)
    return sym.name if sym else ""


def score_fixture(
    fixture_dir: Path, cfg: Config, cache: Cache, *, use_llm: bool = False
) -> tuple[FixtureScore, list[Finding], Any]:
    expected = json.loads((fixture_dir / "expected.json").read_text())
    root = fixture_dir.resolve()
    # Each fixture declares (or is detected for) its own language: the suite is mixed,
    # and scoring a TypeScript fixture with the Python parser would report a perfect
    # recall of zero findings against zero expectations.
    lang = expected.get("language")
    graph = builder_for(root, cache, language=lang).build()
    report = BlueTeam(cfg, cache=cache).analyse(graph, root, use_llm=use_llm)

    fs = FixtureScore(
        name=expected.get("name", fixture_dir.name),
        max_acceptable_fp=expected.get("max_acceptable_findings"),
    )
    findings = report.findings  # confirmed + needs_review; dismissed excluded

    matched_keys: set[tuple[str, str]] = set()
    for exp in expected.get("expected_findings", []):
        fs.expected += 1
        want = (exp["symbol"], exp["cwe"])
        hit = next(
            (f for f in findings
             if _symbol_name(graph, f.symbol_id) == want[0] and f.cwe == want[1]
             and (want[0], want[1]) not in matched_keys),
            None,
        )
        if hit:
            matched_keys.add(want)
            fs.matched += 1
            min_sev = exp.get("min_severity")
            if min_sev and hit.severity.rank < Severity(min_sev).rank:
                fs.missed.append({
                    "symbol": want[0], "cwe": want[1],
                    "problem": f"found but severity {hit.severity.value} < required {min_sev}",
                })
        else:
            fs.missed.append({"symbol": want[0], "cwe": want[1], "problem": "not detected"})

    # Anything flagged that ground truth does not list is a false positive.
    allowed = {(e["symbol"], e["cwe"]) for e in expected.get("expected_findings", [])}
    allowed_literals = {e["cwe"] for e in expected.get("expected_literals", [])}
    allowed_auth = set(expected.get("expected_missing_auth", []))
    must_not_flag = set(expected.get("must_not_flag", []))
    for f in findings:
        sym = _symbol_name(graph, f.symbol_id)
        # An explicit "this defended function must stay quiet" assertion is the strictest
        # false-positive test available: it names the exact control that should have been
        # recognised, so a miss points straight at the regression.
        if sym in must_not_flag:
            fs.false_positives.append({
                "symbol": sym, "cwe": f.cwe,
                "problem": f"flagged despite must_not_flag: {f.severity.value} "
                           f"{f.title[:40]} @L{f.line}",
            })
            if f.severity.rank >= Severity.high.rank:
                fs.critical_or_high += 1
            continue
        if (sym, f.cwe) in allowed:
            continue
        if f.checker == "literal" and f.cwe in allowed_literals:
            continue
        if f.cwe == "CWE-862" and sym in allowed_auth:
            continue
        if f.severity.rank >= Severity.medium.rank or f.confidence >= 0.5:
            fs.false_positives.append({
                "symbol": sym or f.file, "cwe": f.cwe,
                "problem": f"{f.severity.value}/{f.confidence:.2f} {f.title[:50]} @L{f.line}",
            })
        if f.severity.rank >= Severity.high.rank:
            fs.critical_or_high += 1

    if fs.max_acceptable_fp is not None:
        fs.fp_ceiling_breached = fs.critical_or_high > fs.max_acceptable_fp
    fs.total_findings = len(findings)
    return fs, findings, graph


def run_eval(
    cfg: Config | None = None,
    fixture_root: Path | None = None,
    *,
    use_llm: bool = False,
    exploited_cwes: list[str] | None = None,
    attempted_cwes: list[str] | None = None,
) -> EvalScore:
    cfg = cfg or Config(semgrep=False, osv=False)
    cfg.ensure_dirs()
    fixture_root = fixture_root or FIXTURE_ROOT
    cache = Cache(cfg.cache_dir / "eval.db", enabled=False)  # never let eval read a warm cache
    score = EvalScore(
        exploited_cwes=exploited_cwes or [],
        attempted_cwes=attempted_cwes or [],
        red_evaluated=exploited_cwes is not None,
    )

    must: set[str] = set()
    for fixture_dir in sorted(p for p in fixture_root.iterdir() if p.is_dir()):
        if not (fixture_dir / "expected.json").exists():
            continue
        try:
            fs, _, _ = score_fixture(fixture_dir, cfg, cache, use_llm=use_llm)
        except Exception as exc:
            fs = FixtureScore(name=fixture_dir.name, expected=1,
                              missed=[{"symbol": "-", "cwe": "-",
                                       "problem": f"harness error: {type(exc).__name__}: {exc}"}])
        score.fixtures.append(fs)
        exp = json.loads((fixture_dir / "expected.json").read_text())
        must.update(exp.get("red_must_exploit", []))
    score.must_exploit_cwes = sorted(must)
    cache.close()
    return score
