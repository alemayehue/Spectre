"""The learning loop: mining, proposal, and the gate that makes promotion falsifiable."""

from __future__ import annotations

import json

from spectre.loop.gate import run_eval
from spectre.loop.learn import Learner, Proposal
from spectre.models import Attempt, Finding, Outcome, Severity


def _finding(cwe, file="app.py", line=10, symbol="s", severity=Severity.high, **kw) -> Finding:
    base = {"id": f"f_{cwe}_{line}", "cwe": cwe, "title": f"{cwe} test", "severity": severity,
                "confidence": 0.9, "file": file, "line": line, "symbol_id": symbol, "checker": "taint",
                "evidence": "taint: request.args -> sink; controls: none; exposed: True",
                "reachable_from_entrypoint": True}
    base.update(kw)
    return Finding(**base)


def _attempt(cwe, technique, outcome, finding_id="f", sig=None, **kw) -> Attempt:
    base = {"id": f"a_{cwe}_{technique}_{outcome.value}", "exploit_id": "e",
                "signature": sig or f"sig_{cwe}_{technique}", "outcome": outcome,
                "cwe": cwe, "technique": technique, "finding_id": finding_id,
                "impact": f"{outcome.value} impact"}
    base.update(kw)
    return Attempt(**base)


# --- gate ------------------------------------------------------------------

def test_frozen_eval_passes_on_a_clean_harness(cfg):
    score = run_eval(cfg)
    assert score.recall >= 0.9, score.as_dict()
    assert score.false_positives <= 2, score.as_dict()
    assert score.passed, score.as_dict()


def test_eval_never_reads_a_warm_cache(cfg):
    """Scoring must measure the harness as configured, not a cached earlier verdict."""
    a, b = run_eval(cfg), run_eval(cfg)
    assert a.composite() == b.composite()


def test_red_coverage_is_scoped_to_what_was_actually_attempted(cfg):
    """Pointing the loop at a target that never exercised a required CWE must not read as
    a red-team failure - that reported FAIL for a run with nothing to attack."""
    baseline = run_eval(cfg)
    assert baseline.red_coverage == 1.0, "a blue-only eval should not be scored on red"

    # Red ran, but only against defended code: no required class was even attempted.
    scoped = run_eval(cfg, exploited_cwes=[], attempted_cwes=["CWE-862"])
    assert scoped.red_coverage == 1.0, scoped.as_dict()
    assert scoped.passed

    # Red attempted a required class and failed it - a real coverage failure.
    missed = run_eval(cfg, exploited_cwes=[], attempted_cwes=["CWE-78"])
    assert missed.red_coverage < 1.0
    assert not missed.passed

    # Red attempted a required class and proved it.
    proved = run_eval(cfg, exploited_cwes=["CWE-78"], attempted_cwes=["CWE-78"])
    assert proved.red_coverage == 1.0 and proved.passed


def test_inert_signatures_echoed_from_the_exploit_report_are_rejected(cfg, ledger, tmp_path):
    """Observed failure mode: a small model returns the judge's impact text as the
    'pattern'. It matches no source, moves no metric, and would otherwise be accepted as
    harmless while invalidating the checker cache on every round."""
    root = tmp_path / "proj"
    root.mkdir()
    (root / "app.py").write_text("from flask import redirect, request\n"
                                "def go():\n    return redirect(request.args.get('n'))\n")
    learner = Learner(cfg, ledger, root=root)
    baseline = run_eval(cfg)
    prop = Proposal(
        kind="blue_signature",
        payload={"id": "inert", "cwe": "CWE-601",
                 "pattern": "application redirected the user to an external host",
                 "title": "echoed prose", "severity": "high", "confidence": 0.9,
                 "scope": "line", "enabled": True, "proven_file": "app.py"},
        rationale="model echoed the impact text",
    )
    result = learner._try_promote(prop, baseline)
    assert not result.accepted
    assert "prose" in result.reason or "inert" in result.reason


def test_a_signature_that_does_not_fire_at_the_proven_site_is_rejected(
    cfg, ledger, tmp_path
):
    root = tmp_path / "proj"
    root.mkdir()
    (root / "app.py").write_text("import os\ndef h(q):\n    os.system('ls ' + q)\n")
    learner = Learner(cfg, ledger, root=root)
    prop = Proposal(
        kind="blue_signature",
        payload={"id": "misses", "cwe": "CWE-78", "pattern": r"subprocess\.Popen\s*\(",
                 "title": "wrong sink", "severity": "high", "confidence": 0.9,
                 "scope": "line", "enabled": True, "proven_file": "app.py"},
        rationale="plausible regex, wrong call",
    )
    result = learner._try_promote(prop, run_eval(cfg))
    assert not result.accepted and "inert" in result.reason


def test_a_signature_that_fires_at_the_proven_site_is_accepted(cfg, ledger, tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    (root / "app.py").write_text("import os\ndef h(q):\n    os.system('ls ' + q)\n")
    learner = Learner(cfg, ledger, root=root)
    prop = Proposal(
        kind="blue_signature",
        payload={"id": "fires", "cwe": "CWE-78", "pattern": r"os\.system\s*\(",
                 "title": "os.system sink", "severity": "high", "confidence": 0.8,
                 "scope": "line", "enabled": True, "proven_file": "app.py"},
        rationale="proven sink",
    )
    result = learner._try_promote(prop, run_eval(cfg))
    assert result.accepted, result.reason


def test_signature_ids_do_not_vary_with_python_hash_seed():
    """`hash()` is salted per process; ids derived from it would defeat dedup and stack
    duplicate signatures on every run."""
    from spectre.loop.learn import _stable_id

    assert _stable_id("os.system\\s*\\(") == _stable_id("os.system\\s*\\(")
    assert len(_stable_id("x")) == 8
    assert _stable_id("a") != _stable_id("b")


def test_composite_penalises_false_positives_more_than_misses(cfg):
    from spectre.loop.gate import EvalScore, FixtureScore

    clean = EvalScore(fixtures=[FixtureScore(name="x", expected=10, matched=9)])
    noisy = EvalScore(fixtures=[FixtureScore(name="x", expected=10, matched=10)])
    noisy.fixtures[0].false_positives = [{"symbol": "a", "cwe": "C", "problem": "p"}]
    assert noisy.composite() < clean.composite()


# --- mining ----------------------------------------------------------------

def test_mining_finds_a_blue_blind_spot(ledger, cfg):
    """Red proved something blue never surfaced - that is the lesson worth keeping."""
    learner = Learner(cfg, ledger)
    exploited = _attempt("CWE-78", "shell-metachar", Outcome.exploited, finding_id="ghost")
    ws = learner.mine([], [exploited])
    assert any(w.kind == "blue_blind_spot" and w.cwe == "CWE-78" for w in ws)


def test_mining_flags_underestimated_severity(ledger, cfg):
    learner = Learner(cfg, ledger)
    f = _finding("CWE-89", severity=Severity.low)
    a = _attempt("CWE-89", "tautology", Outcome.exploited, finding_id=f.id)
    ws = learner.mine([f], [a])
    assert any(w.kind == "blue_underestimate" for w in ws)


def test_mining_records_dead_end_and_winning_tactics(ledger, cfg):
    for i in range(3):
        ledger.record_attempt("r", _attempt("CWE-89", "stacked-queries", Outcome.failed,
                                            sig=f"s{i}"))
    for i in range(3):
        ledger.record_attempt("r", _attempt("CWE-78", "shell-metachar", Outcome.exploited,
                                            sig=f"w{i}"))
    ws = Learner(cfg, ledger).mine([], ledger.attempts())
    kinds = {(w.kind, w.cwe, w.technique) for w in ws}
    assert ("red_dead_end", "CWE-89", "stacked-queries") in kinds
    assert ("red_win", "CWE-78", "shell-metachar") in kinds


def test_mining_ignores_thin_evidence(ledger, cfg):
    """One failure is not a pattern; retiring a tactic on n=1 would be noise-chasing."""
    ledger.record_attempt("r", _attempt("CWE-89", "stacked-queries", Outcome.failed))
    ws = Learner(cfg, ledger).mine([], ledger.attempts())
    assert not any(w.kind == "red_dead_end" for w in ws)


# --- promotion -------------------------------------------------------------

def test_a_signature_that_creates_false_positives_is_rejected(cfg, ledger):
    """The gate is what stops the loop from 'improving' itself into noise."""
    learner = Learner(cfg, ledger)
    baseline = run_eval(cfg)
    from spectre.loop.learn import Proposal

    prop = Proposal(
        kind="blue_signature",
        payload={"id": "bad-rule", "cwe": "CWE-999", "pattern": r"\bdef\b",
                 "title": "Matches every function definition", "severity": "high",
                 "confidence": 0.9, "scope": "line", "enabled": True},
        rationale="deliberately over-broad",
    )
    result = learner._try_promote(prop, baseline)
    assert not result.accepted, result.reason
    # Rejected edits must be rolled back, not left behind.
    stored = cfg.signatures_path.read_text() if cfg.signatures_path.exists() else ""
    assert "bad-rule" not in stored


def test_a_narrow_signature_is_promoted_and_persisted(cfg, ledger):
    learner = Learner(cfg, ledger)
    baseline = run_eval(cfg)
    from spectre.loop.learn import Proposal

    prop = Proposal(
        kind="blue_signature",
        payload={"id": "narrow-rule", "cwe": "CWE-78",
                 "pattern": r"commands\.getoutput\s*\(",
                 "title": "Legacy commands.getoutput", "severity": "high",
                 "confidence": 0.8, "scope": "line", "enabled": True},
        rationale="proven sink, absent from both fixtures",
    )
    result = learner._try_promote(prop, baseline)
    assert result.accepted, result.reason
    stored = json.loads(cfg.signatures_path.read_text().strip().split("\n")[-1])
    assert stored["id"] == "narrow-rule"


def test_promotion_replaces_a_prior_version_of_the_same_signature(cfg, ledger):
    learner = Learner(cfg, ledger)
    cfg.signatures_path.parent.mkdir(parents=True, exist_ok=True)
    original = '{"id":"dup","pattern":"a","cwe":"CWE-1"}\n'
    cfg.signatures_path.write_text(original)
    undo = learner._append_signature({"id": "dup", "pattern": "b", "cwe": "CWE-2"})
    lines = [ln for ln in cfg.signatures_path.read_text().split("\n") if ln.strip()]
    assert len(lines) == 1, "signature was duplicated instead of replaced"
    assert '"pattern": "b"' in lines[0]
    undo()
    assert cfg.signatures_path.read_text() == original, "rollback did not restore the prior state"


def test_retiring_a_tactic_is_gated_on_ledger_evidence(cfg, ledger):
    """Tactic edits do not touch detection, so they must not be 'validated' by the
    fixture eval - that would imply a check that never ran."""
    learner = Learner(cfg, ledger)
    from spectre.loop.learn import Proposal

    prop = Proposal(kind="red_tactic",
                    payload={"cwe": "CWE-89", "technique": "stacked-queries",
                             "retired": True, "tries": 4, "win_rate": 0.0,
                             "note": "never worked on sqlite3"},
                    rationale="4 failures")
    result = learner._gate_tactic(prop)
    assert result.accepted, result.reason
    rec = json.loads(cfg.tactics_path.read_text().strip().split("\n")[-1])
    assert rec["retired"] is True


def test_a_technique_that_worked_cannot_be_retired(cfg, ledger):
    learner = Learner(cfg, ledger)
    from spectre.loop.learn import Proposal

    prop = Proposal(kind="red_tactic",
                    payload={"cwe": "CWE-78", "technique": "shell-metachar",
                             "retired": True, "tries": 5, "win_rate": 0.8},
                    rationale="bogus")
    assert not learner._gate_tactic(prop).accepted


def test_tactic_promotion_needs_a_minimum_sample(cfg, ledger):
    learner = Learner(cfg, ledger)
    from spectre.loop.learn import Proposal

    prop = Proposal(kind="red_tactic",
                    payload={"cwe": "CWE-78", "technique": "shell-metachar",
                             "retired": False, "tries": 1, "win_rate": 1.0},
                    rationale="n=1")
    result = learner._gate_tactic(prop)
    assert not result.accepted and "need" in result.reason


def test_low_win_rate_tactics_are_not_promoted(cfg, ledger):
    learner = Learner(cfg, ledger)
    from spectre.loop.learn import Proposal

    prop = Proposal(kind="red_tactic",
                    payload={"cwe": "CWE-89", "technique": "stacked-queries",
                             "retired": False, "tries": 6, "win_rate": 0.1},
                    rationale="mostly fails")
    assert not learner._gate_tactic(prop).accepted


def test_repeated_tactic_records_replace_rather_than_accumulate(cfg, ledger):
    """Restating the same fact every round would bury the audit trail."""
    learner = Learner(cfg, ledger)
    from spectre.loop.learn import Proposal

    for rate in (0.5, 0.75, 1.0):
        learner._gate_tactic(Proposal(
            kind="red_tactic",
            payload={"cwe": "CWE-78", "technique": "shell-metachar", "retired": False,
                     "promoted": True, "tries": 4, "win_rate": rate, "note": "n"},
            rationale="r",
        ))
    lines = [ln for ln in cfg.tactics_path.read_text().split("\n") if ln.strip()]
    assert len(lines) == 1, f"expected one record, got {len(lines)}"
    assert json.loads(lines[0])["win_rate"] == 1.0


def test_baseline_eval_is_skipped_when_only_tactics_change(cfg, ledger, monkeypatch):
    learner = Learner(cfg, ledger)
    calls = []
    monkeypatch.setattr(
        "spectre.loop.learn.run_eval",
        lambda *a, **k: calls.append(1) or run_eval(cfg),
    )
    for i in range(3):
        ledger.record_attempt("r", _attempt("CWE-78", "shell-metachar",
                                            Outcome.exploited, sig=f"t{i}"))
    learner.learn([], ledger.attempts())
    assert calls, "a final score is still expected"
    assert len(calls) == 1, (
        f"ran the fixture eval {len(calls)} times for tactic-only changes"
    )


def test_deterministic_signature_is_derived_from_the_proven_sink(cfg, ledger):
    learner = Learner(cfg, ledger)
    w = learner.mine(
        [], [_attempt("CWE-78", "shell-metachar", Outcome.exploited, finding_id="ghost")]
    )
    blind = next(x for x in w if x.kind == "blue_blind_spot")
    blind.evidence = ["taint: request.args -> subprocess.check_output; controls: none"]
    sig = Learner._deterministic_signature(blind)
    assert sig is not None and "check_output" in sig["pattern"]
    assert sig["cwe"] == "CWE-78"


def test_overly_generic_sinks_do_not_become_signatures(cfg, ledger):
    """`open(` as a learned regex would fire on half of any codebase."""
    from spectre.loop.learn import Learner as L
    from spectre.loop.learn import Weakness

    w = Weakness(kind="blue_blind_spot", cwe="CWE-22", technique="dotdot",
                 detail="d", evidence=["taint: x -> open"])
    assert L._deterministic_signature(w) is None


def test_playbooks_are_written_from_the_ledger(cfg, ledger):
    for i, outcome in enumerate([Outcome.exploited, Outcome.failed]):
        ledger.record_attempt("r", _attempt("CWE-78", "shell-metachar", outcome,
                                            sig=f"p{i}"))
    learner = Learner(cfg, ledger)
    report = learner.learn([], ledger.attempts(), dry_run=True)
    blue_path, red_path = learner.write_playbooks(report)
    assert blue_path.exists() and red_path.exists()
    red = red_path.read_text()
    assert "shell-metachar" in red
    assert "Win rates" in red


def test_learn_dry_run_promotes_nothing(cfg, ledger):
    ledger.record_attempt("r", _attempt("CWE-78", "shell-metachar", Outcome.exploited,
                                        finding_id="ghost"))
    learner = Learner(cfg, ledger)
    report = learner.learn([], ledger.attempts(), dry_run=True)
    assert report.results == []
    assert not cfg.signatures_path.exists()
    assert not cfg.tactics_path.exists()
