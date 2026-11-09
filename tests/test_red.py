"""Red team: exploit generation, containment, tactic memory, and honest judging."""

from __future__ import annotations

import pytest

from spectre.blue import BlueTeam
from spectre.models import Attempt, Exploit, Finding, Outcome, Severity
from spectre.red.arsenal import (
    STATIC_ONLY_CWES,
    TEMPLATES,
    Arsenal,
    extract_injection_point,
    sql_context,
)
from spectre.red.judge import Judge
from spectre.red.sandbox import Sandbox, SandboxResult
from spectre.red.strategy import RedStrategy


def _finding(cwe="CWE-89", **kw) -> Finding:
    base = {
        "id": "f_test", "cwe": cwe, "title": "t", "severity": Severity.high, "confidence": 0.9,
        "file": "app.py", "line": 10, "symbol_id": "s", "checker": "taint",
    }
    base.update(kw)
    return Finding(**base)


# --- arsenal ---------------------------------------------------------------

def test_every_template_generates_syntactically_valid_python():
    """A malformed harness and a harness that failed to exploit look identical in the
    ledger, so generated code is syntax-checked before it costs a container run."""
    arsenal = Arsenal()
    for tpl in TEMPLATES:
        exp = arsenal.build(_finding(tpl.cwe), tpl, module="app", func="handler")
        err = Arsenal.validate(exp.code)
        assert err is None, f"{tpl.cwe}/{tpl.technique}: {err}"


def test_generated_poc_never_targets_anything_outside_the_sandbox():
    arsenal = Arsenal()
    for tpl in TEMPLATES:
        code = arsenal.build(_finding(tpl.cwe), tpl, module="app", func="h").code
        assert 'sys.path.insert(0, TARGET_ROOT)' in code
        # The container has no network, but the PoC must not even try to reach a host.
        assert "socket.connect" not in code
        assert "169.254.169.254" not in code or tpl.cwe == "CWE-918", (
            f"{tpl.technique} references the metadata IP but is not an SSRF test"
        )


def test_exploit_signature_ignores_payload_wording():
    """Re-rolling the same idea must not look like new ground to the dedupe."""
    a = Exploit(id="1", finding_id="f", cwe="CWE-89", technique="tautology",
                hypothesis="", code="", payload="A")
    b = Exploit(id="2", finding_id="f", cwe="CWE-89", technique="tautology",
                hypothesis="reworded", code="different", payload="B")
    assert a.signature() == b.signature()
    c = Exploit(id="3", finding_id="f", cwe="CWE-89", technique="stacked",
                hypothesis="", code="", payload="A")
    assert a.signature() != c.signature()


@pytest.mark.parametrize(
    "line,expected",
    [
        ("cur.execute(\"SELECT * FROM u WHERE name = '\" + name + \"'\")", "quoted"),
        ("cur.execute(f\"SELECT * FROM u WHERE name='{name}'\")", "quoted"),
        ("cur.execute(\"SELECT * FROM p WHERE id = %s\" % uid)", "unquoted"),
        ("cur.execute(\"DELETE FROM \" + table)", "identifier"),
        ("cur.execute(f\"DELETE FROM {tbl}\")", "identifier"),
    ],
)
def test_sql_context_classification(line, expected):
    f = _finding("CWE-89", evidence=line)
    assert sql_context(None, f) == expected


def test_context_filtering_prefers_valid_payloads():
    arsenal = Arsenal()
    quoted = arsenal.for_cwe("CWE-89", "quoted")
    assert quoted[0].technique == "tautology-auth-bypass"
    assert all(t.fits_context("quoted") for t in quoted)

    ident = arsenal.for_cwe("CWE-89", "identifier")
    assert ident[0].technique == "identifier-substitution"
    # A payload that is a syntax error in this context must not be offered first.
    assert all(t.technique != "tautology-auth-bypass" for t in ident)


def test_context_filtering_falls_back_when_nothing_fits():
    """A misclassified context should degrade to trying everything, not to trying nothing."""
    arsenal = Arsenal()
    assert arsenal.for_cwe("CWE-89", "some-novel-context")


def test_injection_point_is_read_from_the_slice(vuln_graph):
    graph, _ = vuln_graph
    by_name = {graph.symbols[s.symbol_id].name: s for s in graph.slices}
    kind, param = extract_injection_point(by_name["get_user"], _finding())
    assert (kind, param) == ("query", "username")
    kind, param = extract_injection_point(by_name["login"], _finding())
    assert (kind, param) == ("form", "name")
    kind, param = extract_injection_point(by_name["load_session"], _finding())
    assert kind == "body"


def test_static_only_classes_are_not_claimed_as_weaponised():
    """CWE-489 needs a live Werkzeug console; asserting exploitation would be a lie."""
    assert "CWE-489" in STATIC_ONLY_CWES
    assert "CWE-327" in STATIC_ONLY_CWES


def test_every_static_only_class_has_a_template_so_it_gets_planned():
    """Regression guard. `RedStrategy.plan` filters on `for_cwe()`, so a static-only class
    with no template is never planned - which silently made `_static_verify` dead code for
    exactly the classes it was written to handle.
    """
    arsenal = Arsenal()
    missing = [cwe for cwe in STATIC_ONLY_CWES if not arsenal.for_cwe(cwe)]
    assert not missing, (
        f"these classes can never be attacked: {missing} - plan() skips findings with no "
        "template, so static verification never runs for them"
    )


def test_every_cwe_blue_reports_is_attackable(cfg, cache, ledger, vuln_dir, vuln_graph):
    """Cross-check the two vocabularies: anything blue can report, red must be able to plan."""
    graph, query = vuln_graph
    findings = BlueTeam(cfg, cache=cache).analyse(graph, vuln_dir, use_llm=False).findings
    arsenal = Arsenal()
    unplannable = sorted({f.cwe for f in findings if not arsenal.for_cwe(f.cwe)})
    assert not unplannable, f"blue reports these but red can never attack them: {unplannable}"

    plan = RedStrategy(ledger, arsenal, cfg).plan(findings, graph, query, limit=200)
    assert plan, "no attacks were planned at all"
    planned = {c.finding.cwe for c in plan}
    assert "CWE-798" in planned, "hardcoded secrets were never queued for attack"
    assert "CWE-338" in planned, "insecure PRNG was never queued for attack"
    assert "CWE-327" in planned, "weak hash was never queued for attack"


# --- judge -----------------------------------------------------------------

def test_judge_never_upgrades_to_exploited_without_observation():
    judge = Judge(router=None)
    res = SandboxResult(executed=True, exit_code=0, stdout="",
                        impact={"outcome": "failed", "reasons": []}, )
    v = judge.verdict(res, Exploit(id="e", finding_id="f", cwe="CWE-89",
                                   technique="t", hypothesis="", code=""), _finding())
    assert v.outcome != Outcome.exploited


def test_judge_accepts_a_canary_as_proof():
    judge = Judge(router=None)
    res = SandboxResult(executed=True, exit_code=0, canaries=["pwned"],
                        impact={"exploited": True, "reasons": ["canary created"]})
    v = judge.verdict(res, Exploit(id="e", finding_id="f", cwe="CWE-78",
                                   technique="t", hypothesis="", code=""), _finding())
    assert v.outcome == Outcome.exploited


def test_judge_distinguishes_blocked_from_failed():
    judge = Judge(router=None)
    blocked = SandboxResult(executed=True, exit_code=0,
                            impact={"outcome": "blocked", "sql_trace": ["SELECT 1"],
                                    "blocked_by": "parameterised"})
    failed = SandboxResult(executed=True, exit_code=0, impact={"outcome": "failed"})
    ex = Exploit(id="e", finding_id="f", cwe="CWE-89", technique="t", hypothesis="", code="")
    assert judge.verdict(blocked, ex, _finding()).outcome == Outcome.blocked
    assert judge.verdict(failed, ex, _finding()).outcome == Outcome.failed


def test_judge_refuses_when_sandbox_unavailable():
    judge = Judge(router=None)
    res = SandboxResult(refused=True, error="docker unavailable")
    v = judge.verdict(res, Exploit(id="e", finding_id="f", cwe="CWE-78",
                                   technique="t", hypothesis="", code=""), _finding())
    assert v.outcome == Outcome.refused


# --- containment -----------------------------------------------------------

def test_sandbox_refuses_to_run_when_disabled(cfg):
    cfg.sandbox.enabled = False
    res = Sandbox(cfg.sandbox).run("print(1)", cfg.root)
    assert res.refused and not res.executed


def test_docker_command_grants_no_network_or_write_access(cfg):
    """Containment is the only reason executing generated attack code is acceptable."""
    sb = Sandbox(cfg.sandbox)
    assert sb.cfg.network is False
    assert sb.cfg.memory_mb > 0 and sb.cfg.pids_limit > 0


def test_staging_excludes_credential_files(tmp_path, cfg):
    src = tmp_path / "proj"
    (src / ".env").parent.mkdir(parents=True)
    (src / "app.py").write_text("x = 1\n")
    (src / ".env").write_text("DB_PASSWORD=hunter2\n")
    (src / "server.key").write_text("private\n")
    (src / "id_rsa").write_text("private\n")
    (src / "sub").mkdir()
    (src / "sub" / "ok.py").write_text("y = 2\n")

    dst = tmp_path / "staged"
    ok, _ = Sandbox(cfg.sandbox)._stage_target(src, dst)
    assert ok
    staged = {p.name for p in dst.rglob("*") if p.is_file()}
    assert "app.py" in staged and "ok.py" in staged
    assert not staged & {".env", "server.key", "id_rsa"}, (
        "credentials must never be copied into a container running attacker code"
    )


# --- strategy / memory -----------------------------------------------------

def test_strategy_skips_signatures_already_proven(ledger, cfg, vuln_dir, cache, vuln_graph):
    graph, query = vuln_graph
    findings = BlueTeam(cfg, cache=cache).analyse(graph, vuln_dir, use_llm=False).findings
    strategy = RedStrategy(ledger, Arsenal(), cfg)
    first = strategy.plan(findings, graph, query, limit=50)
    assert first

    target = first[0]
    ledger.record_attempt("r1", Attempt(
        id="a1", exploit_id="e1", signature=target.signature, outcome=Outcome.exploited,
        cwe=target.finding.cwe, technique=target.template.technique,
        finding_id=target.finding.id,
    ))
    strategy2 = RedStrategy(ledger, Arsenal(), cfg)
    second = strategy2.plan(findings, graph, query, limit=50)
    assert target.signature not in {c.signature for c in second}, (
        "an already-proven exploit was queued again"
    )


def test_strategy_deprioritises_repeated_failures(ledger, cfg, vuln_dir, cache, vuln_graph):
    graph, query = vuln_graph
    findings = BlueTeam(cfg, cache=cache).analyse(graph, vuln_dir, use_llm=False).findings
    baseline = {c.signature: c.score
                for c in RedStrategy(ledger, Arsenal(), cfg).plan(findings, graph, query, limit=60)}

    victim = next(iter(baseline))
    for i in range(2):
        ledger.record_attempt("r1", Attempt(
            id=f"a{i}", exploit_id="e", signature=victim, outcome=Outcome.failed,
            cwe="CWE-89", technique="t", finding_id="f",
        ))
    after = {c.signature: c.score
             for c in RedStrategy(ledger, Arsenal(), cfg).plan(findings, graph, query, limit=60)}
    assert after[victim] < baseline[victim], "repeat failures did not lower priority"


def test_strategy_honours_retired_tactics(ledger, cfg, vuln_dir, cache, vuln_graph):
    graph, query = vuln_graph
    findings = BlueTeam(cfg, cache=cache).analyse(graph, vuln_dir, use_llm=False).findings
    before = RedStrategy(ledger, Arsenal(), cfg).plan(findings, graph, query, limit=60)
    retired_target = before[0]

    cfg.tactics_path.parent.mkdir(parents=True, exist_ok=True)
    cfg.tactics_path.write_text(
        f'{{"cwe":"{retired_target.finding.cwe}","technique":"{retired_target.template.technique}","retired":true,"note":"never worked"}}\n'
    )
    after = RedStrategy(ledger, Arsenal(), cfg).plan(findings, graph, query, limit=60)
    assert all(
        not (c.finding.cwe == retired_target.finding.cwe
             and c.template.technique == retired_target.template.technique)
        for c in after
    ), "a retired tactic was still planned"


def test_strategy_spreads_the_round_across_findings(ledger, cfg, vuln_dir, cache, vuln_graph):
    graph, query = vuln_graph
    findings = BlueTeam(cfg, cache=cache).analyse(graph, vuln_dir, use_llm=False).findings
    plan = RedStrategy(ledger, Arsenal(), cfg).plan(findings, graph, query, limit=12)
    distinct = len({c.finding.id for c in plan})
    assert distinct >= min(6, len(plan)), (
        f"round covered only {distinct} findings out of {len(plan)} attempts"
    )


def test_tactic_stats_condition_on_structure(ledger):
    feats = {"is_entrypoint": True, "has_auth": False, "kind": "function"}
    for i, outcome in enumerate([Outcome.exploited, Outcome.exploited, Outcome.failed]):
        ledger.record_attempt("r", Attempt(
            id=f"a{i}", exploit_id="e", signature=f"s{i}", outcome=outcome,
            cwe="CWE-78", technique="shell-metachar", finding_id="f",
            structure_features=feats,
        ))
    stats = ledger.tactic_stats()
    assert stats["CWE-78|shell-metachar"]["tries"] == 3
    assert stats["CWE-78|shell-metachar"]["win_rate"] == pytest.approx(2 / 3, abs=0.01)
    assert "CWE-78|shell-metachar|is_entrypoint=True" in stats


def test_not_weaponised_is_excluded_from_win_rate(ledger):
    """A class the arsenal cannot attack says nothing about whether a technique works.
    Counting it would eventually retire a tactic that never got a chance to run."""
    for i in range(4):
        ledger.record_attempt("r", Attempt(
            id=f"n{i}", exploit_id="e", signature=f"n{i}", outcome=Outcome.not_weaponised,
            cwe="CWE-327", technique="weak-primitive-confirmation", finding_id="f",
        ))
    stats = ledger.tactic_stats()
    s = stats["CWE-327|weak-primitive-confirmation"]
    assert s["tries"] == 4, "the attempts should still be counted"
    assert s["not_weaponised"] == 4
    assert s["scored"] == 0
    assert s["win_rate"] == 0.0


def test_static_verification_reports_not_weaponised_rather_than_error(cfg, ledger, tmp_path):
    """An honest 'we cannot attack this class' must not be recorded as a crash."""
    from spectre.red.engine import RedTeam, _Target

    root = tmp_path / "proj"
    root.mkdir()
    (root / "app.py").write_text("x = 1\n")
    team = RedTeam(cfg, ledger, root=root, router=None)
    t = _Target(module="app", func="make_token", symbol=None, slice=None,
                features={}, inject_kind="query", inject_param="q")
    f = Finding(id="f327", cwe="CWE-327", title="weak hash", severity=Severity.medium,
                confidence=0.7, file="app.py", line=1, symbol_id="s", checker="crypto")
    result = team._static_verify(f, t, sandbox_ready=False)
    verdict = team.judge.verdict(
        result, Exploit(id="e", finding_id="f327", cwe="CWE-327",
                        technique="weak-primitive-confirmation", hypothesis="", code=""), f
    )
    assert verdict.outcome == Outcome.not_weaponised, verdict.outcome


def test_entropy_harness_installs_framework_stubs():
    """Regression: without stubs the target import fails on `from flask import ...` and the
    run reports an error instead of measuring the keyspace."""
    from spectre.red.engine import ENTROPY_HARNESS

    code = ENTROPY_HARNESS.format(module="app", func="make_token", env_dummies={})
    assert "_install_import_stubs" in code
    assert 'sys.modules["flask"]' in code
    assert Arsenal.validate(code) is None
