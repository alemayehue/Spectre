"""End-to-end tests that execute real exploits in the container.

Skipped when Docker is unavailable: Spectre refuses to run attack code on the host, so
there is no fallback path to test.
"""

from __future__ import annotations

import pytest

from spectre.blue import BlueTeam
from spectre.models import Outcome
from spectre.red import RedTeam
from spectre.red.sandbox import Sandbox

# Evaluated at import: Spectre has no host-execution fallback, so without a daemon
# there is nothing to test rather than something to test differently.
_DOCKER = Sandbox.docker_available()
pytestmark = pytest.mark.skipif(not _DOCKER, reason="docker daemon unavailable")


@pytest.fixture(scope="module")
def sandbox_image():
    from spectre.config import Config

    ok, msg = Sandbox(Config().sandbox).ensure_image()
    if not ok:
        pytest.skip(f"sandbox image unavailable: {msg}")
    return ok


def _attack(cfg, ledger, root, cache, limit, cwe_filter=None):
    from spectre.graph import GraphBuilder

    graph = GraphBuilder(root, cache).build()
    findings = BlueTeam(cfg, cache=cache).analyse(graph, root, use_llm=False).findings
    if cwe_filter:
        findings = [f for f in findings if f.cwe in cwe_filter]
    team = RedTeam(cfg, ledger, root=root, router=None)
    return team.attack(findings, graph, round_no=1, run_id="test", limit=limit)


@pytest.mark.usefixtures("sandbox_image")
def test_command_injection_is_proven_by_a_canary(cfg, ledger, sandbox_target, cache):
    report = _attack(cfg, ledger, sandbox_target, cache, 4, {"CWE-78"})
    won = [a for a in report.attempts if a.outcome == Outcome.exploited]
    assert won, [(a.outcome.value, a.impact, a.evidence) for a in report.attempts]
    assert any("canary" in a.impact for a in won)


@pytest.mark.usefixtures("sandbox_image")
def test_sql_injection_is_proven_by_the_executed_statement(cfg, ledger, sandbox_target, cache):
    report = _attack(cfg, ledger, sandbox_target, cache, 6, {"CWE-89"})
    won = [a for a in report.attempts if a.outcome == Outcome.exploited]
    assert won, [(a.outcome.value, a.impact) for a in report.attempts]
    assert any("statement text" in a.impact for a in won)


@pytest.mark.usefixtures("sandbox_image")
def test_path_traversal_escapes_the_intended_directory(cfg, ledger, sandbox_target, cache):
    report = _attack(cfg, ledger, sandbox_target, cache, 3, {"CWE-22"})
    won = [a for a in report.attempts if a.outcome == Outcome.exploited]
    assert won, [(a.outcome.value, a.impact) for a in report.attempts]
    assert any("outside the intended directory" in a.impact for a in won)


@pytest.mark.usefixtures("sandbox_image")
def test_ssrf_reaches_the_metadata_endpoint(cfg, ledger, sandbox_target, cache):
    report = _attack(cfg, ledger, sandbox_target, cache, 3, {"CWE-918"})
    won = [a for a in report.attempts if a.outcome == Outcome.exploited]
    assert won, [(a.outcome.value, a.impact) for a in report.attempts]
    assert any("169.254" in a.impact or "metadata" in a.impact for a in won)


@pytest.mark.usefixtures("sandbox_image")
def test_pickle_deserialisation_yields_code_execution(cfg, ledger, sandbox_target, cache):
    report = _attack(cfg, ledger, sandbox_target, cache, 2, {"CWE-502"})
    won = [a for a in report.attempts if a.outcome == Outcome.exploited]
    assert won, [(a.outcome.value, a.impact, a.evidence) for a in report.attempts]


@pytest.mark.usefixtures("sandbox_image")
def test_benign_fixture_yields_no_successful_exploit(cfg, ledger, benign_dir, cache):
    """The control that makes the other results meaningful."""
    report = _attack(cfg, ledger, benign_dir, cache, 10)
    won = [a for a in report.attempts if a.outcome == Outcome.exploited]
    assert not won, [
        f"{a.cwe}/{a.technique}: {a.impact}" for a in won
    ]


@pytest.mark.usefixtures("sandbox_image")
def test_attacks_are_recorded_in_the_ledger(cfg, ledger, sandbox_target, cache):
    _attack(cfg, ledger, sandbox_target, cache, 3, {"CWE-78"})
    attempts = ledger.attempts()
    assert attempts
    assert all(a.cwe and a.technique and a.signature for a in attempts)
    assert ledger.tactic_stats(), "ledger should support tactic aggregation"


@pytest.mark.usefixtures("sandbox_image")
def test_second_round_does_not_repeat_proven_exploits(cfg, ledger, sandbox_target, cache):
    first = _attack(cfg, ledger, sandbox_target, cache, 6, {"CWE-78", "CWE-22"})
    proven = {a.signature for a in first.attempts if a.outcome == Outcome.exploited}
    assert proven, "expected at least one exploitation in round one"

    second = _attack(cfg, ledger, sandbox_target, cache, 6, {"CWE-78", "CWE-22"})
    again = {a.signature for a in second.attempts} & proven
    assert not again, f"round two re-ran already-proven exploits: {again}"


@pytest.mark.usefixtures("sandbox_image")
def test_exploit_never_writes_to_the_target_tree(cfg, ledger, sandbox_target, cache):
    """The working copy is mounted read-only; a successful exploit must not alter it."""
    import hashlib

    def digest(root):
        h = hashlib.sha256()
        for p in sorted(root.rglob("*")):
            if p.is_file():
                h.update(p.read_bytes())
        return h.hexdigest()

    before = digest(sandbox_target)
    _attack(cfg, ledger, sandbox_target, cache, 4, {"CWE-78", "CWE-502"})
    assert digest(sandbox_target) == before, "target tree was modified by an exploit"
