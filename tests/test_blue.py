"""Blue team: detection recall, false-positive control, and the triage policy."""

from __future__ import annotations

import pytest

from spectre.blue import BlueTeam
from spectre.blue.checkers import STRONG_CONTROLS
from spectre.models import Severity


def _analyse(cfg, cache, graph, root):
    return BlueTeam(cfg, router=None, cache=cache).analyse(graph, root, use_llm=False)


def test_vulnerable_fixture_finds_every_expected_class(vuln_dir, cfg, cache, vuln_graph):
    graph, _ = vuln_graph
    report = _analyse(cfg, cache, graph, vuln_dir)
    found = {(f.cwe) for f in report.findings}
    for cwe in ("CWE-89", "CWE-78", "CWE-22", "CWE-918", "CWE-1336", "CWE-502",
                "CWE-601", "CWE-798", "CWE-327", "CWE-862"):
        assert cwe in found, f"{cwe} not detected in the vulnerable fixture"


def test_vulnerable_fixture_reports_no_false_negatives(vuln_dir, cfg, cache, vuln_graph):
    graph, _ = vuln_graph
    report = _analyse(cfg, cache, graph, vuln_dir)
    dismissed = {f.cwe for f in report.dismissed}
    assert not dismissed, f"real vulnerabilities were dismissed: {dismissed}"


def test_benign_fixture_produces_no_high_or_critical(benign_dir, cfg, cache, benign_graph):
    """The false-positive control. Noise is what makes a security tool get ignored."""
    graph, _ = benign_graph
    report = _analyse(cfg, cache, graph, benign_dir)
    severe = [f for f in report.findings if f.severity.rank >= Severity.high.rank]
    assert not severe, [f"{f.cwe} {f.title} {f.file}:{f.line}" for f in severe]


def test_benign_fixture_defended_sinks_are_dismissed(benign_dir, cfg, cache, benign_graph):
    graph, _ = benign_graph
    report = _analyse(cfg, cache, graph, benign_dir)
    dismissed_cwes = {f.cwe for f in report.dismissed}
    # Parameterised SQL, shell=False argv, realpath-confined file access and an
    # allowlisted outbound host must all be recognised as neutralised.
    for cwe in ("CWE-89", "CWE-78", "CWE-22", "CWE-918"):
        assert cwe in dismissed_cwes, f"{cwe} should have been dismissed as defended"


def test_login_route_is_not_flagged_as_missing_auth(vuln_dir, cfg, cache, vuln_graph):
    graph, _ = vuln_graph
    report = _analyse(cfg, cache, graph, vuln_dir)
    auth = [f for f in report.findings if f.cwe == "CWE-862"]
    assert auth, "expected some unauthenticated-route findings"
    assert not any("/login" in f.evidence for f in auth), (
        "/login is public by convention; flagging it is pure noise"
    )


def test_triage_spends_no_tokens_on_decidable_findings(vuln_dir, cfg, cache, vuln_graph):
    graph, _ = vuln_graph
    report = _analyse(cfg, cache, graph, vuln_dir)
    assert report.summary()["tokens_spent"] == 0
    assert report.triaged_deterministically == len(report.findings) + len(report.dismissed)


def test_ambiguous_findings_would_be_routed_to_a_model(vuln_dir, cfg, cache, vuln_graph):
    """With no model available, anything not mechanically decidable stays open for review
    rather than being silently confirmed or dismissed."""
    graph, _ = vuln_graph
    report = _analyse(cfg, cache, graph, vuln_dir)
    review = [d for d in report.decisions if d.verdict == "needs_review"]
    for d in review:
        assert "no model available" in d.reason or "ambiguous" in d.reason


def test_duplicate_findings_are_merged(vuln_dir, cfg, cache, vuln_graph):
    """Several checkers report the same sink; without merging, red wastes a round on it."""
    graph, _ = vuln_graph
    report = _analyse(cfg, cache, graph, vuln_dir)
    keys = [(f.file, f.line, f.cwe) for f in report.findings if f.line]
    assert len(keys) == len(set(keys)), "same file:line:cwe reported more than once"


def test_checker_cache_does_not_mask_new_learned_signatures(vuln_dir, cfg, cache, vuln_graph):
    graph, _ = vuln_graph
    first = _analyse(cfg, cache, graph, vuln_dir)
    n1 = len(first.findings)

    cfg.signatures_path.parent.mkdir(parents=True, exist_ok=True)
    cfg.signatures_path.write_text(
        '{"id":"test-sig","cwe":"CWE-999","pattern":"check_output\\\\(","title":"Test rule",'
        '"severity":"medium","confidence":0.7,"scope":"line","enabled":true}\n'
    )
    second = _analyse(cfg, cache, graph, vuln_dir)
    assert any(f.checker == "learned" for f in second.findings), (
        "a promoted signature was masked by a stale checker cache entry"
    )
    assert len(second.findings) > n1


def test_strong_controls_cover_every_injection_class():
    for cwe in ("CWE-89", "CWE-78", "CWE-22", "CWE-918", "CWE-502", "CWE-1336", "CWE-601"):
        assert STRONG_CONTROLS.get(cwe), f"{cwe} has no strong control defined"


@pytest.mark.parametrize(
    "source,expected_cwe",
    [
        ('app.config["SECRET_KEY"] = "changeme"', "CWE-798"),
        ("DEBUG = True", "CWE-489"),
        ("API_KEY = 'dummy-fixture-key-abcdef123456'", "CWE-798"),
    ],
)
def test_literal_findings(tmp_path, cfg, cache, source, expected_cwe):
    from spectre.graph import GraphBuilder

    d = tmp_path / "lit"
    d.mkdir()
    (d / "settings.py").write_text(source + "\n")
    g = GraphBuilder(d, cache).build()
    report = _analyse(cfg, cache, g, d)
    assert any(f.cwe == expected_cwe for f in report.findings), source
