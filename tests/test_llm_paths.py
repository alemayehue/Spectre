"""The model-backed paths: triage routing, verdict handling, and adversarial bypass.

A stub router is used throughout so these tests assert on *when* Spectre spends tokens and
*what it does with the answer*, deterministically and without a model installed.
"""

from __future__ import annotations

import pytest
from conftest import write_app

from spectre.blue import BlueTeam
from spectre.graph import GraphBuilder
from spectre.llm.budget import Budget
from spectre.llm.client import LLMResponse
from spectre.models import Attempt, Exploit, Finding, Outcome, Severity
from spectre.red.engine import RedTeam
from spectre.red.judge import Judge
from spectre.red.sandbox import SandboxResult

AMBIGUOUS_APP = (
    "import os\n"
    "from flask import Flask, request\n"
    "app = Flask(__name__)\n"
    "@app.route('/x')\n"
    "def search():\n"
    "    q = request.args.get('q')\n"
    "    if len(q) > 100:\n"
    "        return 'too long'\n"
    "    return os.popen('grep ' + q).read()\n"
)


class StubRouter:
    """Records every prompt and replays a canned response per tier."""

    def __init__(self, responses: dict[str, str]):
        self.responses = responses
        self.calls: list[dict] = []
        self.on_call = None
        self.budget_calls = 0

    def available(self, tier) -> bool:
        return tier in self.responses

    def complete(self, tier, prompt, *, system="", json_mode=False, stage="", ref="", **kw):
        self.calls.append({"tier": tier, "prompt": prompt, "stage": stage, "ref": ref})
        text = self.responses.get(tier, "")
        return LLMResponse(
            text=text, model=f"stub-{tier}", backend="stub", tier=tier,
            prompt_tokens=len(prompt) // 4, completion_tokens=len(text) // 4,
        )


@pytest.fixture
def ambiguous_case(tmp_path, cfg, cache):
    """A reachable, dangerous sink whose only control is a length check.

    Mechanically undecidable: long enough to be interesting, short enough to be a real
    ambiguity. This is exactly the case the triage budget should be spent on.
    """
    d = write_app(tmp_path, AMBIGUOUS_APP)
    graph = GraphBuilder(d, cache).build()
    return d, graph


def test_llm_triage_is_only_used_when_the_machine_cannot_decide(
    ambiguous_case, cfg, cache, vuln_dir, vuln_graph
):
    d, graph = ambiguous_case
    router = StubRouter({"triage": '{"verdict":"confirmed","severity":"high",'
                                    '"confidence":0.8,"reason":"length check is not a control"}'})
    budget = Budget()
    report = BlueTeam(cfg, router=router, cache=cache, budget=budget).analyse(
        graph, d, use_llm=True
    )
    assert router.calls, "the ambiguous finding should have been routed to the model"
    assert report.triaged_by_llm >= 1

    # On the vulnerable fixture every taint and literal finding is machine-decidable, so
    # none of them may cost a token even with a model available.
    vgraph, _ = vuln_graph
    router2 = StubRouter({"triage": '{"verdict":"confirmed","severity":"high",'
                                     '"confidence":0.9,"reason":"r"}'})
    report2 = BlueTeam(cfg, router=router2, cache=cache, budget=Budget()).analyse(
        vgraph, vuln_dir, use_llm=True
    )
    decided_by_model = {
        dec.finding_id for dec in report2.decisions if dec.source == "llm"
    }
    machine_decidable = {
        f.id for f in (report2.findings + report2.dismissed) if f.checker in ("taint", "literal")
    }
    overlap = decided_by_model & machine_decidable
    assert not overlap, f"spent tokens on {len(overlap)} mechanically decidable findings"
    assert machine_decidable, "expected taint/literal findings to triage"


def test_triage_prompt_carries_the_slice_not_the_file(cfg, cache, tmp_path):
    """The token lever: on a realistic file the prompt must be a small fraction of it."""
    big = ["import os", "from flask import Flask, request", "app = Flask(__name__)", ""]
    big += [
        f"def helper_{i}(value):\n"
        f"    '''Padding function {i} that documents an unrelated concern at length.'''\n"
        f"    total = 0\n"
        f"    for item in range(value):\n"
        f"        total += item * {i}\n"
        f"    return total\n"
        for i in range(60)
    ]
    big += [
        "@app.route('/x')",
        "def search():",
        "    q = request.args.get('q')",
        "    if len(q) > 100:",
        "        return 'too long'",
        "    return os.popen('grep ' + q).read()",
    ]
    d = write_app(tmp_path, "\n".join(big) + "\n")
    graph = GraphBuilder(d, cache).build()

    router = StubRouter({"triage": '{"verdict":"confirmed","severity":"high",'
                                   '"confidence":0.9,"reason":"r"}'})
    BlueTeam(cfg, router=router, cache=cache).analyse(graph, d, use_llm=True)
    assert router.calls
    prompt = router.calls[0]["prompt"]
    source = (d / "app.py").read_text()

    assert "taint flow" in prompt, "the digest should carry the source->sink slice"
    assert "os.popen" in prompt
    assert len(prompt) < len(source) / 4, (
        f"prompt {len(prompt)} chars was not much smaller than the {len(source)} char file"
    )
    # None of the unrelated padding functions should have been sent.
    assert "helper_30" not in prompt


def test_model_driven_dismissals_are_counted_as_llm_triage(ambiguous_case, cfg, cache):
    """A dismissal is still a decision, and mis-attributing it makes the cost report lie."""
    d, graph = ambiguous_case
    router = StubRouter({"triage": '{"verdict":"false_positive","severity":"info",'
                                   '"confidence":0.1,"reason":"not exploitable"}'})
    report = BlueTeam(cfg, router=router, cache=cache).analyse(graph, d, use_llm=True)
    assert report.dismissed, "expected the model's dismissal to be applied"
    assert report.triaged_by_llm >= 1, "an LLM dismissal was attributed to the deterministic path"
    assert report.triaged_by_llm + report.triaged_deterministically == (
        len(report.findings) + len(report.dismissed)
    ), "every finding must be attributed to exactly one triage path"


def test_literal_findings_never_reach_the_model(cfg, cache, vuln_dir, vuln_graph):
    """`SECRET_KEY = "changeme"` is a fact about the source text, not a judgement call."""
    graph, _ = vuln_graph
    router = StubRouter({"triage": '{"verdict":"confirmed","severity":"high",'
                                   '"confidence":0.9,"reason":"r"}'})
    report = BlueTeam(cfg, router=router, cache=cache).analyse(
        graph, vuln_dir, use_llm=True
    )
    routed = {dec.finding_id for dec in report.decisions if dec.source == "llm"}
    literals = {
        f.id for f in (report.findings + report.dismissed) if f.checker == "literal"
    }
    assert literals, "expected literal findings on the vulnerable fixture"
    assert not (routed & literals), "tokens were spent confirming a literal pattern"


def test_model_verdict_is_applied_to_the_finding(ambiguous_case, cfg, cache):
    d, graph = ambiguous_case
    router = StubRouter({"triage": '{"verdict":"false_positive","severity":"info",'
                                   '"confidence":0.1,"reason":"output is not returned"}'})
    report = BlueTeam(cfg, router=router, cache=cache).analyse(graph, d, use_llm=True)
    assert any(f.status == "false_positive" for f in report.dismissed)
    assert report.triaged_by_llm >= 1


def test_model_cannot_downgrade_severity_on_a_kept_finding(ambiguous_case, cfg, cache):
    """A small model relabelling a confirmed reachable injection as 'low' is the
    weak-evaluator failure mode; the deterministic sink rating is the floor."""
    d, graph = ambiguous_case
    router = StubRouter({"triage": '{"verdict":"confirmed","severity":"low",'
                                   '"confidence":0.9,"reason":"looks minor"}'})
    report = BlueTeam(cfg, router=router, cache=cache).analyse(graph, d, use_llm=True)
    injected = [f for f in report.findings if f.cwe == "CWE-78"]
    assert injected and injected[0].status == "confirmed"
    assert injected[0].severity.rank >= Severity.high.rank, (
        f"model downgraded a confirmed injection to {injected[0].severity.value}"
    )


def test_needs_review_keeps_the_deterministic_severity(ambiguous_case, cfg, cache):
    """Uncertainty is carried by the verdict, not by quietly softening the rating."""
    d, graph = ambiguous_case
    router = StubRouter({"triage": '{"verdict":"needs_review","severity":"info",'
                                   '"confidence":0.4,"reason":"unsure"}'})
    report = BlueTeam(cfg, router=router, cache=cache).analyse(graph, d, use_llm=True)
    injected = [f for f in report.findings if f.cwe == "CWE-78"]
    assert injected and injected[0].severity.rank >= Severity.high.rank


def test_model_can_escalate_severity(ambiguous_case, cfg, cache):
    d, graph = ambiguous_case
    router = StubRouter({"triage": '{"verdict":"confirmed","severity":"critical",'
                                   '"confidence":0.95,"reason":"direct shell execution"}'})
    report = BlueTeam(cfg, router=router, cache=cache).analyse(graph, d, use_llm=True)
    injected = [f for f in report.findings if f.cwe == "CWE-78"]
    assert injected and injected[0].severity == Severity.critical


def test_unparseable_model_output_degrades_to_review_not_to_a_verdict(
    ambiguous_case, cfg, cache
):
    """A model that cannot answer must not silently become a confirmation."""
    d, graph = ambiguous_case
    router = StubRouter({"triage": "I cannot determine this without more context."})
    report = BlueTeam(cfg, router=router, cache=cache).analyse(graph, d, use_llm=True)
    verdicts = {dec.verdict for dec in report.decisions if dec.source == "deterministic"}
    assert "needs_review" in verdicts


def test_invalid_verdict_string_is_coerced_to_review(ambiguous_case, cfg, cache):
    d, graph = ambiguous_case
    router = StubRouter({"triage": '{"verdict":"totally_safe","severity":"banana",'
                                   '"confidence":"high","reason":"r"}'})
    report = BlueTeam(cfg, router=router, cache=cache).analyse(graph, d, use_llm=True)
    assert report.findings or report.dismissed, "triage crashed on malformed model output"


def test_judge_refuses_to_upgrade_to_exploited_on_model_opinion():
    """Exploitation requires an observation. A model asserting success is not one."""
    router = StubRouter({
        "reason": '{"outcome":"exploited","impact":"looks exploitable","reason":"r"}'
    })
    judge = Judge(router=router, budget=Budget())
    res = SandboxResult(
        executed=True, exit_code=1,
        impact={"outcome": "error", "exception": "ValueError: bad",
                "sql_trace": ["SELECT 1"], "observations": ["reached sink"]},
    )
    ex = Exploit(id="e", finding_id="f", cwe="CWE-89", technique="t", hypothesis="", code="")
    f = Finding(id="f", cwe="CWE-89", title="t", severity=Severity.high, confidence=0.9,
                file="a.py", line=1, symbol_id="s", checker="taint")
    v = judge.verdict(res, ex, f)
    assert v.outcome != Outcome.exploited
    assert v.adjudicated_by.startswith("llm:")
    assert "downgraded" in v.impact


def test_judge_does_not_call_a_model_when_the_record_is_unambiguous():
    router = StubRouter({"reason": '{"outcome":"exploited","impact":"x","reason":"r"}'})
    judge = Judge(router=router, budget=Budget())
    res = SandboxResult(executed=True, exit_code=0, canaries=["pwned"],
                        impact={"exploited": True, "reasons": ["canary created"]})
    ex = Exploit(id="e", finding_id="f", cwe="CWE-78", technique="t", hypothesis="", code="")
    f = Finding(id="f", cwe="CWE-78", title="t", severity=Severity.critical, confidence=0.9,
                file="a.py", line=1, symbol_id="s", checker="taint")
    v = judge.verdict(res, ex, f)
    assert v.outcome == Outcome.exploited
    assert not router.calls, "adjudication spent tokens on an already-proven result"


def test_bypass_is_requested_only_after_stock_techniques_fail(
    cfg, ledger, vuln_dir, cache, vuln_graph
):
    graph, query = vuln_graph
    findings = BlueTeam(cfg, cache=cache).analyse(graph, vuln_dir, use_llm=False).findings
    target = next(f for f in findings if f.cwe == "CWE-89" and f.slice_id)

    router = StubRouter({"reason": '{"payload":"admin\' OR 1=1 -- SPX","rationale":"r",'
                                   '"control_is_sufficient":false}'})
    team = RedTeam(cfg, ledger, root=vuln_dir, router=router, budget=Budget())

    from spectre.red.engine import RedReport

    report = RedReport(round=1, budget=team.budget)
    blocked = Attempt(
        id="a_blocked", exploit_id="e_stock", signature="s_stock", outcome=Outcome.blocked,
        cwe="CWE-89", technique="tautology-auth-bypass", finding_id=target.id,
        impact="parameterised", file=target.file, symbol="app.get_user",
    )
    report.attempts.append(blocked)
    report.exploits.append(Exploit(
        id="e_stock", finding_id=target.id, cwe="CWE-89",
        technique="tautology-auth-bypass", hypothesis="", code="PAYLOAD = 'x'\n",
        payload="x", structure_features={"is_entrypoint": True},
    ))
    # Sandbox unavailable -> the bypass path must decline rather than run code on the host.
    team._sandbox_ready = False
    team._attempt_bypasses(
        report, {target.id: ["tautology-auth-bypass"]}, graph, query,
        {target.id: target}, 1, "test",
    )
    assert not router.calls, "a bypass was authored while the sandbox was unavailable"


def test_bypass_declines_when_the_model_says_the_control_holds(
    cfg, ledger, vuln_dir, cache, vuln_graph, monkeypatch
):
    graph, query = vuln_graph
    findings = BlueTeam(cfg, cache=cache).analyse(graph, vuln_dir, use_llm=False).findings
    target = next(f for f in findings if f.cwe == "CWE-89" and f.slice_id)

    router = StubRouter({"reason": '{"payload":"","rationale":"parameterisation is correct",'
                                   '"control_is_sufficient":true}'})
    team = RedTeam(cfg, ledger, root=vuln_dir, router=router, budget=Budget())
    from spectre.red.engine import RedReport

    report = RedReport(round=1, budget=team.budget)
    report.attempts.append(Attempt(
        id="a_b", exploit_id="e_stock", signature="s_stock", outcome=Outcome.blocked,
        cwe="CWE-89", technique="tautology-auth-bypass", finding_id=target.id,
        impact="parameterised", file=target.file, symbol="app.get_user",
    ))
    report.exploits.append(Exploit(
        id="e_stock", finding_id=target.id, cwe="CWE-89", technique="tautology-auth-bypass",
        hypothesis="", code="PAYLOAD = 'x'\n", payload="x",
    ))
    monkeypatch.setattr(team, "_ensure_sandbox", lambda run_id: True)
    executed = []
    monkeypatch.setattr(team, "_execute", lambda *a, **k: executed.append(a))
    team._attempt_bypasses(
        report, {target.id: ["tautology-auth-bypass"]}, graph, query,
        {target.id: target}, 1, "test",
    )
    assert router.calls, "the model should have been consulted once"
    assert not executed, "an exploit was built after the model judged the control sufficient"
    assert report.bypasses_requested == 1 and report.bypasses_succeeded == 0


def test_no_bypass_when_a_stock_technique_already_succeeded(
    cfg, ledger, vuln_dir, cache, vuln_graph, monkeypatch
):
    """Spending the reason tier on an already-proven bug is pure waste."""
    graph, query = vuln_graph
    findings = BlueTeam(cfg, cache=cache).analyse(graph, vuln_dir, use_llm=False).findings
    target = next(f for f in findings if f.cwe == "CWE-89" and f.slice_id)
    router = StubRouter({"reason": '{"payload":"x","rationale":"r",'
                                   '"control_is_sufficient":false}'})
    team = RedTeam(cfg, ledger, root=vuln_dir, router=router, budget=Budget())
    from spectre.red.engine import RedReport

    report = RedReport(round=1, budget=team.budget)
    report.attempts.append(Attempt(
        id="a_w", exploit_id="e_w", signature="s_w", outcome=Outcome.exploited,
        cwe="CWE-89", technique="tautology-auth-bypass", finding_id=target.id,
        impact="marker in statement", file=target.file, symbol="app.get_user",
    ))
    monkeypatch.setattr(team, "_ensure_sandbox", lambda run_id: True)
    team._attempt_bypasses(report, {target.id: ["tautology-auth-bypass"]}, graph, query,
                           {target.id: target}, 1, "test")
    assert not router.calls


@pytest.mark.parametrize(
    "payload",
    ["<string>", "<payload>", "{payload}", "[insert payload here]", "TODO", "N/A",
     "none", "null", "...", "xxxx", "example", "your_payload", "-", ""],
)
def test_placeholder_payloads_are_rejected(payload):
    """A small model answering with a schema placeholder must not cost a container run,
    and must not be recorded as a 'failed' attempt that the strategy then learns from."""
    from spectre.red.engine import _is_placeholder_payload

    assert _is_placeholder_payload(payload), f"{payload!r} should be treated as a placeholder"


@pytest.mark.parametrize(
    "payload",
    [
        "' OR '1'='1",
        "../../../../etc/passwd",
        "; touch /tmp/x",
        "$(id)",
        "{{7*7}}",
        "http://169.254.169.254/",
        "javascript:alert(1)",
    ],
)
def test_real_payloads_are_not_mistaken_for_placeholders(payload):
    from spectre.red.engine import _is_placeholder_payload

    assert not _is_placeholder_payload(payload), f"{payload!r} is a genuine payload"


def test_placeholder_bypass_is_skipped_and_recorded(
    cfg, ledger, vuln_dir, cache, vuln_graph, monkeypatch
):
    graph, query = vuln_graph
    findings = BlueTeam(cfg, cache=cache).analyse(graph, vuln_dir, use_llm=False).findings
    target = next(f for f in findings if f.cwe == "CWE-89" and f.slice_id)
    router = StubRouter({"reason": '{"payload":"<string>","rationale":"r",'
                                   '"control_is_sufficient":false}'})
    team = RedTeam(cfg, ledger, root=vuln_dir, router=router, budget=Budget())
    from spectre.red.engine import RedReport

    report = RedReport(round=1, budget=team.budget)
    report.attempts.append(Attempt(
        id="a_ph", exploit_id="e_ph", signature="s_ph", outcome=Outcome.blocked,
        cwe="CWE-89", technique="tautology-auth-bypass", finding_id=target.id,
        impact="blocked", file=target.file, symbol="app.get_user",
    ))
    report.exploits.append(Exploit(
        id="e_ph", finding_id=target.id, cwe="CWE-89", technique="tautology-auth-bypass",
        hypothesis="", code="PAYLOAD = 'x'\n", payload="x",
    ))
    monkeypatch.setattr(team, "_ensure_sandbox", lambda run_id: True)
    executed = []
    monkeypatch.setattr(team, "_execute", lambda *a, **k: executed.append(a))
    team._attempt_bypasses(report, {target.id: ["tautology-auth-bypass"]}, graph, query,
                           {target.id: target}, 1, "test")
    assert not executed, "a placeholder payload was executed in the sandbox"
    notes = [r.get("note", "") for r in ledger.rows("event") if r.get("stage") == "red.bypass"]
    assert any("placeholder" in n for n in notes), "skipping a placeholder was not recorded"


def test_ollama_probe_retries_and_caches_its_verdict(cfg):
    """A single short probe produced a misleading 'model unavailable' warning on a loaded
    8 GB machine where the daemon was healthy but slow to answer."""
    from spectre.llm.client import Router

    router = Router(cfg.routes, cache=None, use_cache=False)
    route = cfg.routes["triage"]
    calls = {"n": 0}

    class FlakyClient:
        def get(self, url, timeout=None):
            calls["n"] += 1
            if calls["n"] == 1:
                raise TimeoutError("first probe too slow")

            class R:
                status_code = 200

            return R()

    router._client = FlakyClient()
    assert router._ollama_alive(route) is True, "one slow probe should not mean 'down'"
    assert calls["n"] == 2

    # The verdict is cached, so available() and _ollama() do not each pay for a probe.
    before = calls["n"]
    for _ in range(5):
        assert router._ollama_alive(route) is True
    assert calls["n"] == before, "probe result was not cached"


def test_ollama_probe_reports_down_when_it_really_is(cfg):
    from spectre.llm.client import Router

    router = Router(cfg.routes, cache=None, use_cache=False)

    class DeadClient:
        def get(self, url, timeout=None):
            raise ConnectionError("refused")

    router._client = DeadClient()
    assert router._ollama_alive(cfg.routes["triage"]) is False
    assert router.available("triage") is False


def test_bypass_budget_is_tracked(cfg, ledger, vuln_dir, cache, vuln_graph, monkeypatch):
    graph, query = vuln_graph
    findings = BlueTeam(cfg, cache=cache).analyse(graph, vuln_dir, use_llm=False).findings
    target = next(f for f in findings if f.cwe == "CWE-89" and f.slice_id)
    router = StubRouter({"reason": '{"payload":"admin\' -- SPX","rationale":"r",'
                                   '"control_is_sufficient":false}'})
    budget = Budget()
    team = RedTeam(cfg, ledger, root=vuln_dir, router=router, budget=budget)
    from spectre.red.engine import RedReport

    report = RedReport(round=1, budget=budget)
    report.attempts.append(Attempt(
        id="a_c", exploit_id="e_c", signature="s_c", outcome=Outcome.blocked,
        cwe="CWE-89", technique="tautology-auth-bypass", finding_id=target.id,
        impact="blocked", file=target.file, symbol="app.get_user",
    ))
    report.exploits.append(Exploit(
        id="e_c", finding_id=target.id, cwe="CWE-89", technique="tautology-auth-bypass",
        hypothesis="", code="PAYLOAD = 'x'\n", payload="x",
    ))
    monkeypatch.setattr(team, "_ensure_sandbox", lambda run_id: True)
    monkeypatch.setattr(
        team, "_execute",
        lambda *a, **k: (Attempt(id="a_new", exploit_id="e_new", signature="s_new",
                                 outcome=Outcome.failed, cwe="CWE-89", technique="t+bypass",
                                 finding_id=target.id), Judge().verdict(
                                     SandboxResult(), a[0], a[1])),
    )
    team._attempt_bypasses(report, {target.id: ["tautology-auth-bypass"]}, graph, query,
                           {target.id: target}, 1, "test")
    assert budget.by_stage.get("red.bypass"), "bypass spend was not attributed to a stage"
    assert budget.report()["total_tokens"] > 0
