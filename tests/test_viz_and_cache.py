"""Visualisation export and the deterministic caches that make re-runs cheap."""

from __future__ import annotations

import json

from spectre.blue import BlueTeam
from spectre.cache import Cache, sha256_text
from spectre.llm.budget import Budget
from spectre.llm.client import LLMResponse, Router
from spectre.loop.ledger import Ledger
from spectre.models import Attempt, Finding, Outcome, Severity
from spectre.viz.export import build_export, export_bundle


def test_export_produces_a_renderable_scene(vuln_dir, cfg, cache, vuln_graph):
    graph, _ = vuln_graph
    findings = BlueTeam(cfg, cache=cache).analyse(graph, vuln_dir, use_llm=False).findings
    bundle = build_export(graph, findings, Ledger(cfg.ledger_path), target=str(vuln_dir))
    assert bundle.nodes and bundle.links
    ids = {n["id"] for n in bundle.nodes}
    assert all(lk["source"] in ids and lk["target"] in ids for lk in bundle.links)


def test_export_encodes_severity_in_both_colour_and_radius(vuln_dir, cfg, cache, vuln_graph):
    """Severity must not be colour-only: colourblind users need the size channel too."""
    graph, _ = vuln_graph
    findings = BlueTeam(cfg, cache=cache).analyse(graph, vuln_dir, use_llm=False).findings
    bundle = build_export(graph, findings, Ledger(cfg.ledger_path))
    # The trust-boundary node is not a code symbol and carries no severity of its own.
    code_nodes = [n for n in bundle.nodes if not n.get("external")]
    crit = [n for n in code_nodes if n["severity"] == 4]
    safe = [n for n in code_nodes if n["severity"] == -1]
    assert crit and safe
    assert min(n["radius"] for n in crit) > max(n["radius"] for n in safe)
    assert all(n["critical"] for n in crit), "critical nodes need the halo marker"


def test_export_respects_the_node_budget(vuln_dir, cfg, cache, vuln_graph):
    graph, _ = vuln_graph
    bundle = build_export(graph, [], Ledger(cfg.ledger_path), node_budget=6)
    assert len(bundle.nodes) <= 8  # entrypoints and findings are kept ahead of the cap


def test_export_keeps_the_attack_surface_when_truncating(tmp_path, cfg, cache):
    """Truncation must drop central-but-boring symbols, never an exploited entrypoint."""
    from spectre.graph import GraphBuilder

    d = tmp_path / "big"
    d.mkdir()
    lines = ["from flask import Flask, request", "app = Flask(__name__)", "",
             "@app.route('/x')", "def handler():", "    import os",
             "    os.system('ls ' + request.args.get('q'))", ""]
    lines += [f"def helper_{i}(a):\n    return a + {i}\n" for i in range(120)]
    (d / "app.py").write_text("\n".join(lines))

    graph = GraphBuilder(d, cache).build()
    bundle = build_export(graph, [], Ledger(cfg.ledger_path), node_budget=20)
    names = {n["name"] for n in bundle.nodes}
    assert "handler" in names, "the vulnerable entrypoint was truncated away"
    assert len(bundle.nodes) <= 24


def test_export_includes_attempt_traces(vuln_dir, cfg, cache, vuln_graph):
    graph, _ = vuln_graph
    ledger = Ledger(cfg.ledger_path)
    findings = BlueTeam(cfg, cache=cache).analyse(graph, vuln_dir, use_llm=False).findings
    target = next(f for f in findings if f.cwe == "CWE-78")
    ledger.record_attempt("r1", Attempt(
        id="a1", exploit_id="e1", signature="s1", outcome=Outcome.exploited,
        cwe="CWE-78", technique="shell-metachar", finding_id=target.id,
        symbol=graph.symbols[target.symbol_id].qualified, impact="canary created",
        structure_features={"is_entrypoint": True},
    ))
    bundle = build_export(graph, findings, ledger)
    assert bundle.attempts and bundle.attempts[0]["outcome"] == "exploited"
    assert bundle.traces, "expected entrypoint->sink traces for replay"


def test_export_writes_a_single_json_bundle(vuln_dir, cfg, cache, vuln_graph, tmp_path):
    graph, _ = vuln_graph
    findings = BlueTeam(cfg, cache=cache).analyse(graph, vuln_dir, use_llm=False).findings
    out = tmp_path / "viz"
    path = export_bundle(graph, findings, Ledger(cfg.ledger_path), out, target=str(vuln_dir))
    data = json.loads(path.read_text())
    assert set(data) >= {"nodes", "links", "traces", "attempts", "findings", "rounds", "meta"}


def test_export_adds_a_trust_boundary_node(vuln_dir, cfg, cache, vuln_graph):
    """When the vulnerable handler *is* the entrypoint there is no internal path to
    animate; the external node gives every HTTP trace somewhere to start from."""
    graph, _ = vuln_graph
    findings = BlueTeam(cfg, cache=cache).analyse(graph, vuln_dir, use_llm=False).findings
    bundle = build_export(graph, findings, Ledger(cfg.ledger_path))
    ext = [n for n in bundle.nodes if n.get("external")]
    assert len(ext) == 1
    assert any(lk["kind"] == "exposes" for lk in bundle.links)
    multi = [t for t in bundle.traces if len(t["path"]) >= 2]
    assert multi, "no trace had a path long enough to animate"
    assert all(t["path"][0] == ext[0]["id"] for t in multi)


def test_findings_rebuilt_from_the_ledger_resolve_to_graph_symbols(
    vuln_dir, cfg, cache, vuln_graph
):
    """Attempts record qualified names, not symbol ids; the export must accept both or
    every node silently renders as 'no finding'."""

    graph, _ = vuln_graph
    ledger = Ledger(cfg.ledger_path)
    sym = next(s for s in graph.symbols.values() if s.name == "ping_host")
    ledger.record_attempt("r1", Attempt(
        id="a1", exploit_id="e1", signature="s1", outcome=Outcome.exploited,
        cwe="CWE-78", technique="shell-metachar", finding_id="f_ledger",
        symbol=sym.qualified, severity="critical", line=sym.line_start,
        title="OS command injection", file=sym.file, impact="canary created",
    ))
    rebuilt = [Finding(
        id="f_ledger", cwe="CWE-78", title="OS command injection", severity=Severity.critical,
        confidence=0.8, file=sym.file, line=sym.line_start, symbol_id=sym.qualified,
        checker="ledger", reachable_from_entrypoint=True,
    )]
    bundle = build_export(graph, rebuilt, ledger)
    node = next(n for n in bundle.nodes if n["name"] == "ping_host")
    assert node["severity"] == 4, "severity from a ledger-rebuilt finding was dropped"
    assert node["critical"] and node["radius"] > 3
    assert bundle.attempts[0]["path"], "attempt had no replay path"


def test_file_level_findings_attach_to_their_module_node(vuln_dir, cfg, cache, vuln_graph):
    """A finding outside any function (a module-level secret) must still colour a node,
    or it is listed but invisible in the 3D view and its row focuses nothing."""

    graph, _ = vuln_graph
    mod = next(s for s in graph.symbols.values() if s.kind.value == "module")
    orphan = Finding(
        id="f_orphan", cwe="CWE-798", title="Hardcoded secret", severity=Severity.high,
        confidence=0.75, file=mod.file.replace("/", "\\"), line=1, symbol_id="",
        checker="test", reachable_from_entrypoint=False,
    )
    bundle = build_export(graph, [orphan], Ledger(cfg.ledger_path))
    row = next(f for f in bundle.findings if f["id"] == "f_orphan")
    assert row["symbol_id"] == mod.id
    node = next(n for n in bundle.nodes if n["id"] == mod.id)
    assert "f_orphan" in node["findings"]
    assert node["severity"] == Severity.high.rank


def test_prepare_does_not_copy_the_bundle_onto_itself(tmp_path):
    """The exporter writes into the serve directory, so prepare must tolerate that."""
    from spectre.viz.server import prepare

    serve = tmp_path / "viz"
    serve.mkdir()
    data = serve / "spectre-data.json"
    data.write_text('{"nodes":[]}')
    index = prepare(serve, data)
    assert index.exists() and data.read_text() == '{"nodes":[]}'


def test_server_round_trip(tmp_path, vuln_dir, cfg, cache, vuln_graph):
    import urllib.request

    from spectre.viz.export import export_bundle
    from spectre.viz.server import prepare, serve_background

    graph, _ = vuln_graph
    findings = BlueTeam(cfg, cache=cache).analyse(graph, vuln_dir, use_llm=False).findings
    serve_dir = tmp_path / "viz"
    data_path = export_bundle(graph, findings, Ledger(cfg.ledger_path), serve_dir)
    prepare(serve_dir, data_path)
    httpd, _thread = serve_background(serve_dir, "127.0.0.1", 0)
    port = httpd.server_address[1]
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=10) as r:
            html = r.read().decode()
            assert r.status == 200 and "Spectre" in html
        with urllib.request.urlopen(
            f"http://127.0.0.1:{port}/spectre-data.json", timeout=10
        ) as r:
            assert r.headers.get("Cache-Control", "").startswith("no-store")
            payload = json.loads(r.read())
            assert payload["nodes"]
    finally:
        httpd.shutdown()
        httpd.server_close()


# --- caches ----------------------------------------------------------------

def test_llm_response_cache_prevents_repeat_spend(cfg):
    cache = Cache(cfg.db_path)
    calls = []

    class StubRouter(Router):
        def __init__(self):
            super().__init__({"triage": cfg.routes["triage"]}, cache=cache, use_cache=True)
            self.routes["triage"].backend = "replay"
            self.on_call = lambda p: calls.append(p)

        def _replay(self, route, tier, prompt, system):
            return LLMResponse(text='{"verdict":"confirmed"}', model="stub",
                               backend="replay", tier=tier,
                               prompt_tokens=100, completion_tokens=10)

    r = StubRouter()
    first = r.complete("triage", "same prompt", system="sys")
    second = r.complete("triage", "same prompt", system="sys")
    assert not first.cached and second.cached
    assert second.prompt_tokens == first.prompt_tokens
    # A different prompt must not be served from the first one's entry.
    assert not r.complete("triage", "different prompt", system="sys").cached
    cache.close()


def test_cache_is_content_addressed_not_path_addressed(tmp_path, cfg):
    a = tmp_path / "a.txt"
    b = tmp_path / "b.txt"
    a.write_text("identical")
    b.write_text("identical")
    from spectre.cache import sha256_file

    assert sha256_file(a) == sha256_file(b)
    assert sha256_text("identical") == sha256_file(a)


def test_budget_tracks_tiers_and_stages():
    b = Budget()
    b.add("blue.triage", "triage", "small", 100, 10, cached=False)
    b.add("red.bypass", "reason", "big", 900, 200, cached=True)
    r = b.report()
    assert r["total_tokens"] == 1210
    assert r["by_tier"]["reason"]["tokens"] == 1100
    assert r["cached_calls"] == 1
    assert r["cache_hit_rate"] == 0.5


def test_budget_can_hard_stop_a_run():
    b = Budget(max_tokens=100)
    b.add("s", "triage", "m", 60, 60, cached=False)
    assert b.exhausted and not b.can_spend()


def test_disabled_cache_never_hits(cfg):
    cache = Cache(cfg.db_path, enabled=False)
    cache.put_graph(sha256_text("x"), "x.py", {"a": 1})
    assert cache.get_graph(sha256_text("x")) is None
    assert cache.stats.graph_hits == 0
    cache.close()


def test_taxonomy_fingerprint_is_stable_across_processes():
    """Regression guard: SANITIZERS holds sets, and `str(set)` ordering follows
    PYTHONHASHSEED. An unstable fingerprint silently defeats the checker cache on every
    run, which breaks the core 'each run gets cheaper' guarantee.
    """
    import os
    import subprocess
    import sys

    code = ("from spectre.blue.checkers import PARSER_FINGERPRINT;"
            "print(PARSER_FINGERPRINT)")
    digests = set()
    for seed in ("0", "1", "12345"):
        out = subprocess.run(
            [sys.executable, "-c", code], capture_output=True, text=True,
            env={**os.environ, "PYTHONHASHSEED": seed}, timeout=120,
        )
        assert out.returncode == 0, out.stderr
        digests.add(out.stdout.strip())
    assert len(digests) == 1, f"fingerprint varied with PYTHONHASHSEED: {digests}"


def test_checker_cache_hits_on_a_second_process(cfg, vuln_dir):
    """The cache must survive process boundaries - that is the case that actually matters
    for `spectre scan` followed later by another `spectre scan`."""
    import subprocess
    import sys

    code = (
        "from pathlib import Path\n"
        "from spectre.cache import Cache\n"
        "from spectre.config import Config\n"
        "from spectre.graph import GraphBuilder\n"
        "from spectre.blue import BlueTeam\n"
        f"cfg = Config(workdir=Path({str(cfg.workdir)!r}), semgrep=False, osv=False)\n"
        "cfg.ensure_dirs()\n"
        f"root = Path({str(vuln_dir)!r})\n"
        "c = Cache(cfg.db_path)\n"
        "g = GraphBuilder(root, c).build()\n"
        "BlueTeam(cfg, cache=c).analyse(g, root, use_llm=False)\n"
        "s = c.stats\n"
        "print(f'{s.checker_hits},{s.checker_misses}')\n"
        "c.close()\n"
    )
    first = subprocess.run([sys.executable, "-c", code], capture_output=True,
                           text=True, timeout=300)
    assert first.returncode == 0, first.stderr
    assert first.stdout.strip().startswith("0,"), "first run should all be misses"

    second = subprocess.run([sys.executable, "-c", code], capture_output=True,
                            text=True, timeout=300)
    assert second.returncode == 0, second.stderr
    hits, misses = (int(x) for x in second.stdout.strip().split(","))
    assert hits > 0 and misses == 0, (
        f"checker cache did not hit across processes: hits={hits} misses={misses}"
    )
