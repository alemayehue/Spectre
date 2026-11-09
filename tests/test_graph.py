"""Property graph: parsing, taint slicing, and the matchers that guard precision."""

from __future__ import annotations

import pytest
from conftest import write_app

from spectre.cache import Cache
from spectre.graph import GraphBuilder
from spectre.graph.builder import _guard_with_reject


def test_tree_sitter_is_available(vuln_graph):
    graph, _ = vuln_graph
    assert graph.ts_error is None, f"tree-sitter unavailable: {graph.ts_error}"


def test_entrypoints_and_routes_detected(vuln_graph):
    graph, _ = vuln_graph
    routes = {s.name: s.route for s in graph.entrypoints() if s.route}
    assert routes["get_user"] == "/user"
    assert routes["login"] == "/login"
    assert routes["admin_wipe"] == "/admin/wipe"
    assert len(routes) >= 11


@pytest.mark.parametrize(
    "func,cwe",
    [
        ("get_user", "CWE-89"), ("login", "CWE-89"), ("profile", "CWE-89"),
        ("admin_wipe", "CWE-89"), ("ping_host", "CWE-78"), ("convert", "CWE-78"),
        ("download", "CWE-22"), ("fetch_url", "CWE-918"), ("greet", "CWE-1336"),
        ("load_session", "CWE-502"), ("go", "CWE-601"),
    ],
)
def test_expected_taint_flows_found(vuln_graph, func, cwe):
    graph, _ = vuln_graph
    hits = [
        s for s in graph.slices
        if graph.symbols[s.symbol_id].name == func and s.cwe == cwe
    ]
    assert hits, f"no {cwe} slice for {func}"


def test_every_vulnerable_sink_is_externally_reachable(vuln_graph):
    graph, query = vuln_graph
    exposed = query.exposed_symbols()
    assert all(s.symbol_id in exposed for s in graph.slices)


def test_slice_window_never_crosses_function_boundaries(vuln_graph):
    """A slice that bleeds into the neighbouring function makes the red team aim its
    payload at the wrong parameter - which records as a failed exploit."""
    graph, _ = vuln_graph
    for sl in graph.slices:
        sym = graph.symbols[sl.symbol_id]
        for lineno, _text in sl.lines:
            assert sym.line_start <= lineno <= sym.line_end, (
                f"slice line {lineno} outside {sym.qualified} "
                f"({sym.line_start}-{sym.line_end})"
            )


def test_slice_is_small_enough_to_be_the_only_llm_context(vuln_graph):
    graph, _ = vuln_graph
    assert graph.slices, "expected slices"
    assert max(s.token_estimate for s in graph.slices) < 400


# --- matcher precision -----------------------------------------------------

@pytest.mark.parametrize(
    "callee,expected",
    [
        ("cur.execute", "CWE-89"),
        ("cursor.execute", "CWE-89"),
        ("self.db.session.execute", "CWE-89"),
        ("os.system", "CWE-78"),
        ("subprocess.check_output", "CWE-78"),
        ("pickle.loads", "CWE-502"),
        ("yaml.load", "CWE-502"),
        ("hashlib.md5", "CWE-327"),
        ("render_template_string", "CWE-1336"),
    ],
)
def test_sink_matcher_positive(callee, expected):
    meta = GraphBuilder._match_sink(callee)
    assert meta is not None, f"{callee} should be a sink"
    assert meta["cwe"] == expected


@pytest.mark.parametrize(
    "callee",
    [
        "request.args.get",      # not requests.get - the classic tail-match trap
        "json.loads",            # safe deserialisation
        "json.load",
        "os.environ.get",
        "self.cache.get",
        "dict.pop",
        "row.fetchone",
        "app.run",
        "logger.info",
    ],
)
def test_sink_matcher_does_not_overmatch(callee):
    assert GraphBuilder._match_sink(callee) is None, f"{callee} must not be a sink"


def test_source_matcher_needs_the_dotted_form(tmp_path):
    assert GraphBuilder._match_source("request.args.get('q')", None, b"") is not None
    # A bare `.get(` on anything is not a taint source.
    assert GraphBuilder._match_source("cache.get(key)", None, b"") is None
    assert GraphBuilder._match_source("os.environ.get('X')", None, b"") is not None


def test_argv_list_is_not_a_control_when_it_invokes_a_shell():
    """`subprocess.run(["sh","-c", user_input])` looks like an argv list and is not safe."""
    from spectre.graph.builder import _ARGV_SHELL_RE

    assert _ARGV_SHELL_RE.search('["sh", "-c", cmd]')
    assert _ARGV_SHELL_RE.search('["/bin/bash","-c",x]')
    assert _ARGV_SHELL_RE.search('["python","-c",src]')
    assert _ARGV_SHELL_RE.search('["/usr/bin/env","sh","-c",x]')
    # `-c` on its own is a flag of the invoked program, not a shell switch.
    assert not _ARGV_SHELL_RE.search('["ping","-c","1",host]')


def test_subprocess_without_shell_true_is_recognised_as_controlled(tmp_path, cfg, cache):
    """subprocess defaults to shell=False, so demanding the literal keyword flags every
    correct call site in the language."""
    from spectre.blue import BlueTeam
    from spectre.blue.checkers import STRONG_CONTROLS

    d = write_app(tmp_path, (
        "import subprocess\n"
        "from flask import Flask, request\n"
        "app = Flask(__name__)\n"
        "@app.route('/r')\n"
        "def run_it():\n"
        "    cmd = ['grep', '-r', request.args.get('q'), '/srv']\n"
        "    return subprocess.run(cmd, capture_output=True, text=True).stdout\n"
    ))
    g = GraphBuilder(d, cache).build()
    sl = [s for s in g.slices if s.cwe == "CWE-78"]
    assert sl, "expected the tainted subprocess sink to be sliced"
    assert "no-shell-true" in (sl[0].sanitizer or ""), sl[0].sanitizer
    assert STRONG_CONTROLS["CWE-78"] & set((sl[0].sanitizer or "").split(","))

    report = BlueTeam(cfg, cache=cache).analyse(g, d, use_llm=False)
    assert not [f for f in report.findings if f.cwe == "CWE-78"], (
        "an argv subprocess call with no shell=True was reported as injectable"
    )


def test_shell_true_is_still_flagged(tmp_path, cfg, cache):
    from spectre.blue import BlueTeam

    d = write_app(tmp_path, (
        "import subprocess\n"
        "from flask import Flask, request\n"
        "app = Flask(__name__)\n"
        "@app.route('/r')\n"
        "def run_it():\n"
        "    q = request.args.get('q')\n"
        "    return subprocess.run('grep ' + q, shell=True, capture_output=True).stdout\n"
    ))
    g = GraphBuilder(d, cache).build()
    report = BlueTeam(cfg, cache=cache).analyse(g, d, use_llm=False)
    flagged = [f for f in report.findings if f.cwe == "CWE-78"]
    assert flagged, "shell=True with tainted input must still be reported"


def test_rule_table_entries_are_not_scanned_as_code(tmp_path, cfg, cache):
    """A tool that flags its own signature table reports noise on every run."""
    from spectre.blue import BlueTeam

    d = write_app(tmp_path, (
        "INSECURE_CONFIG = {\n"
        '    "DEBUG = True": ("CWE-489", "Debug mode", "medium"),\n'
        '    "verify=False": ("CWE-295", "TLS disabled", "high"),\n'
        "}\n"
    ))
    g = GraphBuilder(d, cache).build()
    report = BlueTeam(cfg, cache=cache).analyse(g, d, use_llm=False)
    assert not [f for f in report.findings if f.cwe in ("CWE-489", "CWE-295")], (
        "the scanner matched its own pattern table"
    )


def test_real_debug_flag_is_still_detected(tmp_path, cfg, cache):
    from spectre.blue import BlueTeam

    d = write_app(tmp_path, "from flask import Flask\napp = Flask(__name__)\nDEBUG = True\n")
    g = GraphBuilder(d, cache).build()
    report = BlueTeam(cfg, cache=cache).analyse(g, d, use_llm=False)
    assert any(f.cwe == "CWE-489" for f in report.findings)


def test_weak_hash_for_an_identifier_is_not_a_finding(tmp_path, cfg, cache):
    """sha1/md5 for a content id or cache key is legitimate; only security use counts."""
    from spectre.blue import BlueTeam

    d = write_app(tmp_path, (
        "import hashlib\n"
        "def make_id(payload: str) -> str:\n"
        "    return hashlib.sha1(payload.encode()).hexdigest()[:16]\n"
    ))
    g = GraphBuilder(d, cache).build()
    report = BlueTeam(cfg, cache=cache).analyse(g, d, use_llm=False)
    assert not [f for f in report.findings if f.cwe == "CWE-327"]


def test_weak_hash_for_a_token_is_a_finding(tmp_path, cfg, cache):
    from spectre.blue import BlueTeam

    d = write_app(tmp_path, (
        "import hashlib, random\n"
        "def make_session_token(user: str) -> str:\n"
        "    return hashlib.md5((user + str(random.random())).encode()).hexdigest()\n"
    ))
    g = GraphBuilder(d, cache).build()
    report = BlueTeam(cfg, cache=cache).analyse(g, d, use_llm=False)
    cwes = {f.cwe for f in report.findings}
    assert "CWE-327" in cwes and "CWE-338" in cwes


@pytest.mark.parametrize(
    "prefix,expected",
    [
        ('if table not in {"a","b"}:\n    abort(400)\n', True),
        ('if x not in ALLOWED:\n    raise ValueError\n', True),
        ('if mode in ("a", "b"):\n    return None\n', True),
        ('if x not in ALLOWED:\n    log.warning("odd")\n', False),  # no reject path
        ('return early\n' * 6, False),
        # A reject too far from the test is not evidence about this test.
        ('if x not in A:\n' + '    pass\n' * 30 + '    return\n', False),
    ],
)
def test_guard_requires_a_nearby_reject(prefix, expected):
    # Same patterns the production control classifier uses.
    got = (
        _guard_with_reject(prefix, r"\bnot\s+in\s+")
        or _guard_with_reject(prefix, r"\bin\s+[\{\[\(][^\}\]\)]*[\}\]\)]")
    )
    assert got is expected


# --- caching ---------------------------------------------------------------

def test_graph_cache_hits_on_unchanged_content(vuln_dir, cfg):
    c1 = Cache(cfg.db_path)
    GraphBuilder(vuln_dir, c1).build()
    first = c1.stats.graph_hits
    c1.close()

    c2 = Cache(cfg.db_path)
    g = GraphBuilder(vuln_dir, c2).build()
    assert c2.stats.graph_hits > first, "second build should be served from cache"
    assert c2.stats.graph_misses == 0
    assert g.stats()["slices"] >= 11
    c2.close()


def test_graph_cache_invalidates_on_content_change(tmp_path, cfg):
    d = tmp_path / "p"
    d.mkdir()
    f = d / "a.py"
    v1 = (
        "import os\n"
        "from flask import request\n"
        "def h():\n"
        "    os.system('ls ' + request.args.get('q'))\n"
    )
    f.write_text(v1)
    c = Cache(cfg.db_path)
    n1 = len(GraphBuilder(d, c).build().slices)
    assert n1 == 1

    f.write_text(v1 + "def g():\n    eval(request.args.get('x'))\n")
    g2 = GraphBuilder(d, c).build()
    assert len(g2.slices) > n1, "cache served stale results after an edit"
    c.close()


# --- suppression -----------------------------------------------------------

def test_inline_suppression_by_cwe(tmp_path, cfg, cache):
    """A pattern-matching scanner inevitably matches its own patterns; the fix is a
    precise, reviewable annotation rather than excluding a whole file."""
    from spectre.blue import BlueTeam

    d = write_app(tmp_path, (
        "DEBUG = True  # spectre-ignore: CWE-489\n"
        "CORS_ORIGIN_ALLOW_ALL = True\n"
    ))
    g = GraphBuilder(d, cache).build()
    report = BlueTeam(cfg, cache=cache).analyse(g, d, use_llm=False)
    cwes = {f.cwe for f in report.findings}
    assert "CWE-489" not in cwes, "annotated line was still reported"
    assert "CWE-942" in cwes, "suppression leaked to an unannotated line"


def test_suppression_comment_resolves_past_other_comments(tmp_path, cfg, cache):
    from spectre.blue import BlueTeam

    d = write_app(tmp_path, (
        "# an explanation of why this is fine\n"
        "# spanning several lines\n"
        "# spectre-ignore: CWE-489\n"
        "DEBUG = True\n"
    ))
    g = GraphBuilder(d, cache).build()
    report = BlueTeam(cfg, cache=cache).analyse(g, d, use_llm=False)
    assert "CWE-489" not in {f.cwe for f in report.findings}


def test_wildcard_suppression_covers_every_class(tmp_path, cfg, cache):
    from spectre.blue import BlueTeam

    d = write_app(tmp_path, "DEBUG = True  # spectre-ignore\n")
    g = GraphBuilder(d, cache).build()
    report = BlueTeam(cfg, cache=cache).analyse(g, d, use_llm=False)
    assert not report.findings


def test_suppression_does_not_hide_a_real_injection(tmp_path, cfg, cache):
    """Suppressing one class must not suppress a different, real weakness nearby."""
    from spectre.blue import BlueTeam

    d = write_app(tmp_path, (
        "import os\n"
        "from flask import Flask, request\n"
        "app = Flask(__name__)\n"
        "@app.route('/r')\n"
        "def r():\n"
        "    DEBUG = True  # spectre-ignore: CWE-489\n"
        "    return os.system('ls ' + request.args.get('q'))\n"
    ))
    g = GraphBuilder(d, cache).build()
    report = BlueTeam(cfg, cache=cache).analyse(g, d, use_llm=False)
    assert "CWE-78" in {f.cwe for f in report.findings}


def test_spectreignore_excludes_paths(tmp_path, cache):
    d = tmp_path / "ig"
    (d / "scanned").mkdir(parents=True)
    (d / "generated").mkdir(parents=True)
    (d / ".spectreignore").write_text("generated/*\n")
    (d / "scanned" / "a.py").write_text("DEBUG = True\n")
    (d / "generated" / "b.py").write_text("DEBUG = True\n")

    g = GraphBuilder(d, cache).build()
    assert [f for f in g.files if f.startswith("scanned")]
    assert not [f for f in g.files if f.startswith("generated")]


def test_spectreignore_absent_is_not_an_error(tmp_path, cache):
    d = write_app(tmp_path, "x = 1\n")
    assert GraphBuilder(d, cache).build().files


def test_suppressions_survive_the_graph_cache(tmp_path, cfg, cache):
    from spectre.blue import BlueTeam

    d = write_app(tmp_path, "DEBUG = True  # spectre-ignore: CWE-489\n")
    GraphBuilder(d, cache).build()   # warm the cache
    g = GraphBuilder(d, cache).build()  # read it back
    assert g.suppressions, "cached fragment lost its suppression table"
    report = BlueTeam(cfg, cache=cache).analyse(g, d, use_llm=False)
    assert "CWE-489" not in {f.cwe for f in report.findings}
