"""TypeScript / Next.js support: parsing, interprocedural taint, controls, and the
Node exploit harness."""

from __future__ import annotations

import pytest
from conftest import write_app

from spectre.blue import BlueTeam
from spectre.graph import GraphQuery, builder_for, detect_languages
from spectre.graph.ts_builder import TSGraphBuilder, route_from_path
from spectre.models import Finding, Severity
from spectre.red.arsenal_ts import (
    STATIC_ONLY_CWES,
    TEMPLATES,
    TSArsenal,
    TSContext,
    build_entropy_poc,
    module_path_for,
    validate,
)

FIXTURES = __import__("conftest").FIXTURES
VULN_TS = FIXTURES / "vuln_nextapp"
BENIGN_TS = FIXTURES / "benign_nextapp"


@pytest.fixture
def vuln_ts(vuln_ts_dir, cache):
    g = builder_for(vuln_ts_dir, cache, language="typescript").build()
    return g, GraphQuery(g)


@pytest.fixture
def vuln_ts_dir():
    return VULN_TS.resolve()


@pytest.fixture
def benign_ts_dir():
    return BENIGN_TS.resolve()


# --- language detection ----------------------------------------------------

def test_detects_typescript_project(vuln_ts_dir):
    counts = detect_languages(vuln_ts_dir)
    assert counts["typescript"] >= 3 and counts["python"] == 0
    assert isinstance(builder_for(vuln_ts_dir, None), TSGraphBuilder)


def test_detects_python_project(vuln_dir):
    assert isinstance(builder_for(vuln_dir, None), TSGraphBuilder) is False


def test_explicit_language_overrides_detection(vuln_dir, cache):
    """Forcing the wrong parser must produce an empty graph, not a plausible-looking one."""
    g = builder_for(vuln_dir, cache, language="typescript").build()
    assert g.files == []


def test_skips_node_modules_and_generated_trees(tmp_path, cache):
    d = tmp_path / "proj"
    for sub in ("node_modules/pkg", ".next/server", "src"):
        (d / sub).mkdir(parents=True)
        (d / sub / "index.ts").write_text("export const x = 1;\n")
    g = builder_for(d, cache, language="typescript").build()
    assert [f for f in g.files if f.startswith("src")]
    assert not [f for f in g.files if "node_modules" in f or ".next" in f]


def test_skips_test_and_declaration_files(tmp_path, cache):
    d = tmp_path / "proj"
    d.mkdir()
    (d / "a.ts").write_text("export const a = 1;\n")
    (d / "a.test.ts").write_text("export const b = 1;\n")
    (d / "a.d.ts").write_text("export declare const c: number;\n")
    g = builder_for(d, cache, language="typescript").build()
    assert list(g.files) == ["a.ts"]


# --- Next.js routing -------------------------------------------------------

@pytest.mark.parametrize(
    "rel,expected",
    [
        ("app/page.tsx", "/"),
        ("app/repair/[id]/page.tsx", "/repair/[id]"),
        ("app/api/tools/route.ts", "/api/tools"),
        ("app/blog/[slug]/comments/route.ts", "/blog/[slug]/comments"),
        ("lib/loader.ts", None),
    ],
)
def test_route_from_path(rel, expected):
    assert route_from_path(rel) == expected


def test_app_router_entrypoints_detected(vuln_ts):
    graph, _ = vuln_ts
    routes = {s.name: s.route for s in graph.entrypoints() if s.route}
    assert routes["GET"] == "/api/tools"
    assert routes["POST"] == "/api/tools"
    assert routes["Repair"] == "/repair/[id]"


# --- interprocedural taint -------------------------------------------------

def test_taint_crosses_the_module_boundary(vuln_ts):
    """The whole point: `params.id` in a page reaches `readFileSync` in a library."""
    graph, _ = vuln_ts
    hits = [s for s in graph.slices if s.cwe == "CWE-22"]
    assert hits, "no cross-module path-traversal flow was found"
    sl = hits[0]
    assert sl.file == "lib/guides/loader.ts"
    assert sl.sink == "readFileSync"
    assert sl.symbol_id and graph.symbols[sl.symbol_id].name == "readGuide"


def test_every_entrypoint_reaching_the_sink_is_recorded(vuln_ts):
    graph, _ = vuln_ts
    vias = set()
    for sl in graph.slices:
        vias |= {f for f in sl.flow if f.startswith("via:")}
    assert any("Repair" in v for v in vias)
    assert any("generateMetadata" in v for v in vias)


def test_slice_records_the_injected_parameter_position(vuln_ts):
    """`findUser(db, name)` takes the payload second; guessing would inject into the db."""
    graph, _ = vuln_ts
    sql = [s for s in graph.slices if s.cwe == "CWE-89"]
    assert sql
    by_func = {graph.symbols[s.symbol_id].name: s for s in sql}
    # Both take the collaborator first and the tainted value second.
    assert by_func["findUser"].param_index == 1
    assert by_func["findUser"].param_arity == 2
    assert by_func["wipeTable"].param_index == 1
    assert by_func["wipeTable"].param_arity == 2
    # A single-parameter function injects at 0.
    traversal = [s for s in graph.slices if s.cwe == "CWE-22"]
    assert traversal and traversal[0].param_index == 0


# --- controls --------------------------------------------------------------

def test_defended_typescript_siblings_are_all_dismissed(benign_ts_dir, cfg, cache):
    graph = builder_for(benign_ts_dir, cache, language="typescript").build()
    report = BlueTeam(cfg, cache=cache).analyse(graph, benign_ts_dir, use_llm=False)
    assert not report.findings, [
        f"{f.cwe} {f.title} {f.file}:{f.line}" for f in report.findings
    ]
    assert len(report.dismissed) >= 5
    assert report.summary()["tokens_spent"] == 0


@pytest.mark.parametrize(
    "func,control",
    [
        ("readGuideSafe", "allowlist-guard"),
        ("pingToolSafe", "argv-array"),
        ("findUserSafe", "parameterized-query"),
        ("wipeTableSafe", "allowlist-guard"),
        ("proxyUrlSafe", "host-allowlist"),
    ],
)
def test_each_control_is_recognised_by_name(benign_ts_dir, cfg, cache, func, control):
    graph = builder_for(benign_ts_dir, cache, language="typescript").build()
    hit = [
        s for s in graph.slices
        if graph.symbols[s.symbol_id].name == func and control in (s.sanitizer or "")
    ]
    assert hit, f"{func}: expected control {control!r}, got " + str(
        [s.sanitizer for s in graph.slices if graph.symbols[s.symbol_id].name == func]
    )


def test_path_confined_is_also_recognised(benign_ts_dir, cache):
    """`path.resolve` + `startsWith` is the other correct shape for this control."""
    graph = builder_for(benign_ts_dir, cache, language="typescript").build()
    hit = [
        s for s in graph.slices
        if graph.symbols[s.symbol_id].name == "readGuideConfined"
        and "path-confined" in (s.sanitizer or "")
    ]
    assert hit


def test_zod_validation_counts_as_a_strong_control(tmp_path, cfg, cache):
    """Zod is the idiomatic TS control; it must be recognised without a model.

    The library function alone only produces a parameter summary - a slice appears once a
    route handler feeds it real request data, which is the shape that matters.
    """
    d = tmp_path / "zodproj"
    (d / "lib").mkdir(parents=True)
    (d / "app" / "api" / "x").mkdir(parents=True)
    (d / "lib" / "loader.ts").write_text(
        'import { z } from "zod";\n'
        'import { readFileSync } from "node:fs";\n'
        "const schema = z.string().regex(/^[a-z-]+$/);\n"
        "export function load(id: string) {\n"
        "  const safe = schema.parse(id);\n"
        '  return readFileSync(`/srv/data/${safe}.json`, "utf8");\n'
        "}\n"
    )
    (d / "app" / "api" / "x" / "route.ts").write_text(
        'import { load } from "@/lib/loader";\n'
        "export async function GET(request: Request) {\n"
        "  const url = new URL(request.url);\n"
        '  return load(url.searchParams.get("id") ?? "");\n'
        "}\n"
    )
    graph = builder_for(d, cache, language="typescript").build()
    hits = [s for s in graph.slices if s.cwe == "CWE-22"]
    assert hits, "the interprocedural flow was not joined"
    assert "schema-validated" in (hits[0].sanitizer or ""), hits[0].sanitizer
    report = BlueTeam(cfg, cache=cache).analyse(graph, d, use_llm=False)
    assert not [f for f in report.findings if f.cwe == "CWE-22"]


def test_env_var_lookup_is_not_a_hardcoded_secret(benign_ts_dir, cfg, cache):
    graph = builder_for(benign_ts_dir, cache, language="typescript").build()
    report = BlueTeam(cfg, cache=cache).analyse(graph, benign_ts_dir, use_llm=False)
    assert not [f for f in report.findings if f.cwe == "CWE-798"]


def test_hardcoded_secrets_are_detected(vuln_ts_dir, cfg, cache):
    graph = builder_for(vuln_ts_dir, cache, language="typescript").build()
    report = BlueTeam(cfg, cache=cache).analyse(graph, vuln_ts_dir, use_llm=False)
    secrets = [f for f in report.findings if f.cwe == "CWE-798"]
    assert len(secrets) == 2


def test_weak_hash_detected_only_with_security_context(vuln_ts_dir, tmp_path, cfg, cache):
    gv = builder_for(vuln_ts_dir, cache, language="typescript").build()
    rv = BlueTeam(cfg, cache=cache).analyse(gv, vuln_ts_dir, use_llm=False)
    assert any(f.cwe == "CWE-327" for f in rv.findings), "MD5 in makeToken missed"
    assert any(f.cwe == "CWE-338" for f in rv.findings), "Math.random token missed"

    # MD5 for a content-addressed cache key is not a vulnerability; require security
    # context before flagging it. Built in tmp so no test writes into the repo fixtures.
    d = write_app(tmp_path, (
        'import { createHash } from "node:crypto";\n'
        "export function cacheKey(input: string) {\n"
        '  return createHash("md5").update(input).digest("hex");\n'
        "}\n"
    ), name="hash.ts")
    gb = builder_for(d, cache, language="typescript").build()
    rb = BlueTeam(cfg, cache=cache).analyse(gb, d, use_llm=False)
    assert not [f for f in rb.findings if f.cwe == "CWE-327"], (
        "MD5 used for a cache key is not a vulnerability"
    )


def test_ordinary_methods_are_not_mistaken_for_sinks(tmp_path, cfg, cache):
    """Regression: the suffix matcher turned every `Array.prototype.filter` into a
    Supabase filter-injection finding. Generic method names need a dangerous receiver.

    Found by scanning a real codebase, where `parts.filter(...)` in a scoring helper was
    reported as externally-reachable SQL injection.
    """
    d = write_app(tmp_path, (
        "export function scoreParts(parts: string[], needle: string) {\n"
        "  const matched = parts.filter((p) => p.includes(needle));\n"
        "  const first = matched.find((p) => p.length > 0);\n"
        "  const merged = Object.assign({}, { a: 1 });\n"
        "  return { matched, first, merged };\n"
        "}\n"
    ), name="score.ts")
    graph = builder_for(d, cache, language="typescript").build()
    report = BlueTeam(cfg, cache=cache).analyse(graph, d, use_llm=False)
    assert not report.findings, [
        f"{f.cwe} {f.title} @L{f.line}" for f in report.findings
    ]


def test_database_receiver_still_matches(tmp_path, cfg, cache):
    """The guard must not suppress a genuine `db.query(...)` sink."""
    d = tmp_path / "dbproj"
    (d / "app" / "api" / "u").mkdir(parents=True)
    (d / "lib").mkdir()
    (d / "lib" / "repo.ts").write_text(
        "export type Db = { query: (sql: string) => unknown };\n"
        "export function find(db: Db, name: string) {\n"
        "  return db.query(\"SELECT * FROM u WHERE name = '\" + name + \"'\");\n"
        "}\n"
    )
    (d / "app" / "api" / "u" / "route.ts").write_text(
        'import { find, type Db } from "@/lib/repo";\n'
        "declare const db: Db;\n"
        "export async function GET(request: Request) {\n"
        "  const url = new URL(request.url);\n"
        '  return find(db, url.searchParams.get("name") ?? "");\n'
        "}\n"
    )
    graph = builder_for(d, cache, language="typescript").build()
    hits = [s for s in graph.slices if s.cwe == "CWE-89"]
    assert hits, "db.query with concatenated input was not detected"
    assert hits[0].param_index == 1


def test_bare_fetch_is_still_an_ssrf_sink(vuln_ts):
    """`fetch` is an ordinary word, but the bare global call is the SSRF sink."""
    graph, _ = vuln_ts
    ssrf = [s for s in graph.slices if s.cwe == "CWE-918"]
    assert ssrf, "global fetch() was no longer treated as an SSRF sink"
    assert any(s.sink == "fetch" for s in ssrf)


def test_rendered_pages_are_not_flagged_as_unauthenticated_api(vuln_ts_dir, cfg, cache):
    """A public `page.tsx` is normal; only `route.ts` handlers make this a finding."""
    graph = builder_for(vuln_ts_dir, cache, language="typescript").build()
    report = BlueTeam(cfg, cache=cache).analyse(graph, vuln_ts_dir, use_llm=False)
    auth = [f for f in report.findings if f.cwe == "CWE-862"]
    assert auth, "expected the API route to be flagged"
    assert all("page.tsx" not in f.file for f in auth)


# --- Node harness ----------------------------------------------------------

def _ctx(func="readGuide", index=0, arity=1):
    return TSContext(module_path="/target/lib/guides/loader.ts", func=func,
                     param_index=index, param_arity=arity)


def _finding(cwe="CWE-22"):
    return Finding(id="f", cwe=cwe, title="t", severity=Severity.high, confidence=0.9,
                   file="lib/guides/loader.ts", line=24, symbol_id="s", checker="taint")


def test_every_ts_template_generates_a_complete_harness():
    arsenal = TSArsenal()
    for tpl in TEMPLATES:
        code = arsenal.build(_finding(tpl.cwe), tpl, _ctx()).code
        assert validate(code) is None, tpl.technique
        for marker in ("SPECTRE_IMPACT:", "let ARMED = false", "makeRequestStub",
                       "Module._resolveFilename"):
            assert marker in code, f"{tpl.technique} missing {marker}"


def test_harness_instruments_only_the_invocation_window():
    """Node's module loader calls fs.readFileSync too. Recording it would report a path
    traversal on every single run, whether or not the payload did anything."""
    code = TSArsenal().build(_finding(), TEMPLATES[0], _ctx()).code
    assert "if (ARMED)" in code
    assert "ARMED = true" in code
    arm_at = code.index("ARMED = true")
    load_at = code.index("mod = require(MODULE_PATH)")
    assert arm_at > load_at, "instrumentation armed before the target was imported"


def test_harness_never_stubs_zod():
    """zod IS the control under test; stubbing it would fake the result."""
    code = TSArsenal().build(_finding(), TEMPLATES[0], _ctx()).code
    assert '"zod"' not in code


def test_harness_resolves_the_path_alias():
    code = TSArsenal().build(_finding(), TEMPLATES[0], _ctx()).code
    assert 'request.startsWith("@/")' in code
    assert '"/target/"' in code


def test_payload_is_injected_at_the_right_argument_position():
    code = TSArsenal().build(_finding("CWE-89"),
                             next(t for t in TEMPLATES if t.technique == "tautology-quoted"),
                             _ctx(func="findUser", index=1, arity=2)).code
    assert "const PARAM_INDEX = 1;" in code
    assert "const PARAM_ARITY = 2;" in code


def test_missing_auth_probe_sends_a_request_not_a_payload_string():
    tpl = next(t for t in TEMPLATES if t.technique == "unauth-route-call")
    code = TSArsenal().build(_finding("CWE-862"), tpl, _ctx(func="GET")).code
    assert "makeRequestStub()" in code
    assert "401" in code and "403" in code


def test_static_only_ts_classes_have_templates():
    arsenal = TSArsenal()
    missing = [c for c in STATIC_ONLY_CWES if not arsenal.for_cwe(c)
               and c in ("CWE-798", "CWE-338", "CWE-327")]
    assert not missing, f"unplannable: {missing}"


def test_entropy_harness_is_complete():
    code = build_entropy_poc(_ctx(func="makeToken"))
    assert "@@" not in code, "unsubstituted placeholder"
    assert "SPECTRE_IMPACT:" in code
    assert "distinct" in code


def test_module_path_mapping():
    assert module_path_for("lib/guides/loader.ts") == "/target/lib/guides/loader.ts"
    assert module_path_for("/lib/x.ts") == "/target/lib/x.ts"


def test_validate_catches_unsubstituted_placeholders():
    assert validate("const PAYLOAD = @@PAYLOAD@@;") is not None
    assert validate("const PAYLOAD = 'x';") is None
