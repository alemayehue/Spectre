"""tree-sitter based property-graph construction for TypeScript / JavaScript.

Emits the same `FileGraph` / `CodeGraph` model as the Python builder, so the blue team,
red strategy, ledger, learning loop, and 3D view all work on either language unchanged.

The App Router model drives entrypoint detection: a file under `app/**` named `page.tsx`
or `route.ts` is an HTTP entrypoint, and its `params` / `searchParams` / `Request`
arguments are where attacker-controlled data enters.
"""

from __future__ import annotations

import contextlib
import hashlib
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from .. import taxonomy_ts as tax
from ..cache import PARSER_VERSION, Cache, sha256_file
from ..models import Edge, EdgeKind, Symbol, SymbolKind, TaintSlice, _uid
from .builder import (
    DEFAULT_EXCLUDES,
    FileGraph,
    GraphBuilder,
    _guard_with_reject,
    is_suppressed,
    load_ignore_patterns,
    parse_suppressions,
)

_TS_ERROR: str | None = None
try:
    import tree_sitter_javascript as _tsjs
    import tree_sitter_typescript as _tsts
    from tree_sitter import Language as _Language
    from tree_sitter import Parser as _Parser

    _LANG_TS = _Language(_tsts.language_typescript())
    _LANG_TSX = _Language(_tsts.language_tsx())
    _LANG_JS = _Language(_tsjs.language())

    def _parser_for(name: str) -> _Parser:
        if name.endswith(".tsx") or name.endswith(".jsx"):
            lang = _LANG_TSX if name.endswith(".tsx") else _LANG_JS
        elif name.endswith(".ts"):
            lang = _LANG_TS
        else:
            lang = _LANG_JS
        try:
            return _Parser(lang)
        except TypeError:
            p = _Parser()
            p.set_language(lang)
            return p

except Exception as exc:  # pragma: no cover
    _TS_ERROR = f"{type(exc).__name__}: {exc}"
    _parser_for = None  # type: ignore[assignment]

TS_EXTENSIONS = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}

_SECRET_RES = [re.compile(p) for p in tax.SECRET_ASSIGN_PATTERNS]

# Node types that declare a callable unit.
_FUNC_NODES = {
    "function_declaration", "generator_function_declaration", "arrow_function",
    "function_expression", "method_definition", "generator_function",
}
_DECL_WRAPPERS = {
    "export_statement", "lexical_declaration", "variable_declaration",
    "public_field_definition", "field_definition", "expression_statement",
    "abstract_method_signature",
}
_BLOCK_NODES = {
    "statement_block", "expression_statement", "if_statement", "else_clause",
    "try_statement", "catch_clause", "finally_clause", "for_statement",
    "for_in_statement", "while_statement", "do_statement", "switch_statement",
    "switch_body", "case_clause", "lexical_declaration", "variable_declaration",
    "return_statement", "await_expression", "parenthesized_expression",
}

# Parameter names that carry attacker input in a Next.js / Node handler.
_REQUEST_PARAMS = {"req", "request", "params", "searchParams", "context", "ctx",
                   "event", "req_", "formData", "body", "query"}

_SUBPROCESS_SINKS = ("spawn", "execFile", "execFileSync", "spawnSync")

# Method names that are ordinary programming vocabulary. They only indicate a sink when
# called on a receiver that is known to reach a database, a shell, or the network.
_AMBIGUOUS_TS_METHODS = {
    "raw", "or", "in", "filter", "merge", "random", "compare", "redirect",
    "fetch", "get", "query", "rpc", "eq", "select", "from", "exec", "run",
}
_DANGEROUS_RECEIVERS = {
    "supabase", "db", "database", "pool", "client", "prisma", "knex", "sequelize",
    "sql", "conn", "connection", "axios", "http", "https", "got", "undici",
    "res", "response", "router", "app", "nextResponse", "NextResponse",
}
_FS_NAMES = {
    "readFile", "readFileSync", "writeFile", "writeFileSync", "appendFile",
    "createReadStream", "unlink", "unlinkSync", "rm", "rmSync", "mkdir",
    "copyFile", "rename", "readdir", "readdirSync",
}
_CHILD_NAMES = {"exec", "execSync", "execFile", "execFileSync", "spawn", "spawnSync"}
_CRYPTO_NAMES = {"createHash", "createCipher", "createDecipher"}
_DANGEROUS_JSX_SINKS = {"dangerouslySetInnerHTML"}
# Callable with no receiver at all - a global or a directly imported function. These are
# real sinks even though their names are otherwise ordinary words.
_GLOBAL_SINKS = {"fetch", "redirect", "permanentRedirect", "eval", "deserialize"}


def route_from_path(rel: str) -> str | None:
    """`app/repair/[id]/page.tsx` -> `/repair/[id]`."""
    p = rel.replace("\\", "/")
    if not p.startswith("app/"):
        idx = p.find("/app/")
        if idx < 0:
            return None
        p = p[idx + 1:]
    parts = p.split("/")[1:-1]  # drop the leading "app" and the filename
    if not parts:
        return "/"
    route = "/" + "/".join(parts)
    return route.replace("//", "/")


class TSFileGraph(FileGraph):
    """Same shape as the Python FileGraph; a subclass only so the type reads clearly."""


class TSParserInfo(BaseModel):
    ok: bool = True
    error: str | None = None


class TSGraphBuilder:
    """Builds a property graph over TS/JS sources. Mirrors `GraphBuilder`'s contract."""

    def __init__(self, root: Path, cache: Cache | None = None,
                 excludes: set[str] | None = None):
        self.root = root.resolve()
        self.cache = cache
        self.excludes = (excludes or DEFAULT_EXCLUDES) | {"node_modules", ".next", ".turbo",
                                                          "dist", "out", "coverage",
                                                          ".vercel", ".swc"}
        self.ignore_patterns = load_ignore_patterns(self.root)

    # ---- discovery ---------------------------------------------------------
    def discover(self) -> list[Path]:
        out: list[Path] = []
        for path in sorted(self.root.rglob("*")):
            if path.suffix not in TS_EXTENSIONS or not path.is_file():
                continue
            if any(part in self.excludes for part in path.parts):
                continue
            rel = str(path.relative_to(self.root))
            if self._ignored(rel):
                continue
            # Test and story files are not attack surface.
            stem = path.stem
            if stem.endswith((".test", ".spec", ".stories", ".d")) or stem == "next-env":
                continue
            try:
                if path.stat().st_size > 1_500_000:
                    continue
            except OSError:
                continue
            out.append(path)
        return out

    def _ignored(self, rel: str) -> bool:
        import fnmatch

        for pat in self.ignore_patterns:
            clean = pat.rstrip("/")
            if (fnmatch.fnmatch(rel, clean) or fnmatch.fnmatch(rel, clean + "/*")
                    or fnmatch.fnmatch(rel, "*/" + clean)
                    or fnmatch.fnmatch(rel, "*/" + clean + "/*")
                    or fnmatch.fnmatch(Path(rel).name, clean)):
                return True
        return False

    # ---- build -------------------------------------------------------------
    def build(self):
        from .builder import CodeGraph

        graph = CodeGraph(root=str(self.root), ts_error=_TS_ERROR)
        if _TS_ERROR or _parser_for is None:
            graph.ts_error = _TS_ERROR or "typescript grammars unavailable"
            graph.reindex()
            return graph

        param_sinks: list[dict[str, Any]] = []
        tainted_calls: list[dict[str, Any]] = []
        for path in self.discover():
            rel = str(path.relative_to(self.root))
            try:
                sha = sha256_file(path)
            except OSError:
                continue
            cached = self.cache.get_graph(sha) if self.cache else None
            if cached:
                fg = FileGraph.model_validate(cached)
            else:
                try:
                    src = path.read_bytes()
                except OSError:
                    continue
                fg = self._parse_file(rel, sha, src)
                if self.cache:
                    self.cache.put_graph(sha, rel, fg.model_dump(mode="json"))
            param_sinks.extend(fg.param_sinks)
            tainted_calls.extend(fg.tainted_calls)
            self._merge(graph, fg)

        self._join_interprocedural(graph, param_sinks, tainted_calls)
        GraphBuilder._resolve_calls(graph)
        graph.reindex()
        return graph

    def _join_interprocedural(self, graph, param_sinks: list[dict[str, Any]],
                              tainted_calls: list[dict[str, Any]]) -> None:
        """Propagate taint across call boundaries to a fixpoint.

        A Next.js route handler is a thin wrapper: `params.id` goes into
        `readGuideSync(id)`, and the `readFileSync` sink lives in the library. Neither
        half is a finding on its own. This pass connects them, attributing the result to
        the *callee's* sink so the controls guarding it are the ones reported.

        Names are joined only when unambiguous project-wide. Guessing between two
        same-named functions would manufacture findings, and a missed join is a false
        negative we can see, while a wrong join is a false positive nobody can trust.
        """
        by_name: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for ps in param_sinks:
            if ps.get("func"):
                by_name[ps["func"]].append(ps)

        emitted: set[tuple] = set()
        for _ in range(6):  # fixpoint cap; deeper chains are rare and would be noise
            added = False
            for call in tainted_calls:
                callee = call["callee"].rsplit(".", 1)[-1]
                candidates = by_name.get(callee)
                if not candidates:
                    continue
                if len({ps["func"] for ps in candidates}) > 1:
                    continue  # ambiguous name: refuse to guess
                matches = [ps for ps in candidates if ps["param"] == call["arg"]]
                if not matches:
                    continue
                caller_sym = graph.symbols.get(call["caller"])
                origin = call["origin"]

                if origin.startswith("param:"):
                    # Taint arrives via the caller's own parameter: extend the summary
                    # upwards so a further caller can complete the chain.
                    if caller_sym is None:
                        continue
                    try:
                        k = int(origin.split(":", 1)[1])
                    except (ValueError, IndexError):
                        continue
                    for ps in matches:
                        key = ("up", caller_sym.id, k, ps["cwe"], ps["file"], ps["sink_line"])
                        if key in emitted:
                            continue
                        emitted.add(key)
                        entry = {**ps, "file": caller_sym.file, "func": caller_sym.name,
                                 "symbol": caller_sym.id, "param": k}
                        by_name[caller_sym.name].append(entry)
                        added = True
                    continue

                for ps in matches:
                    key = ("slice", ps["file"], ps["sink_line"], ps["cwe"], call["caller"])
                    if key in emitted:
                        continue
                    emitted.add(key)
                    added = True
                    graph.slices.append(self._inter_slice(graph, ps, call, origin))

            if not added:
                break

    def _inter_slice(self, graph, ps: dict[str, Any], call: dict[str, Any],
                     origin: str) -> TaintSlice:
        """Build a slice for an interprocedural flow, reading the callee's own source so
        the reported lines are the ones a developer must change."""
        rel = ps["file"]
        lines: list[str] = []
        with contextlib.suppress(OSError):
            lines = (self.root / rel).read_text(errors="replace").split("\n")
        ln = int(ps.get("sink_line") or 1)
        lo, hi = max(0, ln - 9), min(len(lines), ln + 3)
        caller_sym = graph.symbols.get(call["caller"])
        via = caller_sym.qualified if caller_sym else call["caller"]
        flow = list(dict.fromkeys([*(ps.get("flow") or []), f"via:{via}"]))
        controls = list(ps.get("controls") or [])
        callee_sym = graph.symbols.get(ps.get("symbol", ""))
        return TaintSlice(
            id=_uid("slice", rel, ps.get("symbol", ""), ln, ps.get("sink", ""), origin, via),
            file=rel, symbol_id=ps.get("symbol", ""), source=origin,
            sink=ps.get("sink", ""), source_line=int(call.get("line") or 0),
            sink_line=ln, cwe=ps["cwe"],
            lines=[(i + 1, lines[i]) for i in range(lo, hi)],
            flow=flow, sanitized=bool(controls),
            sanitizer=",".join(controls) if controls else None,
            # The red team calls this function directly, so it must know which argument
            # position to inject into and how many to supply.
            param_index=int(ps.get("param", 0)),
            param_arity=len(callee_sym.params) if callee_sym else None,
        )

    def _merge(self, graph, fg: FileGraph) -> None:
        graph.files.append(fg.path)
        graph.file_sha[fg.path] = fg.sha
        graph.loc += fg.loc
        graph.edges.extend(fg.edges)
        graph.slices.extend(fg.slices)
        graph.literals.extend(fg.literals)
        if fg.suppressions:
            graph.suppressions[fg.path] = fg.suppressions
        for s in fg.symbols:
            graph.symbols[s.id] = s

    # ---- parsing -----------------------------------------------------------
    def _parse_file(self, rel: str, sha: str, src: bytes) -> FileGraph:
        text = src.decode("utf-8", "replace")
        fg = FileGraph(path=rel, sha=sha, loc=text.count("\n") + 1)
        fg.suppressions = {ln: sorted(c) for ln, c in parse_suppressions(text).items()}
        try:
            tree = _parser_for(rel).parse(src)
        except Exception as exc:
            fg.parse_error = f"{type(exc).__name__}: {exc}"
            return fg

        module_name = self._module_name(rel)
        mod_id = _uid("sym", rel, "module")
        base = Path(rel)
        is_page = base.name in tax.PAGE_FILENAMES
        is_route = base.name in tax.ROUTE_FILENAMES
        route = route_from_path(rel) if (is_page or is_route) else None
        fg.symbols.append(Symbol(
            id=mod_id, name=base.stem, qualified=module_name, kind=SymbolKind.module,
            file=rel, line_start=1, line_end=fg.loc,
            is_entrypoint=bool(is_page or is_route), entrypoint_kind="http" if route else None,
            route=route,
        ))

        ctx = _FileCtx(
            fg=fg, src=src, text=text, rel=rel, module_name=module_name,
            is_page=is_page, is_route=is_route, route=route,
        )
        self._walk_statements(ctx, tree.root_node, mod_id, [])
        self._scan_literals(ctx)
        return fg

    @staticmethod
    def _module_name(rel: str) -> str:
        return rel.replace("\\", "/").removesuffix(".tsx").removesuffix(".ts") \
                  .removesuffix(".jsx").removesuffix(".js").removesuffix(".mjs") \
                  .removesuffix(".cjs").replace("/", ".")

    # ---- traversal ---------------------------------------------------------
    def _walk_statements(self, ctx: _FileCtx, node, parent_id: str,
                         class_stack: list[str]) -> None:
        for child in node.children:
            t = child.type
            if t in _FUNC_NODES:
                self._handle_function(ctx, child, parent_id, class_stack, None)
            elif t == "class_declaration":
                self._handle_class(ctx, child, parent_id, class_stack)
            elif t in _DECL_WRAPPERS:
                self._handle_wrapper(ctx, child, parent_id, class_stack)
            elif t == "import_statement":
                self._collect_import(ctx, child, parent_id)
            elif t in _BLOCK_NODES:
                self._walk_statements(ctx, child, parent_id, class_stack)

    def _handle_wrapper(self, ctx: _FileCtx, node, parent_id: str,
                        class_stack: list[str]) -> None:
        """`export function f(){}`, `const f = () => {}`, `export default f`."""
        exported = node.type == "export_statement"
        is_default = any(c.type == "default" for c in node.children)

        for child in node.children:
            if child.type in _FUNC_NODES:
                name = self._declared_name(node, ctx) or (
                    "default" if is_default else None
                )
                self._handle_function(ctx, child, parent_id, class_stack, name,
                                      exported=exported, is_default=is_default)
            elif child.type == "class_declaration":
                self._handle_class(ctx, child, parent_id, class_stack)
            elif child.type in ("lexical_declaration", "variable_declaration"):
                for decl in child.children:
                    if decl.type != "variable_declarator":
                        continue
                    name_node = decl.child_by_field_name("name")
                    value_node = decl.child_by_field_name("value")
                    if name_node is None or value_node is None:
                        continue
                    name = GraphBuilder._text(ctx.src, name_node)
                    if value_node.type in _FUNC_NODES:
                        self._handle_function(ctx, value_node, parent_id, class_stack,
                                              name, exported=exported,
                                              is_default=is_default)
                    elif value_node.type == "call_expression":
                        # `const handler = withAuth(fn)` - still an entrypoint candidate.
                        inner = self._unwrap_call(value_node, ctx)
                        if inner is not None and inner.type in _FUNC_NODES:
                            self._handle_function(ctx, inner, parent_id, class_stack,
                                                  name, exported=exported,
                                                  is_default=is_default)
            elif child.type == "identifier" and is_default:
                # `export default RepairPage;` - the name resolves to a symbol we already
                # saw, so record the default-export edge for entrypoint classification.
                ctx.default_export_alias = GraphBuilder._text(ctx.src, child)

    @staticmethod
    def _unwrap_call(node, ctx: _FileCtx):
        args = GraphBuilder._args_node(node)
        if args is None:
            return None
        for a in args.children:
            if a.type in _FUNC_NODES:
                return a
            if a.type == "identifier":
                return a  # caller resolves the named function separately
        return None

    @staticmethod
    def _declared_name(node, ctx: _FileCtx) -> str | None:
        for child in node.children:
            if child.type in _FUNC_NODES:
                nm = child.child_by_field_name("name")
                if nm is not None:
                    return GraphBuilder._text(ctx.src, nm)
        return None

    def _handle_class(self, ctx: _FileCtx, node, parent_id: str,
                      class_stack: list[str]) -> None:
        name_node = node.child_by_field_name("name")
        name = GraphBuilder._text(ctx.src, name_node) if name_node is not None else "<anon>"
        qual = f"{ctx.module_name}.{name}"
        sid = _uid("sym", ctx.rel, qual, "class")
        ctx.fg.symbols.append(Symbol(
            id=sid, name=name, qualified=qual, kind=SymbolKind.class_, file=ctx.rel,
            line_start=node.start_point[0] + 1, line_end=node.end_point[0] + 1,
            signature=f"class {name}",
        ))
        ctx.fg.edges.append(Edge(src=parent_id, dst=sid, kind=EdgeKind.contains,
                                 file=ctx.rel, line=node.start_point[0] + 1))
        body = GraphBuilder._child_by_type(node, "class_body")
        if body is not None:
            for child in body.children:
                if child.type in ("method_definition", "public_field_definition"):
                    self._handle_function(ctx, child, sid, [*class_stack, name], None)

    def _handle_function(self, ctx: _FileCtx, node, parent_id: str,
                         class_stack: list[str], name_override: str | None,
                         *, exported: bool = False, is_default: bool = False) -> None:
        name_node = node.child_by_field_name("name")
        name = name_override or (
            GraphBuilder._text(ctx.src, name_node) if name_node is not None else None
        )
        if not name:
            return
        prefix = f"{ctx.module_name}." + (".".join(class_stack) + "." if class_stack else "")
        qual = f"{prefix}{name}"
        kind = SymbolKind.method if class_stack else SymbolKind.function
        sid = _uid("sym", ctx.rel, qual, kind.value)

        params_node = node.child_by_field_name("parameters")
        params, destructured = self._extract_params(ctx, params_node)
        body = node.child_by_field_name("body")
        if body is None:
            body = GraphBuilder._child_by_type(node, "statement_block")
        body_text = GraphBuilder._text(ctx.src, body) if body is not None else ""
        sig = GraphBuilder._text(ctx.src, node).split("{")[0].replace("\n", " ").strip()[:300]

        entry_kind, route, is_handler = self._classify_entrypoint(
            ctx, name, exported, is_default, params, destructured, body_text
        )
        has_auth = any(p in body_text for p in tax.AUTH_GUARD_PATTERNS)

        decorators: list[str] = []
        ctx.fg.symbols.append(Symbol(
            id=sid, name=name, qualified=qual, kind=kind, file=ctx.rel,
            line_start=node.start_point[0] + 1, line_end=node.end_point[0] + 1,
            signature=sig, decorators=decorators, is_async=bool(
                re.search(r"\basync\b", sig)
            ),
            doc=(self._leading_doc(ctx, node) or "")[:400],
            is_entrypoint=is_handler, entrypoint_kind=entry_kind, route=route,
            has_auth_decorator=has_auth, params=params,
            body_sha=hashlib.sha256(body_text.encode()).hexdigest()[:16],
        ))
        ctx.fg.edges.append(Edge(src=parent_id, dst=sid, kind=EdgeKind.contains,
                                 file=ctx.rel, line=node.start_point[0] + 1))
        if is_default:
            ctx.default_exports.append(sid)
        if name in tax.HTTP_VERB_EXPORTS and exported:
            ctx.http_verb_exports.append(sid)

        if body is not None:
            self._collect_calls(ctx, body, sid)
            self._taint_analyse(ctx, sid, body, is_handler, params, destructured)

    @staticmethod
    def _leading_doc(ctx: _FileCtx, node) -> str | None:
        """The block comment immediately above a declaration."""
        prev = node.prev_named_sibling
        if prev is not None and prev.type == "comment":
            return GraphBuilder._text(ctx.src, prev).strip("/* \n")[:400]
        return None

    def _extract_params(self, ctx: _FileCtx, params_node) -> tuple[list[str], list[str]]:
        """Return (positional param names, destructured property names)."""
        names: list[str] = []
        destructured: list[str] = []
        if params_node is None:
            return names, destructured
        for p in params_node.children:
            if p.type in (",", "(", ")", "required_parameter", "optional_parameter"):
                target = p if p.type in ("required_parameter", "optional_parameter") else None
                if target is None:
                    continue
                pat = target.child_by_field_name("pattern") or target
                self._collect_param_names(ctx, pat, names, destructured)
            elif p.type in ("identifier", "object_pattern", "array_pattern",
                            "assignment_pattern", "rest_pattern"):
                self._collect_param_names(ctx, p, names, destructured)
        return names, destructured

    def _collect_param_names(self, ctx: _FileCtx, node, names: list[str],
                             destructured: list[str]) -> None:
        if node is None:
            return
        if node.type == "identifier":
            names.append(GraphBuilder._text(ctx.src, node))
            return
        if node.type == "object_pattern":
            for c in node.children:
                if c.type in ("shorthand_property_identifier_pattern",
                              "shorthand_property_identifier"):
                    txt = GraphBuilder._text(ctx.src, c)
                    names.append(txt)
                    destructured.append(txt)
                elif c.type == "pair_pattern":
                    key = c.child_by_field_name("key")
                    val = c.child_by_field_name("value")
                    if val is not None and val.type == "identifier":
                        names.append(GraphBuilder._text(ctx.src, val))
                        destructured.append(GraphBuilder._text(ctx.src, val))
                    elif key is not None:
                        names.append(GraphBuilder._text(ctx.src, key))
                elif c.type == "assignment_pattern":
                    left = c.child_by_field_name("left")
                    self._collect_param_names(ctx, left, names, destructured)
                elif c.type == "rest_pattern":
                    for g in c.children:
                        self._collect_param_names(ctx, g, names, destructured)
            return
        if node.type == "array_pattern":
            for c in node.children:
                self._collect_param_names(ctx, c, names, destructured)
            return
        if node.type == "assignment_pattern":
            self._collect_param_names(ctx, node.child_by_field_name("left"), names, destructured)
        if node.type == "rest_pattern":
            for c in node.children:
                self._collect_param_names(ctx, c, names, destructured)

    # ---- entrypoint classification ----------------------------------------
    def _classify_entrypoint(
        self, ctx: _FileCtx, name: str, exported: bool, is_default: bool,
        params: list[str], destructured: list[str], body_text: str,
    ) -> tuple[str | None, str | None, bool]:
        # route.ts: an exported HTTP verb is a handler.
        if ctx.is_route and name in tax.HTTP_VERB_EXPORTS:
            return "http", ctx.route, True
        # page/layout: the default export, or a component receiving params/searchParams.
        if ctx.is_page:
            receives_ctx = bool(
                {"params", "searchParams"} & set(destructured)
                or {"params", "searchParams"} & set(params)
            )
            if is_default or receives_ctx:
                return "http", ctx.route, True
        # Any function that destructures params/searchParams is a handler regardless of
        # file naming, which catches `app/*/route.ts` helpers and custom servers.
        if {"params", "searchParams"} & set(destructured):
            return "http", ctx.route, True
        # Express-style handlers.
        if params and params[0] in ("req", "request") and len(params) >= 2:
            return "http", None, True
        if exported and name in ("handler", "middleware", "action", "serverAction"):
            return "http", None, True
        if name in ("main", "run", "cli", "handler", "lambda"):
            return "cli", None, True
        return None, None, False

    # ---- calls -------------------------------------------------------------
    def _collect_calls(self, ctx: _FileCtx, body, sid: str) -> None:
        for node in GraphBuilder._iter(body):
            if node.type != "call_expression":
                continue
            callee = self._callee_name(node, ctx)
            if not callee:
                continue
            # `createHash` is only weak for certain algorithms, and the algorithm is an
            # argument rather than part of the callee name. Bake it into the edge so the
            # crypto checker can tell MD5 from SHA-256 without re-parsing the call.
            if callee.rsplit(".", 1)[-1] == "createHash":
                args = GraphBuilder._args_node(node)
                if args is not None:
                    atext = GraphBuilder._text(ctx.src, args).lower()
                    for weak in ("md5", "sha1", "md4", "ripemd160"):
                        if f'"{weak}"' in atext or f"'{weak}'" in atext:
                            callee = f"{callee}:{weak}"
                            break
            ctx.fg.edges.append(Edge(
                src=sid, dst=f"call::{callee}", kind=EdgeKind.call, file=ctx.rel,
                line=node.start_point[0] + 1, resolved=False,
            ))

    @staticmethod
    def _callee_name(call_node, ctx: _FileCtx) -> str:
        fn = call_node.child_by_field_name("function")
        if fn is None:
            return ""
        if fn.type == "identifier":
            return GraphBuilder._text(ctx.src, fn)
        if fn.type == "member_expression":
            obj = fn.child_by_field_name("object")
            prop = fn.child_by_field_name("property")
            o = GraphBuilder._text(ctx.src, obj) if obj is not None else ""
            p = GraphBuilder._text(ctx.src, prop) if prop is not None else ""
            # Collapse to the last two components so `a.b.fs.readFile` matches `fs.readFile`.
            o = o.split("(")[0].strip()
            tail = o.rsplit(".", 1)[-1] if o else ""
            return f"{tail}.{p}" if tail and p else (p or tail)
        if fn.type == "call_expression":
            return ""
        return GraphBuilder._text(ctx.src, fn)

    def _collect_import(self, ctx: _FileCtx, node, parent_id: str) -> None:
        GraphBuilder._text(ctx.src, node)
        src_node = GraphBuilder._child_by_type(node, "string")
        module = GraphBuilder._text(ctx.src, src_node).strip("'\"") if src_node else ""
        ctx.fg.imports.append((module, node.start_point[0] + 1))
        ctx.imported_modules[module] = ctx.imported_modules.get(module, 0) + 1
        # Record what was imported from where, so `readFileSync` can be attributed to fs.
        names: list[str] = []
        clause = GraphBuilder._child_by_type(node, "import_clause")
        if clause is not None:
            for c in clause.children:
                if c.type == "identifier":
                    names.append(GraphBuilder._text(ctx.src, c))
                elif c.type == "named_imports":
                    for g in c.children:
                        if g.type == "import_specifier":
                            nm = g.child_by_field_name("name") or g.child_by_field_name("alias")
                            if nm is not None:
                                names.append(GraphBuilder._text(ctx.src, nm))
                elif c.type == "namespace_import":
                    for g in c.children:
                        if g.type == "identifier":
                            names.append(GraphBuilder._text(ctx.src, g))
        for n in names:
            ctx.import_origins[n] = module
        ctx.fg.edges.append(Edge(
            src=parent_id, dst=f"module::{module}", kind=EdgeKind.import_,
            file=ctx.rel, line=node.start_point[0] + 1, resolved=False,
        ))

    # ---- taint analysis ----------------------------------------------------
    def _taint_analyse(self, ctx: _FileCtx, sid: str, body, is_handler: bool,
                       params: list[str], destructured: list[str]) -> None:
        src, fg = ctx.src, ctx.fg
        tainted: dict[str, str] = {}
        lines = ctx.text.split("\n")
        # Every parameter is a candidate taint root, tagged with its position. Inside a
        # handler the request-bearing ones get a genuine origin instead, so their flows
        # are reported directly; everywhere else the `param:<i>` tag is what lets the
        # join pass decide later whether real taint ever reaches this argument.
        for i, p in enumerate(params):
            if is_handler and (p in _REQUEST_PARAMS or p in destructured):
                tainted[p] = f"http-parameter:{p}"
            else:
                tainted[p] = f"param:{i}"

        for node in GraphBuilder._iter(body):
            t = node.type

            if t in ("lexical_declaration", "variable_declaration"):
                for decl in node.children:
                    if decl.type != "variable_declarator":
                        continue
                    name_node = decl.child_by_field_name("name")
                    value_node = decl.child_by_field_name("value")
                    if name_node is None or value_node is None:
                        continue
                    vtext = GraphBuilder._text(src, value_node)
                    origin = self._taint_origin(ctx, vtext, value_node, tainted)
                    if origin:
                        for nm in self._assigned_names(ctx, name_node):
                            tainted[nm] = origin
                    else:
                        for nm in self._assigned_names(ctx, name_node):
                            tainted.pop(nm, None)
                continue

            if t == "assignment_expression":
                left = node.child_by_field_name("left")
                right = node.child_by_field_name("right")
                if left is None or right is None:
                    continue
                rtext = GraphBuilder._text(src, right)
                ltext = GraphBuilder._text(src, left)
                if ltext.endswith((".innerHTML", ".outerHTML")) or ltext in (
                    "innerHTML", "outerHTML"
                ):
                    origin = self._taint_origin(ctx, rtext, right, tainted)
                    if origin:
                        self._record_sink(ctx, sid, origin, "innerHTML",
                                          {"cwe": "CWE-79", "title": "DOM XSS via innerHTML",
                                           "sev": "high"},
                                          lines, node.start_point[0] + 1, tainted, body, node)
                    continue
                origin = self._taint_origin(ctx, rtext, right, tainted)
                if origin:
                    for nm in self._assigned_names(ctx, left):
                        tainted[nm] = origin
                continue

            if t == "augmented_assignment_expression":
                left = node.child_by_field_name("left")
                right = node.child_by_field_name("right")
                if left is None or right is None:
                    continue
                origin = self._taint_origin(ctx, GraphBuilder._text(src, right), right, tainted)
                if origin:
                    for nm in self._assigned_names(ctx, left):
                        tainted.setdefault(nm, origin)
                continue

            if t != "call_expression":
                continue

            callee = self._callee_name(node, ctx)
            if not callee:
                continue
            self._record_call(ctx, sid, callee, node, tainted, body)
            sink = self._match_sink(callee, ctx, node)
            if not sink:
                continue
            args = GraphBuilder._args_node(node)
            if args is None:
                continue
            arg_text = GraphBuilder._text(src, args)
            direct = self._source_in_text(arg_text)
            via_var = self._refs_tainted(arg_text, tainted)
            if not (direct or via_var):
                continue
            origin = direct or next(
                (tainted[v] for v in tainted if re.search(rf"\b{re.escape(v)}\b", arg_text)),
                "unknown",
            )
            self._record_sink(ctx, sid, origin, callee, sink, lines,
                              node.start_point[0] + 1, tainted, body, node)

        # JSX attribute sinks: dangerouslySetInnerHTML is an attribute, not a call.
        for node in GraphBuilder._iter(body):
            if node.type != "jsx_attribute":
                continue
            nm = node.child_by_field_name("name")
            attr = GraphBuilder._text(src, nm) if nm is not None else ""
            if attr != "dangerouslySetInnerHTML":
                continue
            ln = node.start_point[0] + 1
            if is_suppressed(fg.suppressions, ln, "CWE-79"):
                continue
            controls = self._controls(ctx, "CWE-79", "dangerouslySetInnerHTML", node, body,
                                      GraphBuilder._text(src, node))
            meta = {"cwe": "CWE-79", "title": "DOM XSS via dangerouslySetInnerHTML",
                    "sev": "critical"}
            # A JSX attribute fed by a prop is a parameter-derived sink, so it becomes a
            # summary entry rather than an immediate finding.
            self._route_sink(ctx, sid, "param:0", "dangerouslySetInnerHTML", meta,
                             lines, ln, sorted(tainted), controls)

    def _record_call(self, ctx: _FileCtx, sid: str, callee: str, node,
                     tainted: dict[str, str], body) -> None:
        """Record which argument positions of a call carry taint, and from where."""
        if not tainted:
            return
        args = GraphBuilder._args_node(node)
        if args is None:
            return
        positional = [a for a in args.children if a.type not in (",", "(", ")")
                      and a.type != "comment"]
        for idx, arg in enumerate(positional):
            atext = GraphBuilder._text(ctx.src, arg)
            direct = self._source_in_text(atext)
            if direct:
                origin = direct
            else:
                hit = next(
                    (tainted[v] for v in tainted
                     if re.search(rf"\b{re.escape(v)}\b", atext)), None
                )
                if not hit:
                    continue
                origin = hit
            ctx.fg.tainted_calls.append({
                "caller": sid, "callee": callee, "arg": idx, "origin": origin,
                "line": node.start_point[0] + 1,
            })

    def _record_sink(self, ctx: _FileCtx, sid: str, origin: str, callee: str,
                     sink: dict, lines: list[str], ln: int, tainted: dict[str, str],
                     body, node) -> None:
        if is_suppressed(ctx.fg.suppressions, ln, sink["cwe"]):
            return
        controls = self._controls(ctx, sink["cwe"], callee, node, body,
                                  GraphBuilder._text(ctx.src, node))
        self._route_sink(ctx, sid, origin, callee, sink, lines, ln,
                         sorted(set(tainted)), controls)

    def _route_sink(self, ctx: _FileCtx, sid: str, origin: str, callee: str,
                    sink: dict, lines: list[str], ln: int, flow: list[str],
                    controls: list[str]) -> None:
        """A sink fed by a parameter becomes a summary; a sink fed by a real source
        becomes a finding immediately."""
        if origin.startswith("param:"):
            try:
                idx = int(origin.split(":", 1)[1])
            except (ValueError, IndexError):
                return
            sym = next((s for s in ctx.fg.symbols if s.id == sid), None)
            ctx.fg.param_sinks.append({
                "file": ctx.rel, "func": sym.name if sym else "", "symbol": sid,
                "param": idx, "cwe": sink["cwe"], "sink": callee, "sink_line": ln,
                "title": sink.get("title", callee), "sev": sink.get("sev", "high"),
                "controls": controls, "flow": flow,
            })
            return
        ctx.fg.slices.append(TaintSlice(
            id=_uid("slice", ctx.rel, sid, ln, callee, origin),
            file=ctx.rel, symbol_id=sid, source=origin, sink=callee,
            source_line=0, sink_line=ln, cwe=sink["cwe"],
            lines=[(i + 1, lines[i]) for i in range(max(0, ln - 9),
                                                    min(len(lines), ln + 3))],
            flow=flow, sanitized=bool(controls),
            sanitizer=",".join(controls) if controls else None,
        ))

    def _emit_slice(self, ctx: _FileCtx, sid: str, origin: str, callee: str,
                    sink: dict, lines: list[str], ln: int, tainted: dict[str, str],
                    body, node) -> None:
        if is_suppressed(ctx.fg.suppressions, ln, sink["cwe"]):
            return
        call_text = GraphBuilder._text(ctx.src, node)
        controls = self._controls(ctx, sink["cwe"], callee, node, body, call_text)
        ctx.fg.slices.append(self._make_slice(
            ctx, sid, origin, callee, sink, lines, ln, sorted(set(tainted)), controls
        ))

    def _make_slice(self, ctx: _FileCtx, sid: str, source: str, sink: str,
                    sink_meta: dict, lines: list[str], sink_line: int,
                    flow: list[str], controls: list[str]) -> TaintSlice:
        return TaintSlice(
            id=_uid("slice", ctx.rel, sid, sink_line, sink, source),
            file=ctx.rel, symbol_id=sid, source=source, sink=sink,
            source_line=0, sink_line=sink_line, cwe=sink_meta["cwe"],
            lines=[(i + 1, lines[i]) for i in range(max(0, sink_line - 9),
                                                    min(len(lines), sink_line + 3))],
            flow=flow, sanitized=bool(controls),
            sanitizer=",".join(controls) if controls else None,
        )

    # ---- matchers ----------------------------------------------------------
    def _taint_origin(self, ctx: _FileCtx, text: str, node, tainted: dict[str, str]):
        direct = self._source_in_text(text)
        if direct:
            return direct
        if self._refs_tainted(text, tainted):
            return next(
                (tainted[v] for v in tainted if re.search(rf"\b{re.escape(v)}\b", text)),
                "propagated",
            )
        # `await params` / destructuring from a tainted object propagates taint.
        if node is not None and node.type == "await_expression":
            inner = GraphBuilder._text(ctx.src, node)
            if self._refs_tainted(inner, tainted):
                return next(
                    (tainted[v] for v in tainted if re.search(rf"\b{re.escape(v)}\b", inner)),
                    "propagated",
                )
        return None

    @staticmethod
    def _source_in_text(text: str) -> str | None:
        if not text:
            return None
        for key, label in tax.SOURCES.items():
            if key.endswith("()"):
                if re.search(rf"(?<![\w.]){re.escape(key[:-2])}\s*\(", text):
                    return f"{label}:{key}"
            elif "." in key:
                if key in text:
                    return f"{label}:{key}"
            elif re.search(rf"(?<![\w.]){re.escape(key)}\b", text):
                return f"{label}:{key}"
        return None

    @staticmethod
    def _refs_tainted(text: str, tainted: dict[str, str]) -> bool:
        return any(re.search(rf"\b{re.escape(v)}\b", text) for v in tainted)

    @staticmethod
    def _assigned_names(ctx: _FileCtx, node) -> list[str]:
        if node is None:
            return []
        if node.type == "identifier":
            return [GraphBuilder._text(ctx.src, node)]
        if node.type == "object_pattern":
            out = []
            for c in node.children:
                if c.type in ("shorthand_property_identifier_pattern",
                              "shorthand_property_identifier"):
                    out.append(GraphBuilder._text(ctx.src, c))
                elif c.type == "pair_pattern":
                    v = c.child_by_field_name("value")
                    if v is not None and v.type == "identifier":
                        out.append(GraphBuilder._text(ctx.src, v))
                elif c.type == "assignment_pattern":
                    left = c.child_by_field_name("left")
                    if left is not None and left.type == "identifier":
                        out.append(GraphBuilder._text(ctx.src, left))
            return out
        if node.type == "array_pattern":
            return [GraphBuilder._text(ctx.src, c) for c in node.children
                    if c.type == "identifier"]
        if node.type in ("member_expression", "subscript_expression"):
            obj = node.child_by_field_name("object")
            if obj is not None and obj.type == "identifier":
                return [GraphBuilder._text(ctx.src, obj)]
        if node.type == "assignment_pattern":
            return TSGraphBuilder._assigned_names(ctx, node.child_by_field_name("left"))
        return []

    def _match_sink(self, callee: str, ctx: _FileCtx, node) -> dict | None:
        """Resolve a callee to a sink, using import origins to disambiguate.

        `readFile` alone is ambiguous; knowing it was imported from `node:fs` is what makes
        it a filesystem sink rather than a same-named method on some other object.

        Generic method names are rejected *before* any suffix matching. The suffix loop
        would otherwise turn every `Array.prototype.filter` in the codebase into a
        Supabase filter-injection finding, which is exactly the kind of noise that gets a
        security tool ignored.
        """
        if not callee:
            return None
        head = callee.split(".")[0]
        origin = ctx.import_origins.get(head, "")
        tail = callee.rsplit(".", 1)[-1]
        receiver = callee[: -(len(tail) + 1)] if "." in callee else ""

        # 1. Exact, fully-qualified match always wins.
        if callee in tax.SINKS:
            return tax.SINKS[callee]

        # 2. Generic method names need a known-dangerous receiver. Without one, `.filter`,
        #    `.get`, `.query`, `.raw`, `.or`, `.merge`, `.random` are ordinary code.
        #    A bare call with no receiver at all is a global or imported function, which is
        #    a different case: `fetch(url)` and `redirect(loc)` are the real sinks.
        if tail in _AMBIGUOUS_TS_METHODS:
            if not receiver:
                return tax.SINKS.get(tail) if tail in _GLOBAL_SINKS else None
            if receiver.split(".")[-1] in _DANGEROUS_RECEIVERS:
                return tax.SINKS.get(tail)
            return None

        # 3. Suffix match for distinctive dotted names (child_process.exec, ...).
        for key, meta in tax.SINKS.items():
            if "." in key and callee.endswith("." + key):
                return meta

        # 4. Bare-name match, only when the import origin confirms the module.
        if tail in _FS_NAMES and ("node:fs" in origin or "fs" in origin or origin == ""):
            return tax.SINKS.get(tail)
        if tail in _CHILD_NAMES and ("child_process" in origin or origin == ""):
            return tax.SINKS.get(tail)
        if tail in _CRYPTO_NAMES and "crypto" in origin:
            return tax.SINKS.get(tail)
        if tail in ("eval", "Function") and not origin:
            return tax.SINKS.get(tail)
        if tail in _DANGEROUS_JSX_SINKS:
            return tax.SINKS.get(tail)
        # Distinctive long names are safe to match on their own.
        meta = tax.SINKS.get(tail)
        if meta and len(tail) >= 8:
            return meta
        return None

    # ---- controls ----------------------------------------------------------
    def _controls(self, ctx: _FileCtx, cwe: str, callee: str, node, body,
                  call_text: str) -> list[str]:
        src = ctx.src
        body_text = GraphBuilder._text(src, body)
        prefix = body_text[: max(0, node.start_byte - body.start_byte)]
        args = GraphBuilder._args_node(node) if node.type == "call_expression" else None
        arg_text = GraphBuilder._text(src, args) if args is not None else call_text
        found: list[str] = []

        # Zod / schema validation anywhere before the sink.
        if re.search(r"\.(?:parse|safeParse|parseAsync)\s*\(", prefix) or re.search(
            r"\bz\.(?:object|string|number|enum|union|array)\s*\(", prefix
        ):
            found.append("schema-validated")

        if cwe == "CWE-89":
            if re.search(r"\$queryRaw\s*`|\$executeRaw\s*`", call_text):
                found.append("prisma-tagged-template")
            if re.search(r"\$\d+|'\?'|\?", arg_text) and re.search(r",\s*[\[\(]", arg_text):
                found.append("parameterized-query")
            if re.search(r"f['\"]|`.*\$\{|\.concat\(|\+\s*\w", arg_text) and \
                    "prisma-tagged-template" not in found:
                found = [c for c in found if c != "parameterized-query"]

        if cwe == "CWE-78":
            tail = callee.rsplit(".", 1)[-1]
            if tail in _SUBPROCESS_SINKS:
                # The execFile/spawn family never invokes a shell unless explicitly asked
                # to, and the argument array is the *second* parameter - checking whether
                # the first argument starts with `[` misses every correct call site.
                if not re.search(r"shell\s*:\s*true", call_text):
                    found.append("argv-array")
            elif arg_text.lstrip().startswith("[") and not re.search(
                r"""\[\s*['"](?:ba|z|da|k)?sh['"]|\[\s*['"](?:cmd|powershell|node|python)['"]""",
                arg_text,
            ):
                found.append("argv-array")

        if cwe == "CWE-22":
            if re.search(r"\bpath\.(?:resolve|normalize)\b", prefix) and re.search(
                r"\.startsWith\s*\(", prefix
            ):
                found.append("path-confined")
            if re.search(r"\bpath\.basename\b", prefix):
                found.append("basename-only")
            if re.search(r"\bpath\.relative\b", prefix) and re.search(r"\.\.", prefix):
                found.append("path-confined")

        if cwe in ("CWE-918", "CWE-601"):
            if re.search(r"\bnew URL\s*\(", prefix) and re.search(
                r"\.(?:hostname|host|origin|protocol)\b", prefix
            ):
                found.append("scheme-or-host-checked")
            if re.search(r"ALLOWED|ALLOW_LIST|allowlist|whitelist", body_text[:400] + prefix):
                found.append("host-allowlist")

        if cwe == "CWE-347" and re.search(r"algorithms\s*:", call_text + prefix):
            found.append("algorithms-pinned")

        # Generic guards.
        if _guard_with_reject(prefix, r"\.includes\s*\(|\.indexOf\s*\(|\.has\s*\(|\bswitch\s*\("):
            found.append("allowlist-guard")
        if _guard_with_reject(prefix, r"\.(?:test|match)\s*\(|RegExp\s*\("):
            found.append("regex-validation")
        if _guard_with_reject(prefix, r"\.length\s*[<>]|\.length\s*===?"):
            found.append("length-validation")
        if _guard_with_reject(prefix, r"\btypeof\s+\w+\s*[!=]==?\s*['\"]\w+['\"]"):
            found.append("type-checked")
        if re.search(r"\bparseInt\s*\(|\bNumber\s*\(|\bparseFloat\s*\(", prefix):
            found.append("numeric-coerced")
        if re.search(r"\bencodeURIComponent\s*\(", prefix):
            found.append("encoded")
        if re.search(r"\.startsWith\s*\(", prefix):
            found.append("prefix-check")
        if _guard_with_reject(prefix, r"!\s*\w+\s*(?:\)|&&|\|\|)|===?\s*(?:null|undefined)"):
            found.append("non-empty-check")
        if re.search(r"\btimeout\s*:", call_text):
            found.append("timeout")

        seen: set[str] = set()
        return [c for c in found if not (c in seen or seen.add(c))]

    # ---- literals ----------------------------------------------------------
    def _scan_literals(self, ctx: _FileCtx) -> None:
        fg, rel = ctx.fg, ctx.rel
        for i, line in enumerate(ctx.text.split("\n"), 1):
            stripped = line.strip()
            if stripped.startswith(("//", "*", "/*")):
                continue
            if re.match(r"""^\s*['"][^'"]*['"]\s*:""", line):
                continue  # a rule-table entry, not code exhibiting the pattern

            for rx in _SECRET_RES:
                m = rx.search(line)
                if not m:
                    continue
                groups = [g for g in m.groups() if g]
                value = groups[-1] if groups else ""
                low = value.lower()
                if any(low.startswith(p.lower()) for p in tax.SECRET_SAFE_PREFIXES):
                    continue
                if low in tax.SECRET_LITERAL_VALUES or len(value) >= 8:
                    if is_suppressed(fg.suppressions, i, "CWE-798"):
                        continue
                    fg.literals.append({
                        "file": rel, "line": i, "symbol_id": "",
                        "cwe": "CWE-798", "title": "Hardcoded secret / credential",
                        "sev": "high" if low in tax.SECRET_LITERAL_VALUES else "medium",
                        "text": stripped[:200],
                    })
                break

            for needle, (cwe, title, sev) in tax.INSECURE_CONFIG.items():
                if needle.lower() in line.lower():
                    if is_suppressed(fg.suppressions, i, cwe):
                        continue
                    fg.literals.append({
                        "file": rel, "line": i, "symbol_id": "",
                        "cwe": cwe, "title": title, "sev": sev, "text": stripped[:200],
                    })

            if "dangerouslySetInnerHTML" in line and not is_suppressed(fg.suppressions, i, "CWE-79"):
                fg.literals.append({
                    "file": rel, "line": i, "symbol_id": "",
                    "cwe": "CWE-79", "title": "Unescaped HTML injection point",
                    "sev": "high", "text": stripped[:200],
                })


class _FileCtx:
    """Per-file parse state."""

    def __init__(self, fg: FileGraph, src: bytes, text: str, rel: str, module_name: str,
                 is_page: bool, is_route: bool, route: str | None):
        self.fg = fg
        self.src = src
        self.text = text
        self.rel = rel
        self.module_name = module_name
        self.is_page = is_page
        self.is_route = is_route
        self.route = route
        self.import_origins: dict[str, str] = {}
        self.imported_modules: dict[str, int] = {}
        self.default_exports: list[str] = []
        self.http_verb_exports: list[str] = []
        self.default_export_alias: str | None = None


def ts_parser_error() -> str | None:
    return _TS_ERROR


def parser_version() -> str:
    return PARSER_VERSION
