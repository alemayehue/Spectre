"""tree-sitter based property-graph construction for Python sources.

Produces three things per file:
  * symbols   - modules, classes, functions/methods with structure features
  * edges     - call / import / contains relationships
  * slices    - minimal source->sink taint paths (the only code an LLM ever sees)

Results are cached by content hash, so an incremental run re-parses only what changed.
"""

from __future__ import annotations

import re
from collections import defaultdict
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from .. import taxonomy as tax
from ..cache import PARSER_VERSION, Cache, sha256_file
from ..models import Edge, EdgeKind, Severity, Symbol, SymbolKind, TaintSlice, _uid

# ---------------------------------------------------------------------------
# tree-sitter bootstrap with compatibility across API versions
# ---------------------------------------------------------------------------
_TS_ERROR: str | None = None
try:
    import tree_sitter_python as _tspython
    from tree_sitter import Language as _Language
    from tree_sitter import Parser as _Parser

    try:
        _PY = _Language(_tspython.language())
    except TypeError:  # tree-sitter < 0.22
        _PY = _Language(_tspython.language(), "python")  # type: ignore[call-arg]

    def _new_parser():
        try:
            return _Parser(_PY)
        except TypeError:
            p = _Parser()
            p.set_language(_PY)
            return p

except Exception as exc:  # pragma: no cover
    _TS_ERROR = f"{type(exc).__name__}: {exc}"
    _PY = None
    _new_parser = None  # type: ignore[assignment]


DEFAULT_EXCLUDES = {
    ".git", ".venv", "venv", "node_modules", "__pycache__", ".mypy_cache",
    ".pytest_cache", ".ruff_cache", "dist", "build", ".eggs", ".tox",
    ".spectre", "site-packages", ".idea", ".vscode",
}

_SECRET_RE = re.compile(tax.SECRET_ASSIGN_RE)
# config/dict style: app.config["SECRET_KEY"] = "changeme"
_SECRET_CFG_RE = re.compile(
    r"(?i)\[\s*['\"](password|passwd|secret|secret_key|api_key|apikey|access_key|"
    r"auth_token|token|private_key|client_secret|db_url|database_url|dsn)['\"]\s*\]\s*"
    r"[:=]\s*['\"]([^'\"]{4,})['\"]"
)

# tree-sitter-python names a call's argument node `argument_list`; older/other grammars
# have used `arguments`. Accept either.
_ARG_NODE_TYPES = ("argument_list", "arguments")

# Method names too generic to identify a sink on their own. Matching these on the bare
# tail is what turns `request.args.get(...)` into a phantom SSRF, or `json.loads(...)`
# into a phantom deserialisation bug, so they must match on the full dotted name.
_AMBIGUOUS_TAILS = {
    "get", "post", "put", "delete", "load", "loads", "dumps", "dump", "run", "call",
    "open", "read", "write", "join", "remove", "add", "new", "decode", "encode",
    "pop", "append", "update", "set", "send", "recv", "close", "start", "execute_sql",
}


def _build_sink_tables() -> tuple[dict[str, dict], dict[str, dict], dict[str, dict]]:
    """Split SINKS into exact / suffix / distinctive-tail lookup tables."""
    exact: dict[str, dict] = {}
    suffix: dict[str, dict] = {}
    tail: dict[str, dict] = {}
    for key, meta in tax.SINKS.items():
        norm = key[:-1] if key.endswith("(") else key
        exact[key] = meta
        if "." in norm:
            suffix[norm] = meta
            last = norm.rsplit(".", 1)[-1]
            if last not in _AMBIGUOUS_TAILS:
                prev = tail.get(last)
                if prev is None:
                    tail[last] = meta
                elif prev["cwe"] != meta["cwe"]:
                    # Two sinks share this method name but disagree on the weakness:
                    # refuse to guess, force a full-name match instead.
                    tail[last] = {"cwe": "", "title": "", "sev": "info", "_ambiguous": True}
        else:
            tail[norm] = meta
    return exact, suffix, tail


_SINK_EXACT, _SINK_SUFFIX, _SINK_TAIL = _build_sink_tables()

# Window in which a reject must follow a validation test for the pair to count as a
# guard. Anything looser lets an unrelated early `return` masquerade as input validation.
_GUARD_WINDOW = 160
_REJECT_RE = re.compile(r"\b(?:abort|raise|return|sys\.exit|exit)\b")

# argv lists whose FIRST element is a shell or script interpreter. Only the leading
# element matters: `["ping","-c","1",host]` contains `-c` and is perfectly safe.
# Handles both `["/usr/bin/env sh", ...]` and `["/usr/bin/env", "sh", ...]`.
_ENV_PREFIX = r"""(?:['"](?:/usr/bin/env|env)['"]\s*,\s*)?"""
_INTERPRETERS = (
    r"""(?:ba|z|da|k|c)?sh(?:\.exe)?|cmd|cmd\.exe|command|powershell|pwsh"""
    r"""|python\d?(?:\.\d+)?|perl|ruby|node|osascript|bash"""
)
_ARGV_SHELL_RE = re.compile(
    rf"""(?ix)\[\s*{_ENV_PREFIX}['"]"""
    rf"""(?:/usr/bin/env\s+|/bin/|/usr/bin/)?(?:{_INTERPRETERS})['"]"""
)


# A line whose only content is a quoted mapping key, e.g. a rule table entry. Scanning
# these makes a security tool flag its own configuration, which is pure noise.
_DICT_KEY_LINE_RE = re.compile(r"""^\s*(?:r?b?)?['"][^'"]*['"]\s*:\s*""")
# subprocess entry points, where shell=False is the default rather than something you
# have to remember to write.
_SUBPROCESS_RE = re.compile(r"\bsubprocess\b|\bPopen$|\bcheck_output$|\bcheck_call$")

# Inline suppression: `# spectre-ignore` or `# spectre-ignore: CWE-798, CWE-295`.
# A pattern-matching tool inevitably matches its own patterns; suppressing the specific
# line beats excluding the whole file, and keeps the reason visible in the diff.
_SUPPRESS_RE = re.compile(r"#\s*spectre-ignore(?::\s*([A-Za-z0-9_,\-*\s]+))?")


def parse_suppressions(text: str) -> dict[int, set[str]]:
    """Map line number -> set of suppressed CWE ids ('*' meaning all)."""
    out: dict[int, set[str]] = defaultdict(set)
    lines = text.split("\n")
    for i, line in enumerate(lines, 1):
        m = _SUPPRESS_RE.search(line)
        if not m:
            continue
        raw = (m.group(1) or "*").strip()
        cwes = {"*"} if raw == "*" else {c.strip().upper() for c in raw.split(",") if c.strip()}
        target = i
        if line.strip().startswith("#"):
            # A comment on its own line annotates the next line of actual code, skipping
            # any blanks and further comments that follow it.
            target = i + 1
            while target < len(lines) and (
                not lines[target - 1].strip() or lines[target - 1].strip().startswith("#")
            ):
                target += 1
        out[target] |= cwes
    return dict(out)


def is_suppressed(suppressions: dict[int, set[str]], line: int, cwe: str) -> bool:
    marks = suppressions.get(line) or suppressions.get(line - 1) or set()
    return "*" in marks or cwe.upper() in marks


def load_ignore_patterns(root: Path) -> list[str]:
    """Read `.spectreignore` (gitignore-style globs) from the target root."""
    path = root / ".spectreignore"
    if not path.exists():
        return []
    out = []
    for line in path.read_text(errors="replace").split("\n"):
        line = line.strip()
        if line and not line.startswith("#"):
            out.append(line)
    return out


def _guard_with_reject(prefix: str, test_pattern: str) -> bool:
    """True if a validation test in `prefix` is followed shortly by an exit path."""
    for m in re.finditer(test_pattern, prefix):
        window = prefix[m.end(): m.end() + _GUARD_WINDOW]
        if _REJECT_RE.search(window):
            return True
    return False


class FileGraph(BaseModel):
    """Serialisable parse result for one file - the unit stored in the cache."""

    path: str
    sha: str
    symbols: list[Symbol] = Field(default_factory=list)
    edges: list[Edge] = Field(default_factory=list)
    slices: list[TaintSlice] = Field(default_factory=list)
    imports: list[tuple[str, int]] = Field(default_factory=list)
    literals: list[dict[str, Any]] = Field(default_factory=list)
    loc: int = 0
    parse_error: str | None = None
    # line -> suppressed CWE ids, so a cached fragment carries its own suppressions
    suppressions: dict[int, list[str]] = Field(default_factory=dict)
    # Interprocedural taint summaries, joined in `build()`. A thin route handler that
    # calls `lib/loader.ts` carries no sink itself, so an intraprocedural pass alone
    # reports nothing - which is exactly the Next.js shape.
    #   param_sinks:   [{func, param, cwe, sink, sink_line, controls}]
    #   tainted_calls: [{caller, callee, arg, origin, line}]
    param_sinks: list[dict[str, Any]] = Field(default_factory=list)
    tainted_calls: list[dict[str, Any]] = Field(default_factory=list)


class CodeGraph(BaseModel):
    root: str
    symbols: dict[str, Symbol] = Field(default_factory=dict)
    edges: list[Edge] = Field(default_factory=list)
    slices: list[TaintSlice] = Field(default_factory=list)
    literals: list[dict[str, Any]] = Field(default_factory=list)
    files: list[str] = Field(default_factory=list)
    file_sha: dict[str, str] = Field(default_factory=dict)
    loc: int = 0
    parser_version: str = PARSER_VERSION
    ts_error: str | None = None
    # file -> line -> suppressed CWE ids, from `# spectre-ignore` annotations
    suppressions: dict[str, dict[int, list[str]]] = Field(default_factory=dict)

    def is_suppressed(self, file: str, line: int, cwe: str) -> bool:
        table = self.suppressions.get(file) or {}
        marks = set(table.get(line) or table.get(line - 1) or ())
        return "*" in marks or cwe.upper() in marks

    # --- indices (rebuilt after load, not serialised) ---
    by_file: dict[str, list[str]] = Field(default_factory=dict, exclude=True)
    by_name: dict[str, list[str]] = Field(default_factory=dict, exclude=True)
    callers: dict[str, list[str]] = Field(default_factory=dict, exclude=True)
    callees: dict[str, list[str]] = Field(default_factory=dict, exclude=True)
    slice_by_symbol: dict[str, list[str]] = Field(default_factory=dict, exclude=True)

    def model_post_init(self, __context: Any) -> None:
        self.reindex()

    def reindex(self) -> None:
        self.by_file = defaultdict(list)
        self.by_name = defaultdict(list)
        self.callers = defaultdict(list)
        self.callees = defaultdict(list)
        self.slice_by_symbol = defaultdict(list)
        for sid, sym in self.symbols.items():
            self.by_file[sym.file].append(sid)
            self.by_name[sym.name].append(sid)
        for e in self.edges:
            if e.kind == EdgeKind.call:
                self.callers[e.dst].append(e.src)
                self.callees[e.src].append(e.dst)
        for sl in self.slices:
            self.slice_by_symbol[sl.symbol_id].append(sl.id)
        for sid, sym in self.symbols.items():
            sym.fan_in = len(self.callers.get(sid, []))
            sym.fan_out = len(self.callees.get(sid, []))

    def entrypoints(self) -> list[Symbol]:
        return [s for s in self.symbols.values() if s.is_entrypoint]

    def stats(self) -> dict[str, Any]:
        return {
            "files": len(self.files),
            "symbols": len(self.symbols),
            "edges": len(self.edges),
            "slices": len(self.slices),
            "entrypoints": len(self.entrypoints()),
            "loc": self.loc,
        }


class GraphBuilder:
    def __init__(self, root: Path, cache: Cache | None = None, excludes: set[str] | None = None):
        self.root = root.resolve()
        self.cache = cache
        self.excludes = excludes or DEFAULT_EXCLUDES
        self.ignore_patterns = load_ignore_patterns(self.root)

    # ---- discovery ---------------------------------------------------------
    def discover(self) -> list[Path]:
        out: list[Path] = []
        for p in sorted(self.root.rglob("*.py")):
            if any(part in self.excludes for part in p.parts):
                continue
            rel = str(p.relative_to(self.root))
            if self._ignored(rel):
                continue
            try:
                if p.stat().st_size > 1_500_000:  # skip generated blobs
                    continue
            except OSError:
                continue
            out.append(p)
        return out

    def _ignored(self, rel: str) -> bool:
        import fnmatch

        for pat in self.ignore_patterns:
            clean = pat.rstrip("/")
            if fnmatch.fnmatch(rel, clean) or fnmatch.fnmatch(rel, clean + "/*"):
                return True
            if fnmatch.fnmatch(rel, "*/" + clean) or fnmatch.fnmatch(rel, "*/" + clean + "/*"):
                return True
            if fnmatch.fnmatch(Path(rel).name, clean):
                return True
        return False

    # ---- build -------------------------------------------------------------
    def build(self) -> CodeGraph:
        graph = CodeGraph(root=str(self.root), ts_error=_TS_ERROR)
        if _TS_ERROR:
            graph = self._build_regex_fallback(graph)
            graph.reindex()
            return graph

        parser = _new_parser()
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
                fg = self._parse_file(parser, rel, sha, src)
                if self.cache:
                    self.cache.put_graph(sha, rel, fg.model_dump(mode="json"))
            self._merge(graph, fg)
        self._resolve_calls(graph)
        graph.reindex()
        return graph

    def _merge(self, graph: CodeGraph, fg: FileGraph) -> None:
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
    def _parse_file(self, parser, rel: str, sha: str, src: bytes) -> FileGraph:
        fg = FileGraph(path=rel, sha=sha, loc=src.count(b"\n") + 1)
        try:
            tree = parser.parse(src)
        except Exception as exc:
            fg.parse_error = f"{type(exc).__name__}: {exc}"
            return fg

        module_name = rel.replace("/", ".").removesuffix(".py")
        mod_id = _uid("sym", rel, "module")
        fg.symbols.append(
            Symbol(
                id=mod_id, name=module_name.rsplit(".", 1)[-1], qualified=module_name,
                kind=SymbolKind.module, file=rel, line_start=1, line_end=fg.loc,
                is_entrypoint=module_name in ("__main__", "main", "app", "wsgi", "manage")
                or rel.endswith("__main__.py"),
                entrypoint_kind="cli" if module_name in ("__main__", "main", "manage") else None,
            )
        )
        text = src.decode("utf-8", "replace")
        fg.suppressions = {
            ln: sorted(cwes) for ln, cwes in parse_suppressions(text).items()
        }
        self._walk(fg, tree.root_node, src, text, rel, module_name, mod_id, [])
        self._scan_literals(fg, text, rel)
        return fg

    def _walk(
        self, fg: FileGraph, node, src: bytes, text: str, rel: str,
        module_name: str, parent_id: str, class_stack: list[str],
    ) -> None:
        for child in node.children:
            t = child.type
            if t == "import_statement" or t == "import_from_statement":
                self._collect_import(fg, child, src, rel, parent_id)
            elif t == "decorated_definition":
                self._handle_decorated(fg, child, src, text, rel, module_name, parent_id, class_stack)
            elif t == "class_definition":
                self._handle_class(fg, child, src, text, rel, module_name, parent_id, [], class_stack)
            elif t == "function_definition":
                self._handle_function(fg, child, src, text, rel, module_name, parent_id, [], class_stack)
            elif t in ("if_statement", "try_statement", "with_statement", "for_statement",
                       "while_statement", "match_statement"):
                self._walk(fg, child, src, text, rel, module_name, parent_id, class_stack)

    def _collect_import(self, fg: FileGraph, node, src: bytes, rel: str, parent_id: str) -> None:
        mod = self._text(src, node)
        fg.imports.append((mod.split("\n")[0], node.start_point[0] + 1))
        # Link to the imported module if it resolves inside the project later.
        names: list[str] = []
        for ch in node.children:
            if ch.type == "dotted_name":
                names.append(self._text(src, ch))
            elif ch.type == "aliased_import":
                for g in ch.children:
                    if g.type == "dotted_name":
                        names.append(self._text(src, g))
        for n in names:
            fg.edges.append(Edge(
                src=parent_id, dst=f"module::{n}", kind=EdgeKind.import_,
                file=rel, line=node.start_point[0] + 1, resolved=False,
            ))

    def _handle_decorated(
        self, fg: FileGraph, node, src: bytes, text: str, rel: str,
        module_name: str, parent_id: str, class_stack: list[str],
    ) -> None:
        decorators = [
            self._text(src, d.children[1]) if len(d.children) > 1 else self._text(src, d)
            for d in node.children if d.type == "decorator"
        ]
        for child in node.children:
            if child.type == "function_definition":
                self._handle_function(
                    fg, child, src, text, rel, module_name, parent_id, decorators, class_stack
                )
            elif child.type == "class_definition":
                self._handle_class(
                    fg, child, src, text, rel, module_name, parent_id, decorators, class_stack
                )

    def _handle_class(
        self, fg: FileGraph, node, src: bytes, text: str, rel: str,
        module_name: str, parent_id: str, decorators: list[str], class_stack: list[str],
    ) -> None:
        name = self._child_field_text(node, "name", src) or "<anon>"
        qual = f"{module_name}.{name}"
        sid = _uid("sym", rel, qual, "class")
        supers = [
            self._text(src, a) for a in node.children
            if a.type == "argument_list" for c in [a] for a in c.children
            if a.type == "identifier"
        ]
        fg.symbols.append(Symbol(
            id=sid, name=name, qualified=qual, kind=SymbolKind.class_, file=rel,
            line_start=node.start_point[0] + 1, line_end=node.end_point[0] + 1,
            signature=f"class {name}", decorators=decorators,
        ))
        fg.edges.append(Edge(src=parent_id, dst=sid, kind=EdgeKind.contains, file=rel,
                             line=node.start_point[0] + 1))
        for sup in supers:
            fg.edges.append(Edge(src=sid, dst=f"class::{sup}", kind=EdgeKind.inherit,
                                 file=rel, resolved=False))
        body = self._child_by_type(node, "block")
        if body is not None:
            self._walk(fg, body, src, text, rel, module_name, sid, [*class_stack, name])

    def _handle_function(
        self, fg: FileGraph, node, src: bytes, text: str, rel: str,
        module_name: str, parent_id: str, decorators: list[str], class_stack: list[str],
    ) -> None:
        name = self._child_field_text(node, "name", src) or "<anon>"
        prefix = f"{module_name}." + (".".join(class_stack) + "." if class_stack else "")
        qual = f"{prefix}{name}"
        kind = SymbolKind.method if class_stack else SymbolKind.function
        sid = _uid("sym", rel, qual, kind.value)
        params_node = self._child_by_type(node, "parameters")
        params = (
            [self._param_name(p, src) for p in params_node.children if p.type not in ("(", ")", ",")]
            if params_node else []
        )
        params = [p for p in params if p and p not in ("self", "cls")]
        sig = self._text(src, node).split(":")[0].replace("\n", " ").strip()[:300]

        entry_kind, route = self._classify_entrypoint(decorators, name)
        has_auth = any(any(a in d for a in tax.AUTH_DECORATORS) for d in decorators)

        body = self._child_by_type(node, "block")
        body_text = self._text(src, body) if body is not None else ""

        fg.symbols.append(Symbol(
            id=sid, name=name, qualified=qual, kind=kind, file=rel,
            line_start=node.start_point[0] + 1, line_end=node.end_point[0] + 1,
            signature=sig, decorators=decorators,
            is_async=self._text(src, node).lstrip().startswith("async"),
            doc=(self._docstring(body) or "")[:400],
            is_entrypoint=bool(entry_kind), entrypoint_kind=entry_kind, route=route,
            has_auth_decorator=has_auth, params=params,
            body_sha=__import__("hashlib").sha256(body_text.encode()).hexdigest()[:16],
        ))
        fg.edges.append(Edge(src=parent_id, dst=sid, kind=EdgeKind.contains, file=rel,
                             line=node.start_point[0] + 1))

        if body is not None:
            self._collect_calls(fg, body, src, rel, sid)
            self._taint_analyse(fg, sid, body, src, text, rel, entry_kind is not None, params)

    # ---- calls -------------------------------------------------------------
    def _collect_calls(self, fg: FileGraph, body, src: bytes, rel: str, sid: str) -> None:
        for node in self._iter(body):
            if node.type != "call":
                continue
            callee = self._callee_name(node, src)
            if not callee:
                continue
            fg.edges.append(Edge(
                src=sid, dst=f"call::{callee}", kind=EdgeKind.call, file=rel,
                line=node.start_point[0] + 1, resolved=False,
            ))

    @staticmethod
    def _resolve_calls(graph: CodeGraph) -> None:
        """Point unresolved `call::name` / `module::x` edges at real symbol ids."""
        # Sets, not lists: `name` and the tail of `qualified` are the same string for any
        # top-level function, so a list index registers every symbol twice and the
        # uniqueness test below never passes. That silently left the whole call graph
        # unresolved - fan-in, blast radius, and reachability all degraded to
        # "entrypoints only", which still looked plausible on small fixtures.
        name_index: dict[str, set[str]] = defaultdict(set)
        module_index: dict[str, str] = {}
        class_index: dict[str, set[str]] = defaultdict(set)
        for sid, sym in graph.symbols.items():
            for key in (sym.name, sym.qualified, sym.qualified.rsplit(".", 1)[-1]):
                if key:
                    name_index[key].add(sid)
            if sym.kind == SymbolKind.module:
                module_index[sym.qualified] = sid
                module_index[sym.name] = sid
            elif sym.kind == SymbolKind.class_:
                class_index[sym.name].add(sid)

        for e in graph.edges:
            if e.resolved:
                continue
            if e.kind == EdgeKind.call and e.dst.startswith("call::"):
                raw = e.dst[6:]
                tail = raw.rsplit(".", 1)[-1]
                cands = name_index.get(raw) or name_index.get(tail) or set()
                cands = {c for c in cands if graph.symbols[c].kind != SymbolKind.module}
                if len(cands) == 1:
                    e.dst = next(iter(cands))
                    e.resolved = True
            elif e.kind == EdgeKind.import_ and e.dst.startswith("module::"):
                raw = e.dst[8:]
                if raw in module_index:
                    e.dst = module_index[raw]
                    e.resolved = True
                else:  # try longest matching prefix (from x import y)
                    for k, v in module_index.items():
                        if raw.endswith(k) or raw.startswith(k + "."):
                            e.dst, e.resolved = v, True
                            break
            elif e.kind == EdgeKind.inherit and e.dst.startswith("class::"):
                raw = e.dst[7:]
                cands = class_index.get(raw) or set()
                if len(cands) == 1:
                    e.dst = next(iter(cands))
                    e.resolved = True

    # ---- taint analysis ----------------------------------------------------
    def _taint_analyse(
        self, fg: FileGraph, sid: str, body, src: bytes, text: str, rel: str,
        is_entrypoint: bool, params: list[str],
    ) -> None:
        """Intraprocedural def-use taint tracking.

        Deliberately shallow: it only follows direct assignment and simple string
        composition. That is enough to catch the overwhelming majority of real
        injection bugs while costing zero tokens.
        """
        tainted: dict[str, str] = {}
        if is_entrypoint:
            for p in params:
                tainted[p] = f"http-parameter:{p}"

        lines = text.split("\n")

        for node in self._iter(body):
            if node.type == "assignment":
                left = node.child_by_field_name("left")
                right = node.child_by_field_name("right")
                if left is None or right is None:
                    continue
                lnames = self._assigned_names(left, src)
                rtext = self._text(src, right)
                src_hit = self._match_source(rtext, right, src)
                if src_hit:
                    for ln in lnames:
                        tainted[ln] = src_hit
                elif self._refs_tainted(right, src, tainted):
                    origin = next(
                        (tainted[v] for v in tainted if re.search(rf"\b{re.escape(v)}\b", rtext)),
                        "propagated",
                    )
                    for ln in lnames:
                        tainted[ln] = origin
                else:
                    for ln in lnames:
                        tainted.pop(ln, None)
                continue

            if node.type == "augmented_assignment":
                left = node.child_by_field_name("left")
                right = node.child_by_field_name("right")
                if left is None or right is None:
                    continue
                if self._refs_tainted(right, src, tainted) or self._match_source(
                    self._text(src, right), right, src
                ):
                    for ln in self._assigned_names(left, src):
                        tainted.setdefault(ln, tainted.get(ln, "propagated"))
                continue

            if node.type != "call":
                continue

            callee = self._callee_name(node, src)
            if not callee:
                continue
            sink = self._match_sink(callee)
            if not sink:
                continue

            args = self._args_node(node)
            if args is None:
                continue
            arg_text = self._text(src, args)

            # Direct source into sink: highest confidence.
            direct = self._match_source(arg_text, args, src)
            via_var = self._refs_tainted(args, src, tainted)
            if not (direct or via_var):
                # Also flag literal-format sinks that interpolate *something* dynamic.
                if not re.search(r"\{|\%\s*[\(sd]|\+\s*\w", arg_text):
                    continue
                if not via_var:
                    continue

            origin = direct or next(
                (tainted[v] for v in tainted if re.search(rf"\b{re.escape(v)}\b", arg_text)),
                "unknown",
            )
            controls = self._classify_controls(sink["cwe"], callee, node, body, src)
            ln = node.start_point[0] + 1
            if is_suppressed(fg.suppressions, ln, sink["cwe"]):
                continue
            fg.slices.append(self._make_slice(
                rel, sid, origin, callee, sink, lines, ln,
                flow=sorted(set(tainted.keys())),
                sanitized=bool(controls),
                sanitizer=",".join(controls) if controls else None,
                body_start=body.start_point[0] + 1,
                body_end=body.end_point[0] + 1,
            ))

        # A `shell=True` keyword turns an argv list into a shell string, which is what
        # makes command injection possible at all.
        for node in self._iter(body):
            if node.type != "call":
                continue
            callee = self._callee_name(node, src) or ""
            call_text = self._text(src, node)
            if "shell=True" not in call_text:
                continue
            if not any(s in callee for s in
                       ("subprocess", "Popen", "run", "call", "check_output", "check_call")):
                continue
            ln = node.start_point[0] + 1
            fg.literals.append({
                "file": rel, "line": ln, "symbol_id": sid,
                "cwe": "CWE-78", "title": "subprocess with shell=True",
                "sev": "high",
                "text": lines[ln - 1].strip()[:200] if ln <= len(lines) else "",
            })

    def _make_slice(
        self, rel: str, sid: str, source: str, sink: str, sink_meta: dict,
        lines: list[str], sink_line: int, flow: list[str], sanitized: bool,
        sanitizer: str | None, body_start: int = 1, body_end: int | None = None,
    ) -> TaintSlice:
        # The window is clamped to the enclosing body. Letting it bleed into the
        # neighbouring function makes the red team inject into the wrong parameter,
        # which reads as a failed exploit when it is really a mis-aimed one.
        lo = max(body_start - 1, sink_line - 9)
        hi = sink_line + 3
        if body_end:
            # body_end is the 1-indexed last line of the body; range() is exclusive.
            hi = min(hi, body_end)
        hi = min(hi, len(lines))
        window = [(i + 1, lines[i]) for i in range(lo, hi)]
        return TaintSlice(
            id=_uid("slice", rel, sid, sink_line, sink, source),
            file=rel, symbol_id=sid, source=source, sink=sink,
            source_line=body_start, sink_line=sink_line, cwe=sink_meta["cwe"],
            lines=window, flow=flow, sanitized=sanitized, sanitizer=sanitizer,
        )

    # ---- matchers ----------------------------------------------------------
    @staticmethod
    def _match_source(text: str, node, src: bytes) -> str | None:
        """Identify an attacker-controlled data source in an expression.

        Dotted keys must appear verbatim; bare keys must appear as a standalone call.
        Matching a bare tail like `get` would taint every dict lookup in the codebase.
        """
        if not text:
            return None
        for key, label in tax.SOURCES.items():
            if "." in key:
                if key in text:
                    return f"{label}:{key}"
            elif re.search(rf"(?<![\w.]){re.escape(key)}\s*\(", text):
                return f"{label}:{key}"
        if node is not None:
            for ch in GraphBuilder._iter(node):
                if ch.type == "call":
                    cname = GraphBuilder._callee_name(ch, src) or ""
                    if cname in tax.SOURCES:
                        return f"{tax.SOURCES[cname]}:{cname}"
        return None

    @staticmethod
    def _match_sink(callee: str) -> dict | None:
        """Resolve a callee expression to a sink definition.

        Order matters: exact, then full dotted suffix (`self.db.cursor.execute`), then a
        distinctive bare method name. Generic method names never match on the tail alone.
        """
        if not callee:
            return None
        if callee in _SINK_EXACT:
            meta = _SINK_EXACT[callee]
            return None if meta.get("_ambiguous") else meta
        if callee in _SINK_SUFFIX:
            return _SINK_SUFFIX[callee]
        for key, meta in _SINK_SUFFIX.items():
            if callee.endswith("." + key):
                return meta
        tail = callee.rsplit(".", 1)[-1]
        meta = _SINK_TAIL.get(tail)
        if meta and not meta.get("_ambiguous"):
            return meta
        return None

    @staticmethod
    def _find_sanitizer(cwe: str, body, src: bytes, sink_node) -> str | None:
        names = tax.SANITIZERS.get(cwe, set())
        if not names:
            return None
        body_text = GraphBuilder._text(src, body)
        # Only count a sanitiser that appears before the sink on the same code path.
        prefix = body_text[: max(0, sink_node.start_byte - body.start_byte)]
        for n in names:
            bare = n.rsplit(".", 1)[-1]
            if n in prefix or re.search(rf"\b{re.escape(bare)}\s*\(", prefix):
                return n
        return None

    @staticmethod
    def _classify_controls(cwe: str, callee: str, call_node, body, src: bytes) -> list[str]:
        """Recognise defensive controls deterministically.

        Every control found here is a false positive the blue team never has to pay an
        LLM to dismiss. Pattern checks are deliberately conservative: they name the
        control they saw rather than declaring the code safe.
        """
        controls: list[str] = []
        args = GraphBuilder._args_node(call_node)
        arg_text = GraphBuilder._text(src, args) if args is not None else ""
        call_text = GraphBuilder._text(src, call_node)
        body_text = GraphBuilder._text(src, body)
        prefix = body_text[: max(0, call_node.start_byte - body.start_byte)]

        if cwe == "CWE-89":
            # `execute("... WHERE x = ?", (val,))` - placeholder plus a params argument.
            if re.search(r"""['"][^'"]*\?[^'"]*['"]""", arg_text) and arg_text.count(",") >= 1:
                controls.append("parameterized-query")
            if re.search(r"""['"][^'"]*%(?:\(\w+\))?s""", arg_text) and arg_text.count(",") >= 1:
                controls.append("parameterized-query")
            if re.search(r"\bparams\s*=", call_text):
                controls.append("parameterized-query")
            # An f-string / concat / .format in the SQL means it is NOT parameterised.
            if re.search(r"f['\"]|\.format\(|%\s*\(|\+\s*\w", arg_text):
                controls = [c for c in controls if c != "parameterized-query"]

        if cwe == "CWE-78":
            if "shell=False" in call_text:
                controls.append("shell-false")
            # subprocess defaults to shell=False, so the *absence* of shell=True is what
            # makes shell-metacharacter injection impossible. Requiring the explicit
            # keyword flags every correct call site in the language.
            if _SUBPROCESS_RE.search(callee) and "shell=True" not in call_text:
                controls.append("no-shell-true")
            # An argv list is only safe if it does not hand the input to a shell
            # interpreter: `subprocess.run(["sh", "-c", user_input])` is still injectable.
            if arg_text.lstrip().startswith("[") and not _ARGV_SHELL_RE.search(arg_text):
                controls.append("argv-list")
            if re.search(r"\bshlex\.(quote|split)\b", prefix):
                controls.append("shlex-quote")
            if re.search(r"\btimeout\s*=", call_text):
                controls.append("timeout")

        if cwe == "CWE-22":
            if re.search(r"\b(os\.path\.)?realpath\b|\b(os\.path\.)?abspath\b", prefix):
                controls.append("canonicalised-path")
            if re.search(r"\bstartswith\s*\(", prefix):
                controls.append("prefix-check")
            if re.search(r"\bis_relative_to\b", prefix):
                controls.append("is_relative_to")
            if re.search(r"\bsecure_filename\b|\bbasename\b", prefix):
                controls.append("basename")

        if cwe in ("CWE-918", "CWE-601"):
            if re.search(r"\burlparse\b|\burlsplit\b", prefix):
                controls.append("url-parsed")
            if re.search(r"\bscheme\b.*==|\.hostname\b|\.netloc\b", prefix):
                controls.append("scheme-or-host-checked")
            if re.search(r"\bALLOWED|allowlist|whitelist|_HOSTS\b", prefix + body_text[:200]):
                controls.append("host-allowlist")

        if cwe == "CWE-502":
            if re.search(r"\byaml\.safe_load\b|\bSafeLoader\b", call_text):
                controls.append("safe-loader")
            if re.search(r"\bhmac\.compare_digest\b|\bloads_json\b", prefix):
                controls.append("integrity-checked")

        if cwe == "CWE-1336":
            if re.search(r"\bSandboxedEnvironment\b", prefix + body_text[:200]):
                controls.append("sandboxed-env")
            if re.search(r"\bescape\b|\bautoescape\s*=\s*True", prefix):
                controls.append("escaped")

        if cwe == "CWE-79" and re.search(
            r"\b(html\.escape|bleach\.clean|escape|autoescape)\b", prefix
        ):
            controls.append("output-encoded")

        # Generic guards that apply to any injection class: an explicit reject path
        # gated on a membership test or a validation regex. The reject must sit close to
        # the test - a `return` anywhere earlier in the function proves nothing.
        if _guard_with_reject(prefix, r"\bnot\s+in\s+"):
            controls.append("allowlist-guard")
        if _guard_with_reject(prefix, r"\bin\s+[\{\[\(][^\}\]\)]*[\}\]\)]"):
            controls.append("allowlist-guard")
        if _guard_with_reject(prefix, r"\b(?:re\.)?(?:fullmatch|match|search)\s*\("):
            controls.append("regex-validation")
        if _guard_with_reject(prefix, r"\blen\s*\([^)]*\)\s*[<>]|\bis\s+None\b"):
            controls.append("length-validation")

        # Named sanitiser functions from the taxonomy, seen before the sink.
        for n in tax.SANITIZERS.get(cwe, set()):
            bare = n.rsplit(".", 1)[-1]
            if n in prefix or re.search(rf"\b{re.escape(bare)}\s*\(", prefix):
                controls.append(n)

        # De-duplicate while preserving order.
        seen: set[str] = set()
        return [c for c in controls if not (c in seen or seen.add(c))]

    @staticmethod
    def _refs_tainted(node, src: bytes, tainted: dict[str, str]) -> bool:
        if not tainted:
            return False
        text = GraphBuilder._text(src, node)
        return any(re.search(rf"\b{re.escape(var)}\b", text) for var in tainted)

    @staticmethod
    def _assigned_names(left, src: bytes) -> list[str]:
        if left.type == "identifier":
            return [GraphBuilder._text(src, left)]
        if left.type in ("pattern_list", "tuple_pattern", "tuple", "list_pattern"):
            return [
                GraphBuilder._text(src, c) for c in left.children
                if c.type == "identifier"
            ]
        if left.type in ("attribute", "subscript"):
            obj = left.children[0] if left.children else None
            if obj is not None and obj.type == "identifier":
                return [GraphBuilder._text(src, obj)]
        return []

    @staticmethod
    def _param_name(node, src: bytes) -> str:
        for ch in node.children:
            if ch.type == "identifier":
                return GraphBuilder._text(src, ch)
        if node.type == "identifier":
            return GraphBuilder._text(src, node)
        if node.type in ("typed_parameter", "default_parameter", "typed_default_parameter"):
            for ch in node.children:
                if ch.type == "identifier":
                    return GraphBuilder._text(src, ch)
        return ""

    @staticmethod
    def _classify_entrypoint(decorators: list[str], name: str) -> tuple[str | None, str | None]:
        for d in decorators:
            dl = d.lower()
            if any(h in dl for h in ("app.route", "bp.route", "blueprint", "router.", "@route")):
                m = re.search(r"['\"]([^'\"]+)['\"]", d)
                return "http", (m.group(1) if m else None)
            if re.search(r"\.(get|post|put|patch|delete)\s*\(", d):
                m = re.search(r"['\"]([^'\"]+)['\"]", d)
                return "http", (m.group(1) if m else None)
            if "api_view" in dl or "csrf_exempt" in dl:
                return "http", None
        if name in ("main", "run", "cli", "handle", "handler", "lambda_handler", "__main__"):
            return "cli", None
        if name.startswith("test_"):
            return "test", None
        if name in ("task", "celery_task") or any("task" in d.lower() for d in decorators):
            return "task", None
        return None, None

    # ---- literal / config scanning ----------------------------------------
    def _scan_literals(self, fg: FileGraph, text: str, rel: str) -> None:
        for i, line in enumerate(text.split("\n"), 1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            # A quoted mapping key ("DEBUG = True": (...)) is data describing a pattern,
            # not the pattern being present. Scanning these makes a security tool report
            # its own rule table as vulnerable.
            is_table_entry = bool(_DICT_KEY_LINE_RE.match(line))
            if m := _SECRET_RE.search(line):
                varname = m.group(1).lower()
                value = re.search(r"['\"]([^'\"]{6,})['\"]", m.group(0))
                val = (value.group(1).lower() if value else "")
                if val in tax.SECRET_LITERAL_VALUES or varname in (
                    "password", "secret", "secret_key", "api_key", "private_key", "token"
                ):
                    fg.literals.append({
                        "file": rel, "line": i, "symbol_id": "",
                        "cwe": "CWE-798", "title": "Hardcoded secret / credential",
                        "sev": "high", "text": stripped[:200],
                    })
            elif m := _SECRET_CFG_RE.search(line):
                val = m.group(2).lower()
                is_placeholder = (
                    val in tax.SECRET_LITERAL_VALUES
                    or val.startswith(("your-", "xxx", "<", "${", "changeme"))
                    or "example" in val
                )
                fg.literals.append({
                    "file": rel, "line": i, "symbol_id": "",
                    "cwe": "CWE-798",
                    "title": "Hardcoded secret / credential",
                    "sev": "high" if is_placeholder else "medium",
                    "text": stripped[:200],
                })
            if is_table_entry:
                # Rule/config tables describe patterns rather than exhibiting them. A
                # hardcoded secret in a table value is still a secret, so only the
                # insecure-config and template checks are skipped here.
                continue
            for needle, (cwe, title, sev) in tax.INSECURE_CONFIG.items():
                if needle.lower() in line.lower():
                    fg.literals.append({
                        "file": rel, "line": i, "symbol_id": "",
                        "cwe": cwe, "title": title, "sev": sev, "text": stripped[:200],
                    })
            # spectre-ignore: CWE-79
            if "|safe" in line and ("{{" in line or "{%" in line):
                fg.literals.append({
                    "file": rel, "line": i, "symbol_id": "",
                    "cwe": "CWE-79", "title": "Unescaped template output (|safe)",
                    "sev": "high", "text": stripped[:200],
                })
        fg.literals = [
            lit for lit in fg.literals
            if not is_suppressed(fg.suppressions, lit["line"], lit["cwe"])
        ]

    # ---- tree-sitter helpers ----------------------------------------------
    @staticmethod
    def _text(src: bytes, node) -> str:
        if node is None:
            return ""
        try:
            return src[node.start_byte:node.end_byte].decode("utf-8", "replace")
        except Exception:
            return ""

    @staticmethod
    def _child_by_type(node, kind: str):
        for ch in node.children:
            if ch.type == kind:
                return ch
        return None

    @staticmethod
    def _args_node(call_node):
        """The argument list of a call, tolerating grammar naming differences."""
        found = call_node.child_by_field_name("arguments")
        if found is not None:
            return found
        for kind in _ARG_NODE_TYPES:
            hit = GraphBuilder._child_by_type(call_node, kind)
            if hit is not None:
                return hit
        return None

    @staticmethod
    def _child_field_text(node, field: str, src: bytes) -> str:
        ch = node.child_by_field_name(field)
        return GraphBuilder._text(src, ch) if ch is not None else ""

    @staticmethod
    def _callee_name(call_node, src: bytes) -> str:
        fn = call_node.child_by_field_name("function")
        if fn is None:
            for ch in call_node.children:
                if ch.type in ("identifier", "attribute", "subscript"):
                    fn = ch
                    break
        if fn is None:
            return ""
        if fn.type == "identifier":
            return GraphBuilder._text(src, fn)
        if fn.type == "attribute":
            obj = fn.child_by_field_name("object")
            attr = fn.child_by_field_name("attribute")
            o = GraphBuilder._text(src, obj) if obj is not None else ""
            a = GraphBuilder._text(src, attr) if attr is not None else ""
            # Collapse chained attributes to `last_obj.attr` for sink matching.
            o = o.split("(")[0].strip()
            return f"{o}.{a}" if o else a
        return GraphBuilder._text(src, fn)

    @staticmethod
    def _iter(node):
        stack = [node]
        while stack:
            n = stack.pop()
            yield n
            stack.extend(reversed(n.children))

    @staticmethod
    def _docstring(body) -> str | None:
        if body is None:
            return None
        for ch in body.children:
            if ch.type == "expression_statement":
                for g in ch.children:
                    if g.type == "string":
                        return g.text.decode("utf-8", "replace").strip("\"' \n")[:400]
            elif ch.type == "string":
                return ch.text.decode("utf-8", "replace").strip("\"' \n")[:400]
        return None

    # ---- fallback when tree-sitter is unavailable -------------------------
    def _build_regex_fallback(self, graph: CodeGraph) -> CodeGraph:
        """Degrade gracefully: line-oriented regex extraction, no taint slices."""
        def_re = re.compile(r"^(\s*)(?:async\s+)?(?:def|class)\s+(\w+)")
        call_re = re.compile(r"\b([\w.]+)\s*\(")
        for path in self.discover():
            rel = str(path.relative_to(self.root))
            try:
                text = path.read_text(errors="replace")
                sha = sha256_file(path)
            except OSError:
                continue
            fg = FileGraph(path=rel, sha=sha, loc=text.count("\n") + 1,
                           parse_error="tree-sitter unavailable: regex fallback")
            module_name = rel.replace("/", ".").removesuffix(".py")
            mod_id = _uid("sym", rel, "module")
            fg.symbols.append(Symbol(
                id=mod_id, name=module_name, qualified=module_name, kind=SymbolKind.module,
                file=rel, line_start=1, line_end=fg.loc,
            ))
            lines = text.split("\n")
            for i, line in enumerate(lines, 1):
                if m := def_re.match(line):
                    name = m.group(2)
                    kind = (SymbolKind.class_ if line.lstrip().startswith("class")
                            else SymbolKind.function)
                    qual = f"{module_name}.{name}"
                    sid = _uid("sym", rel, qual, kind.value)
                    decs = [
                        lines[j].lstrip("@").strip()
                        for j in range(max(0, i - 4), i - 1)
                        if lines[j].strip().startswith("@")
                    ]
                    ek, route = self._classify_entrypoint(decs, name)
                    fg.symbols.append(Symbol(
                        id=sid, name=name, qualified=qual, kind=kind, file=rel,
                        line_start=i, line_end=i, signature=line.strip()[:300], decorators=decs,
                        is_entrypoint=bool(ek), entrypoint_kind=ek, route=route,
                        has_auth_decorator=any(a in d for d in decs for a in tax.AUTH_DECORATORS),
                    ))
                    fg.edges.append(Edge(src=mod_id, dst=sid, kind=EdgeKind.contains, file=rel, line=i))
                for c in call_re.findall(line):
                    if "." in c or c in tax.SINKS:
                        fg.edges.append(Edge(src=mod_id, dst=f"call::{c}", kind=EdgeKind.call,
                                             file=rel, line=i, resolved=False))
            self._scan_literals(fg, text, rel)
            self._merge(graph, fg)
        self._resolve_calls(graph)
        return graph


def severity_of(name: str) -> Severity:
    try:
        return Severity(name)
    except ValueError:
        return Severity.medium
