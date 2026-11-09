"""Queries over the code property graph.

Everything here is deterministic and token-free. The point is to answer the questions
an LLM would otherwise burn context on: what is reachable from the network, what breaks
if this symbol changes, and what is the smallest piece of code worth reasoning about.
"""

from __future__ import annotations

from collections import deque
from typing import Any

from ..models import EdgeKind, Symbol, TaintSlice
from .builder import CodeGraph


class GraphQuery:
    def __init__(self, graph: CodeGraph):
        self.g = graph
        self._rev_calls: dict[str, list[str]] = {}
        self._fwd_calls: dict[str, list[str]] = {}
        for e in graph.edges:
            if e.kind != EdgeKind.call:
                continue
            self._fwd_calls.setdefault(e.src, []).append(e.dst)
            self._rev_calls.setdefault(e.dst, []).append(e.src)

    # ---- reachability ------------------------------------------------------
    def exposed_symbols(self, kinds: tuple[str, ...] = ("http", "cli", "task")) -> set[str]:
        """Symbols transitively reachable from an external entrypoint.

        This is the single highest-value question in the whole harness: an unreachable
        vulnerability is a code smell, an exposed one is an incident. Filtering on it
        before spending any tokens is what keeps triage cheap.
        """
        seeds = [s.id for s in self.g.symbols.values()
                 if s.is_entrypoint and (s.entrypoint_kind in kinds or not kinds)]
        seen: set[str] = set(seeds)
        q = deque(seeds)
        while q:
            cur = q.popleft()
            for nxt in self._fwd_calls.get(cur, []):
                if nxt not in seen and nxt in self.g.symbols:
                    seen.add(nxt)
                    q.append(nxt)
        return seen

    def path_to_entrypoint(self, symbol_id: str, max_depth: int = 6) -> list[str] | None:
        """Shortest reverse-call path from an entrypoint down to `symbol_id`."""
        if symbol_id not in self.g.symbols:
            return None
        if self.g.symbols[symbol_id].is_entrypoint:
            return [symbol_id]
        q: deque[tuple[str, list[str]]] = deque([(symbol_id, [symbol_id])])
        seen = {symbol_id}
        while q:
            cur, path = q.popleft()
            if len(path) > max_depth:
                continue
            if self.g.symbols.get(cur) and self.g.symbols[cur].is_entrypoint:
                return list(reversed(path))
            for nxt in self._rev_calls.get(cur, []):
                if nxt not in seen:
                    seen.add(nxt)
                    q.append((nxt, [*path, nxt]))
        return None

    def blast_radius(self, symbol_id: str, max_depth: int = 4) -> set[str]:
        """Everything that transitively depends on `symbol_id` (reverse call graph)."""
        seen: set[str] = set()
        q: deque[tuple[str, int]] = deque([(symbol_id, 0)])
        while q:
            cur, d = q.popleft()
            if d >= max_depth:
                continue
            for nxt in self._rev_calls.get(cur, []):
                if nxt not in seen:
                    seen.add(nxt)
                    q.append((nxt, d + 1))
        return seen

    # ---- structure features (feed red-team prioritisation + learning) ------
    def structure_features(self, symbol_id: str, slice_: TaintSlice | None = None) -> dict[str, Any]:
        """A compact, comparable description of *where* in the architecture a bug sits.

        The learning loop keys on these features, not on prose, so "which structures
        were successfully exploited" becomes a measurable, aggregatable signal.
        """
        sym = self.g.symbols.get(symbol_id)
        if sym is None:
            return {"known": False}
        path = self.path_to_entrypoint(symbol_id)
        exposed = self.exposed_symbols()
        return {
            "known": True,
            "kind": sym.kind.value,
            "is_entrypoint": sym.is_entrypoint,
            "entrypoint_kind": sym.entrypoint_kind,
            "has_route": bool(sym.route),
            "has_auth": sym.has_auth_decorator,
            "reachable_from_entrypoint": symbol_id in exposed,
            "depth_from_entrypoint": (len(path) - 1) if path else None,
            "fan_in": sym.fan_in,
            "fan_out": sym.fan_out,
            "is_async": sym.is_async,
            "param_count": len(sym.params),
            "body_size": sym.span,
            "module": sym.file.split("/")[0] if "/" in sym.file else sym.file,
            "has_sanitizer": bool(slice_ and slice_.sanitized),
            "cwe": slice_.cwe if slice_ else None,
        }

    # ---- compact context for the LLM --------------------------------------
    def digest(self, symbol_id: str, slice_: TaintSlice | None = None, max_chars: int = 2600) -> str:
        """The entire prompt payload for one finding.

        Intentionally excludes the full file. A digest is typically 400-900 characters
        where the enclosing file would be 10-40k.
        """
        sym = self.g.symbols.get(symbol_id)
        parts: list[str] = []
        if sym:
            parts.append(f"# {sym.qualified}  [{sym.kind.value}]  {sym.file}:{sym.line_start}")
            parts.append(f"signature: {sym.signature}")
            if sym.decorators:
                parts.append(f"decorators: @{', @'.join(sym.decorators)}")
            if sym.route:
                parts.append(f"route: {sym.route}")
            if sym.doc:
                parts.append(f"doc: {sym.doc[:160]}")
            callers = [self.g.symbols[c].qualified for c in self._rev_calls.get(symbol_id, [])[:5]
                       if c in self.g.symbols]
            callees = [self.g.symbols[c].qualified for c in self._fwd_calls.get(symbol_id, [])[:6]
                       if c in self.g.symbols]
            if callers:
                parts.append("called_by: " + ", ".join(callers))
            if callees:
                parts.append("calls: " + ", ".join(callees))
            feat = self.structure_features(symbol_id, slice_)
            parts.append(
                "exposure: "
                f"entrypoint={feat.get('is_entrypoint')} auth={feat.get('has_auth')} "
                f"reachable={feat.get('reachable_from_entrypoint')} "
                f"depth={feat.get('depth_from_entrypoint')}"
            )
        if slice_:
            parts.append(f"\n## taint flow  ({slice_.source} -> {slice_.sink}, {slice_.cwe})")
            parts.append(f"variables: {', '.join(slice_.flow) or 'n/a'}")
            parts.append(f"sanitizer_seen: {slice_.sanitizer or 'none'}")
            parts.append("```python\n" + slice_.code + "\n```")
        out = "\n".join(parts)
        return out[:max_chars]

    # ---- visualisation export ---------------------------------------------
    def export_for_viz(self, findings: list[Any] = (), attempts: list[Any] = ()) -> dict[str, Any]:
        """Nodes/links payload consumed by the 3D view.

        Node size encodes fan-in (architectural importance); colour encodes worst
        finding severity; attack traces are separate link objects so they can animate.
        """
        sev_rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        worst: dict[str, int] = {}
        for f in findings:
            sid = getattr(f, "symbol_id", "") or ""
            r = sev_rank.get(getattr(f, "severity", None).value
                             if hasattr(getattr(f, "severity", None), "value")
                             else str(getattr(f, "severity", "info")), 0)
            worst[sid] = max(worst.get(sid, 0), r)

        nodes = []
        for sid, sym in self.g.symbols.items():
            if sym.kind.value == "module" and sym.span > 4000:
                continue
            nodes.append({
                "id": sid,
                "name": sym.name,
                "qualified": sym.qualified,
                "kind": sym.kind.value,
                "file": sym.file,
                "line": sym.line_start,
                "route": sym.route,
                "auth": sym.has_auth_decorator,
                "entrypoint": sym.is_entrypoint,
                "fan_in": sym.fan_in,
                "fan_out": sym.fan_out,
                "severity": max((v for k, v in worst.items() if k == sid), default=-1),
                "size": min(14, 3 + sym.fan_in * 0.9 + (4 if sym.is_entrypoint else 0)),
            })
        present = {n["id"] for n in nodes}
        links = []
        for e in self.g.edges:
            if e.src in present and e.dst in present and e.kind in (
                EdgeKind.call, EdgeKind.contains, EdgeKind.import_, EdgeKind.inherit
            ):
                links.append({"source": e.src, "target": e.dst, "kind": e.kind.value})

        traces = []
        for f in findings:
            path = self.path_to_entrypoint(getattr(f, "symbol_id", "")) or []
            if len(path) > 1:
                traces.append({
                    "finding_id": getattr(f, "id", ""),
                    "cwe": getattr(f, "cwe", ""),
                    "path": [p for p in path if p in present],
                })

        return {
            "nodes": nodes,
            "links": links,
            "traces": traces,
            "stats": self.g.stats(),
        }

    # ---- misc --------------------------------------------------------------
    def slice_by_id(self, slice_id: str) -> TaintSlice | None:
        for s in self.g.slices:
            if s.id == slice_id:
                return s
        return None

    def symbol(self, symbol_id: str) -> Symbol | None:
        return self.g.symbols.get(symbol_id)
