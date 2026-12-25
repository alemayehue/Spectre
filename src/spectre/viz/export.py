"""Export the property graph, findings, and attack ledger for the 3D view.

The geometry here is the *same* graph the blue team queries, so the visualisation costs
nothing extra to maintain - it is a projection of data the harness already computed.

Node budget matters: a real codebase has tens of thousands of symbols and a 3D force
layout with all of them is unusable. By default the export keeps the attack surface -
entrypoints, symbols carrying findings, and their immediate neighbourhood - which is both
what a reviewer cares about and what renders at 60fps.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..graph.builder import CodeGraph
from ..graph.query import GraphQuery
from ..loop.ledger import Ledger
from ..models import Finding, SymbolKind

DEFAULT_NODE_BUDGET = 400

# A virtual node standing for everything outside the trust boundary. It gives every HTTP
# entrypoint an inbound edge, which matters for the replay: when the vulnerable handler
# *is* the entrypoint there would otherwise be no path for the attack pulse to travel.
EXTERNAL_NODE = "__external__"


@dataclass
class VizExport:
    nodes: list[dict[str, Any]]
    links: list[dict[str, Any]]
    traces: list[dict[str, Any]]
    attempts: list[dict[str, Any]]
    findings: list[dict[str, Any]]
    rounds: list[dict[str, Any]]
    stats: dict[str, Any]
    meta: dict[str, Any]


def _severity_of(f: Finding) -> int:
    return f.severity.rank


def _resolve_symbol(graph: CodeGraph, ref: str) -> str:
    """Map a finding's symbol reference onto a graph id.

    Findings rebuilt from the ledger carry a *qualified name* (that is what an attempt
    records), while findings produced live carry an id. Accepting both keeps the two
    paths rendering identically instead of silently dropping every severity.
    """
    if not ref:
        return ""
    if ref in graph.symbols:
        return ref
    for sid, sym in graph.symbols.items():
        if sym.qualified == ref or sym.name == ref:
            return sid
    return ""


def _norm_path(p: str) -> str:
    return p.replace("\\", "/").removeprefix("./")


def _module_index(graph: CodeGraph) -> dict[str, str]:
    """File path -> id of that file's module symbol."""
    return {
        _norm_path(sym.file): sid
        for sid, sym in graph.symbols.items()
        if sym.kind == SymbolKind.module
    }


def _resolve_findings(graph: CodeGraph, findings: list[Finding]) -> list[Finding]:
    """Attach each finding to a graph node.

    A finding with no enclosing symbol (a module-level hardcoded secret, say) falls back
    to its file's module node, so it still colours a sphere and can be focused.
    """
    modules = _module_index(graph)
    out = []
    for f in findings:
        sid = _resolve_symbol(graph, f.symbol_id)
        if not sid and f.file:
            sid = modules.get(_norm_path(f.file), "")
        if sid and sid != f.symbol_id:
            f = f.model_copy(update={"symbol_id": sid})
        out.append(f)
    return out


def build_export(
    graph: CodeGraph,
    findings: list[Finding],
    ledger: Ledger,
    *,
    node_budget: int = DEFAULT_NODE_BUDGET,
    include_all: bool = False,
    target: str = "",
) -> VizExport:
    query = GraphQuery(graph)
    attempts = ledger.attempts()
    findings = _resolve_findings(graph, findings)

    severity_by_symbol: dict[str, int] = {}
    for f in findings:
        if not f.symbol_id:
            continue
        severity_by_symbol[f.symbol_id] = max(
            severity_by_symbol.get(f.symbol_id, -1), _severity_of(f)
        )

    exposed = query.exposed_symbols()
    keep: set[str] = set()
    # Attempts record the *qualified* symbol name, so map it back to a graph id.
    qual_to_id = {s.qualified: sid for sid, s in graph.symbols.items()}
    attacked_ids = {qual_to_id[a.symbol] for a in attempts if a.symbol in qual_to_id}

    if include_all:
        keep = set(graph.symbols)
    else:
        # Attack surface first: entrypoints, anything with a finding, anything attacked.
        keep |= {s.id for s in graph.entrypoints()}
        keep |= set(severity_by_symbol)
        keep |= attacked_ids
        # Then the immediate neighbourhood so the traces have somewhere to travel.
        for sid in list(keep):
            for e in graph.edges:
                if e.src == sid and e.dst in graph.symbols:
                    keep.add(e.dst)
                elif e.dst == sid and e.src in graph.symbols:
                    keep.add(e.src)
        # Finally, fill the remaining budget with the most architecturally central symbols.
        if len(keep) < node_budget:
            ranked = sorted(
                (s for sid, s in graph.symbols.items() if sid not in keep),
                key=lambda s: -(s.fan_in * 2 + s.fan_out + (5 if s.is_entrypoint else 0)),
            )
            keep |= {s.id for s in ranked[: node_budget - len(keep)]}
        elif len(keep) > node_budget:
            # Trim the least central members that carry no finding and are not entrypoints.
            ranked = sorted(
                keep,
                key=lambda sid: (
                    sid in severity_by_symbol,
                    graph.symbols[sid].is_entrypoint,
                    graph.symbols[sid].fan_in,
                ),
            )
            keep = set(ranked[-node_budget:])

    nodes: list[dict[str, Any]] = []
    for sid in keep:
        sym = graph.symbols.get(sid)
        if sym is None:
            continue
        sev = severity_by_symbol.get(sid, -1)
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
            "entrypoint_kind": sym.entrypoint_kind,
            "exposed": sid in exposed,
            "fan_in": sym.fan_in,
            "fan_out": sym.fan_out,
            "severity": sev,
            # Radius is a secondary encoding for severity, so critical is legible without
            # relying on colour alone.
            "radius": round(
                1.6 + (sev + 1) * 0.75 + min(4.0, sym.fan_in * 0.35)
                + (1.2 if sym.is_entrypoint else 0.0), 2
            ),
            "critical": sev >= 4,
            "findings": [f.id for f in findings if f.symbol_id == sid][:12],
        })

    links = [
        {"source": e.src, "target": e.dst, "kind": e.kind.value}
        for e in graph.edges
        if e.src in keep and e.dst in keep
        and e.kind.value in ("call", "contains", "import", "inherit")
    ]

    # Trust boundary: every externally reachable entrypoint gets an inbound edge from
    # "outside", which is where an attack actually starts.
    entry_ids = [sid for sid in keep
                 if graph.symbols[sid].is_entrypoint
                 and graph.symbols[sid].entrypoint_kind == "http"]
    if entry_ids:
        nodes.append({
            "id": EXTERNAL_NODE, "name": "EXTERNAL", "qualified": "(outside the trust boundary)",
            "kind": "external", "file": "", "line": 0, "route": None, "auth": False,
            "entrypoint": False, "entrypoint_kind": None, "exposed": True,
            "fan_in": 0, "fan_out": len(entry_ids), "severity": -1,
            "radius": 7.0, "critical": False, "findings": [], "external": True,
        })
        keep.add(EXTERNAL_NODE)
        links += [{"source": EXTERNAL_NODE, "target": sid, "kind": "exposes"}
                  for sid in entry_ids]

    # Attack traces: the path an exploit travels, from outside the boundary to the sink.
    traces: list[dict[str, Any]] = []
    for f in findings:
        path = query.path_to_entrypoint(f.symbol_id) or []
        path = [p for p in path if p in keep]
        if not path and f.symbol_id in keep:
            path = [f.symbol_id]
        if path and graph.symbols.get(path[0]) and graph.symbols[path[0]].entrypoint_kind == "http":
            path = [EXTERNAL_NODE, *path]
        if path:
            traces.append({
                "finding_id": f.id, "symbol_id": f.symbol_id, "cwe": f.cwe,
                "severity": f.severity.value, "title": f.title,
                "file": f.file, "line": f.line,
                "path": path,
                "controls": _controls_for(f, findings),
            })

    attempt_rows = [
        {
            "id": a.id, "round": a.round, "cwe": a.cwe, "technique": a.technique,
            "outcome": a.outcome.value, "impact": a.impact[:400],
            "finding_id": a.finding_id, "symbol": a.symbol, "file": a.file,
            "duration_ms": a.duration_ms, "ts": a.ts,
            "structure_features": a.structure_features,
            "path": next(
                (t["path"] for t in traces
                 if t["finding_id"] == a.finding_id and t["path"]),
                [],
            ),
        }
        for a in attempts
    ]

    finding_rows = [
        {
            "id": f.id, "cwe": f.cwe, "title": f.title,
            "severity": f.severity.value, "severity_rank": f.severity.rank,
            "confidence": f.confidence, "file": f.file, "line": f.line,
            "symbol_id": f.symbol_id, "checker": f.checker, "status": f.status,
            "evidence": f.evidence[:400], "reachable": f.reachable_from_entrypoint,
            "attacked": any(a.finding_id == f.id for a in attempts),
            "exploited": any(
                a.finding_id == f.id and a.outcome.value == "exploited" for a in attempts
            ),
        }
        for f in findings
    ]

    rounds = _round_series(ledger)
    stats = graph.stats()
    meta = {
        "target": target,
        "node_budget": node_budget,
        "truncated": (not include_all) and len(graph.symbols) > len(nodes),
        "total_symbols": len(graph.symbols),
        "rendered_symbols": len(nodes),
        "totals": ledger.totals(),
        "tactics": _top_tactics(ledger),
    }
    return VizExport(
        nodes=nodes, links=links, traces=traces, attempts=attempt_rows,
        findings=finding_rows, rounds=rounds, stats=stats, meta=meta,
    )


def _controls_for(f: Finding, findings: list[Finding]) -> str:
    m = __import__("re").search(r"controls: ([^;]+)", f.evidence or "")
    return m.group(1).strip() if m else ""


def _round_series(ledger: Ledger) -> list[dict[str, Any]]:
    """Per-round cost and outcome series - the evidence for 'each run gets cheaper'."""
    costs = list(ledger.rows("cost"))
    runs = {r.get("run_id"): r for r in ledger.runs()}
    by_run: dict[str, dict[str, Any]] = {}
    for row in costs:
        rid = row.get("run_id", "?")
        d = by_run.setdefault(rid, {"tokens": 0, "calls": 0, "cached": 0})
        d["tokens"] += int(row.get("prompt_tokens", 0)) + int(row.get("completion_tokens", 0))
        d["calls"] += 1
        d["cached"] += 1 if row.get("cache_hit") else 0

    attempts_by_run: dict[str, dict[str, int]] = {}
    for row in ledger.rows("attempt"):
        rid = row.get("run_id", "?")
        d = attempts_by_run.setdefault(rid, {"attempts": 0, "exploited": 0})
        d["attempts"] += 1
        if row.get("outcome") == "exploited":
            d["exploited"] += 1

    out = []
    for rid in runs:
        cost = by_run.get(rid, {"tokens": 0, "calls": 0, "cached": 0})
        att = attempts_by_run.get(rid, {"attempts": 0, "exploited": 0})
        summary = runs[rid] or {}
        # Prefer the harness's own cache figure: it covers the graph and checker caches,
        # which is where the savings actually come from on a token-free run.
        llm_rate = round(cost["cached"] / cost["calls"], 4) if cost["calls"] else 0.0
        out.append({
            "run_id": rid,
            "round": summary.get("round") or 0,
            "tokens": cost["tokens"],
            "calls": cost["calls"],
            "cached_calls": cost["cached"],
            "cache_hit_rate": summary.get("cache_hit_rate") or llm_rate,
            "findings": summary.get("findings", 0),
            "attempts": att["attempts"],
            "exploited": att["exploited"],
            "seconds": summary.get("seconds", 0),
        })
    out.sort(key=lambda r: (r["round"] or 0, r["run_id"]))
    return out


def _top_tactics(ledger: Ledger, limit: int = 25) -> list[dict[str, Any]]:
    stats = ledger.tactic_stats()
    rows = [
        {"key": k, "cwe": k.split("|")[0],
         "technique": k.split("|")[1] if len(k.split("|")) > 1 else "",
         "structure": k.split("|")[2] if len(k.split("|")) > 2 else "any", **v}
        for k, v in stats.items()
    ]
    rows.sort(key=lambda r: (-r["win_rate"], -r["tries"]))
    return rows[:limit]


def export_bundle(
    graph: CodeGraph, findings: list[Finding], ledger: Ledger, out_dir: Path,
    *, node_budget: int = DEFAULT_NODE_BUDGET, include_all: bool = False, target: str = "",
) -> Path:
    """Write the payload the dashboard fetches. One JSON file, one round trip."""
    out_dir.mkdir(parents=True, exist_ok=True)
    bundle = build_export(
        graph, findings, ledger, node_budget=node_budget,
        include_all=include_all, target=target,
    )
    payload = {
        "nodes": bundle.nodes, "links": bundle.links, "traces": bundle.traces,
        "attempts": bundle.attempts, "findings": bundle.findings,
        "rounds": bundle.rounds, "stats": bundle.stats, "meta": bundle.meta,
    }
    path = out_dir / "spectre-data.json"
    path.write_text(json.dumps(payload))
    return path
