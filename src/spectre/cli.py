"""Spectre command line."""

from __future__ import annotations

import contextlib
import json
import time
import webbrowser
from pathlib import Path

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from . import __version__
from .cache import Cache
from .config import DEFAULT_CONFIG_YAML, Config
from .graph import GraphQuery, builder_for, detect_languages
from .llm.budget import Budget
from .llm.client import Router
from .loop.gate import run_eval
from .loop.ledger import Ledger
from .loop.orchestrator import Orchestrator
from .models import Outcome, Severity

app = typer.Typer(
    add_completion=False, no_args_is_help=True,
    help="Adversarial blue/red security harness with a gated self-improvement loop.",
)
console = Console()
err = Console(stderr=True, style="bold red")

SEV_STYLE = {
    "critical": "bold white on red", "high": "red", "medium": "yellow",
    "low": "cyan", "info": "dim",
}
OUT_STYLE = {
    "exploited": "bold white on red", "blocked": "yellow", "failed": "dim",
    "error": "cyan", "refused": "magenta", "not_weaponised": "blue",
}


_NUM = {"justify": "right"}
_NOWRAP = {"no_wrap": True}


def _table(title: str, *cols: str | tuple[str, dict]) -> Table:
    """Build a rich Table from column specs.

    A bare string is a plain column; a `(name, kwargs)` tuple passes options through, so
    alignment and wrapping stay declarative at the call site.
    """
    t = Table(title=title)
    for c in cols:
        if isinstance(c, str):
            t.add_column(c)
        else:
            t.add_column(c[0], **c[1])
    return t


def _load(config: str | None, workdir: str | None) -> Config:
    cfg = Config.load(config) if config else Config.from_env()
    if workdir:
        cfg.workdir = Path(workdir)
    cfg.root = Path.cwd()
    cfg.ensure_dirs()
    return cfg


def _graph_language(graph) -> str:
    """Infer the language from the files actually in the graph.

    Deriving it from the graph rather than re-detecting from disk keeps the red team's
    arsenal and sandbox image consistent with what blue analysed, even if the target
    changed between the two stages.
    """
    from .graph import TS_EXTENSIONS

    if any(Path(f).suffix in TS_EXTENSIONS for f in graph.files):
        return "typescript"
    return "python"


def _build_graph(root: Path, cache, language: str | None = None):
    """Build the property graph, choosing the parser by language.

    Announces what it detected: scanning a TypeScript project with the Python parser
    silently finds nothing, which reads exactly like a clean codebase.
    """
    counts = detect_languages(root)
    chosen = language
    if chosen is None:
        chosen = "typescript" if counts["typescript"] > counts["python"] else "python"
    if counts[chosen] == 0 and sum(counts.values()) > 0:
        other = "python" if chosen == "typescript" else "typescript"
        err.print(
            f"no {chosen} sources under {root} (found {counts}); "
            f"pass --language {other} to override detection"
        )
    console.print(
        f"[dim]language: {chosen} "
        f"({counts['python']} py, {counts['typescript']} ts/js)[/dim]"
    )
    return builder_for(root, cache, language=chosen).build()


def _resolve_target(target: str, cfg: Config) -> Path:
    p = Path(target).expanduser().resolve()
    if not p.exists():
        err.print(f"target does not exist: {p}")
        raise typer.Exit(2)
    if cfg.allowed_paths:
        allowed = [Path(a).expanduser().resolve() for a in cfg.allowed_paths]
        if not any(_is_within(p, a) for a in allowed):
            err.print(
                f"refusing to operate on {p}\n"
                "not inside allowed_paths: " + ", ".join(str(a) for a in allowed)
            )
            raise typer.Exit(3)
    return p


def _is_within(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def _router(cfg: Config, ledger: Ledger, budget: Budget, run_id: str,
            cache: Cache | None = None) -> Router:
    """Build the model router.

    The cache must be shared with the rest of the run. Two Cache objects on the same
    SQLite file still share persisted entries, but each keeps its own counters, so a
    separate instance silently makes every LLM hit invisible in the cost report.
    """
    shared = cache or Cache(cfg.db_path, enabled=cfg.cache_llm)
    r = Router(cfg.routes, cache=shared, use_cache=cfg.cache_llm)
    r.on_call = lambda payload: ledger.record_cost(run_id, payload)
    return r


def _warn_no_model(cfg: Config) -> None:
    probe = Router(cfg.routes, cache=None, use_cache=False)
    for tier in ("triage", "reason"):
        if not probe.available(tier):  # type: ignore[arg-type]
            route = cfg.route(tier)  # type: ignore[arg-type]
            err.print(
                f"{tier} model unavailable ({route.backend}:{route.model}). "
                "Continuing deterministically - run `ollama serve` and pull the model, "
                "or set a paid backend in spectre.yaml."
            )
    probe.close()


# ---------------------------------------------------------------------------
@app.command()
def init(path: str = "spectre.yaml") -> None:
    """Write a starter spectre.yaml."""
    p = Path(path)
    if p.exists():
        err.print(f"{p} already exists; not overwriting")
        raise typer.Exit(1)
    p.write_text(DEFAULT_CONFIG_YAML)
    console.print(f"wrote [bold]{p}[/bold]")


@app.command()
def map(
    target: str = typer.Argument(..., help="Codebase directory to map"),
    config: str | None = typer.Option(None, "--config", "-c"),
    workdir: str | None = typer.Option(None, "--workdir"),
    language: str | None = typer.Option(
        None, "--language", "-l",
        help="python | typescript. Auto-detected from file counts when omitted.",
    ),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Build (or refresh) the cached code property graph."""
    cfg = _load(config, workdir)
    root = _resolve_target(target, cfg)
    started = time.time()
    cache = Cache(cfg.db_path, enabled=cfg.cache_graph)
    graph = _build_graph(root, cache if cfg.cache_graph else None, language)
    q = GraphQuery(graph)
    st = graph.stats()
    ms = int((time.time() - started) * 1000)
    cache.close()
    if json_out:
        console.print_json(json.dumps({**st, "seconds": round(ms / 1000, 3),
                                       "cache": cache.stats.as_dict(),
                                       "exposed": len(q.exposed_symbols())}))
        return
    t = _table(f"Property graph - {root.name}", "metric", ("value", _NUM))
    for k, v in st.items():
        t.add_row(k, str(v))
    t.add_row("exposed symbols", str(len(q.exposed_symbols())))
    t.add_row("taint slices", str(len(graph.slices)))
    t.add_row("parse time", f"{ms} ms")
    t.add_row("cache", f"{cache.stats.graph_hits} hits / {cache.stats.graph_misses} misses")
    if graph.ts_error:
        t.add_row("tree-sitter", f"[yellow]unavailable ({graph.ts_error[:40]})[/yellow]")
    console.print(t)


@app.command()
def scan(
    target: str = typer.Argument(...),
    config: str | None = typer.Option(None, "--config", "-c"),
    workdir: str | None = typer.Option(None, "--workdir"),
    no_llm: bool = typer.Option(False, "--no-llm", help="Deterministic triage only"),
    language: str | None = typer.Option(None, "--language", "-l"),
    min_severity: str = typer.Option("low", "--min-severity"),
    max_rows: int = typer.Option(60, "--max-rows"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Run the blue team: detect and triage, without exploiting anything."""
    from .blue import BlueTeam

    cfg = _load(config, workdir)
    root = _resolve_target(target, cfg)
    run_id = f"scan-{time.strftime('%Y%m%d-%H%M%S')}"
    ledger = Ledger(cfg.ledger_path)
    budget = Budget()
    cache = Cache(cfg.db_path, enabled=cfg.cache_graph or cfg.cache_llm)
    router = None if no_llm else _router(cfg, ledger, budget, run_id, cache=cache)
    if router:
        _warn_no_model(cfg)

    graph = _build_graph(root, cache if cfg.cache_graph else None, language)
    report = BlueTeam(cfg, router=router, cache=cache, budget=budget).analyse(
        graph, root, use_llm=not no_llm
    )
    floor = Severity(min_severity).rank
    rows = [f for f in report.confirmed if f.severity.rank >= floor]

    if json_out:
        console.print_json(json.dumps({
            "summary": report.summary(),
            "findings": [f.model_dump(mode="json") for f in rows],
        }))
        cache.close()
        return

    t = _table(
        f"Blue team - {root.name}  ({len(rows)} findings ≥ {min_severity})",
        ("sev", _NOWRAP), ("cwe", _NOWRAP), ("conf", _NUM),
        ("location", _NOWRAP), "title", ("exposed", {"justify": "center"}),
    )
    for f in rows[:max_rows]:
        t.add_row(
            f"[{SEV_STYLE[f.severity.value]}]{f.severity.value}[/{SEV_STYLE[f.severity.value]}]",
            f.cwe, f"{f.confidence:.2f}", f"{f.file}:{f.line}",
            f.title[:52], "yes" if f.reachable_from_entrypoint else "-",
        )
    console.print(t)
    s = report.summary()
    console.print(Panel(
        f"confirmed [bold]{s['confirmed']}[/bold]  ·  dismissed [bold]{s['dismissed']}[/bold]"
        f"  ·  triaged deterministically [bold]{s['triaged_deterministically']}[/bold]"
        f"  ·  triaged by model [bold]{s['triaged_by_llm']}[/bold]\n"
        f"tokens spent [bold]{s['tokens_spent']}[/bold]  ·  cache hit rate "
        f"[bold]{(s['cache'].get('hit_rate', 0) * 100):.0f}%[/bold]",
        title="triage", border_style="blue",
    ))
    cache.close()


@app.command()
def red(
    target: str = typer.Argument(...),
    config: str | None = typer.Option(None, "--config", "-c"),
    workdir: str | None = typer.Option(None, "--workdir"),
    limit: int = typer.Option(12, "--limit", help="Max exploits this round"),
    round_no: int = typer.Option(1, "--round"),
    no_llm: bool = typer.Option(False, "--no-llm", help="No model-authored bypasses"),
    language: str | None = typer.Option(None, "--language", "-l"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Plan only; do not execute"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Attack the current findings inside the sandbox."""
    from .blue import BlueTeam
    from .red import RedTeam
    from .red.sandbox import Sandbox

    cfg = _load(config, workdir)
    root = _resolve_target(target, cfg)
    run_id = f"red-{time.strftime('%Y%m%d-%H%M%S')}"
    ledger = Ledger(cfg.ledger_path)
    budget = Budget()
    cache = Cache(cfg.db_path, enabled=cfg.cache_graph or cfg.cache_llm)
    router = None if no_llm else _router(cfg, ledger, budget, run_id, cache=cache)
    if router:
        _warn_no_model(cfg)

    graph = _build_graph(root, cache if cfg.cache_graph else None, language)
    findings = BlueTeam(cfg, router=router, cache=cache, budget=budget).analyse(
        graph, root, use_llm=not no_llm
    ).findings

    team = RedTeam(cfg, ledger, root=root, router=router, budget=budget,
                   language=_graph_language(graph))
    if dry_run:
        cands = team.strategy.plan(findings, graph, GraphQuery(graph), limit=limit)
        t = _table(
            f"Attack plan - {len(cands)} candidates",
            ("score", _NUM), "cwe", "technique", "target", "why",
        )
        for c in cands:
            t.add_row(f"{c.score:.1f}", c.finding.cwe, c.template.technique,
                      (c.finding.file + ":" + str(c.finding.line))[:28],
                      "; ".join(c.reasons)[:66])
        console.print(t)
        cache.close()
        return

    ok, msg = Sandbox(cfg.sandbox).ensure_image() if cfg.sandbox.enabled else (False, "disabled")
    if cfg.sandbox.enabled and not ok:
        err.print(f"sandbox unavailable: {msg}")
        err.print("Exploits will be refused rather than run on the host.")
    report = team.attack(findings, graph, round_no=round_no, run_id=run_id, limit=limit)
    ledger.record_run(run_id, report.summary())

    if json_out:
        console.print_json(json.dumps({
            "summary": report.summary(),
            "attempts": [a.model_dump(mode="json") for a in report.attempts],
        }))
        cache.close()
        return

    t = _table(
        f"Red team - {root.name} (round {round_no})",
        ("outcome", _NOWRAP), ("cwe", _NOWRAP), "technique",
        ("target", _NOWRAP), "impact",
    )
    for a in report.attempts:
        st = OUT_STYLE.get(a.outcome.value, "dim")
        t.add_row(f"[{st}]{a.outcome.value}[/{st}]", a.cwe, a.technique[:26],
                  a.symbol.split(".")[-1][:20], (a.impact or "")[:58])
    console.print(t)
    s = report.summary()
    console.print(Panel(
        f"attempts [bold]{s['attempts']}[/bold]  ·  exploited [bold red]{s['exploited']}[/bold red]"
        f"  ·  bypasses {s['bypasses_succeeded']}/{s['bypasses_requested']}\n"
        f"tokens spent [bold]{s['tokens_spent']}[/bold]",
        title="round", border_style="red",
    ))
    cache.close()


@app.command()
def loop(
    target: str = typer.Argument(...),
    rounds: int = typer.Option(1, "--rounds", "-n"),
    config: str | None = typer.Option(None, "--config", "-c"),
    workdir: str | None = typer.Option(None, "--workdir"),
    limit: int = typer.Option(12, "--limit"),
    language: str | None = typer.Option(None, "--language", "-l"),
    no_llm: bool = typer.Option(False, "--no-llm"),
    no_learn: bool = typer.Option(False, "--no-learn"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Run the full blue -> red -> learn cycle."""
    cfg = _load(config, workdir)
    root = _resolve_target(target, cfg)
    ledger = Ledger(cfg.ledger_path)
    budget = Budget()
    cache = Cache(cfg.db_path, enabled=cfg.cache_graph or cfg.cache_llm)
    router = None if no_llm else _router(
        cfg, ledger, budget, f"loop-{int(time.time())}", cache=cache
    )
    if router:
        _warn_no_model(cfg)

    orch = Orchestrator(cfg, root, router=router, ledger=ledger, cache=cache,
                        budget=budget, language=language)
    report = orch.run(rounds=rounds, use_llm=not no_llm,
                      learn_between_rounds=not no_learn, limit=limit)
    orch.close()

    if json_out:
        console.print_json(json.dumps(report.as_dict()))
        return

    t = _table(
        f"Spectre loop - {root.name}",
        ("round", _NUM), ("findings", _NUM), ("exploited", _NUM), ("tokens", _NUM),
        ("cache hit", _NUM), ("promoted", _NUM), ("secs", _NUM),
    )
    for r in report.rounds:
        t.add_row(
            str(r.index), str(r.findings),
            f"[red]{r.exploited}[/red]" if r.exploited else "0",
            f"{r.tokens:,}", f"{r.cache_hit_rate * 100:.0f}%",
            str(r.learn.promoted if r.learn else "-"),
            f"{r.ms / 1000:.1f}",
        )
    console.print(t)
    b = report.budget.report()
    last = report.rounds[-1].cache_breakdown if report.rounds else {}
    cache_line = "  ".join(
        f"{name} {v['rate']:.0%} ({int(v['hits'])}/{int(v['hits']) + int(v['misses'])})"
        for name, v in last.items()
    ) or "n/a"
    console.print(Panel(
        f"total tokens [bold]{b['total_tokens']:,}[/bold] over [bold]{b['total_calls']}[/bold] "
        f"calls ({b['cached_calls']} served from cache)\n"
        f"by tier: " + (", ".join(
            f"{k}={v['tokens']:,}" for k, v in b["by_tier"].items()
        ) or "none") + "\n"
        f"last round cache: {cache_line}",
        title="cost", border_style="blue",
    ))
    if report.final_eval:
        e = report.final_eval
        console.print(Panel(
            f"recall [bold]{e.recall:.1%}[/bold]  ·  false positives [bold]{e.false_positives}[/bold]"
            f"  ·  red coverage [bold]{e.red_coverage:.1%}[/bold]\n"
            f"composite [bold]{e.composite():.4f}[/bold]  ·  gate "
            f"[{'bold green' if e.passed else 'bold red'}]{'PASS' if e.passed else 'FAIL'}[/]",
            title="frozen eval", border_style="green" if e.passed else "red",
        ))


@app.command()
def learn(
    target: str | None = typer.Option(
        None, "--target", "-t",
        help="Codebase the ledger came from. Needed to verify a proposed detection "
             "signature actually fires; without it inert signatures cannot be rejected.",
    ),
    config: str | None = typer.Option(None, "--config", "-c"),
    workdir: str | None = typer.Option(None, "--workdir"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Mine and propose, promote nothing"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Mine the ledger and promote gated improvements to the playbooks."""
    from .loop.learn import Learner

    cfg = _load(config, workdir)
    ledger = Ledger(cfg.ledger_path)
    budget = Budget()
    cache = Cache(cfg.db_path, enabled=cfg.cache_llm)
    router = _router(cfg, ledger, budget, f"learn-{int(time.time())}", cache=cache)
    root = _resolve_target(target, cfg) if target else None
    if root is None:
        err.print(
            "no --target given: inert detection signatures cannot be verified against "
            "source, so only tactic changes will be promoted."
        )
    learner = Learner(cfg, ledger, router=router, budget=budget, root=root)
    attempts = ledger.attempts()
    if not attempts:
        err.print("ledger has no attempts yet - run `spectre red` or `spectre loop` first")
        raise typer.Exit(1)

    findings = _findings_from_ledger(ledger)
    report = learner.learn(findings, attempts, dry_run=dry_run)
    if not dry_run:
        learner.write_playbooks(report)

    if json_out:
        console.print_json(json.dumps(report.summary()))
        return

    t = _table("Mined weaknesses", "kind", "cwe", "technique", "detail")
    for w in report.weaknesses[:40]:
        t.add_row(w.kind, w.cwe, w.technique[:22], w.detail[:64])
    console.print(t)

    t2 = _table(
        "Promotion gate",
        "kind", "payload", ("before", _NUM), ("after", _NUM), "verdict", "why",
    )
    for r in report.results[:40]:
        pay = r.proposal.payload
        desc = pay.get("pattern") or f"{pay.get('cwe')}/{pay.get('technique')}"
        v = "[green]PROMOTED[/green]" if r.accepted else "[red]rejected[/red]"
        t2.add_row(r.proposal.kind, str(desc)[:34], f"{r.before:.4f}", f"{r.after:.4f}",
                   v, r.reason[:52])
    console.print(t2)
    console.print(Panel(
        f"{len(report.weaknesses)} weaknesses · {len(report.proposals)} proposals · "
        f"[bold green]{report.promoted}[/bold green] promoted · "
        f"{len(report.results) - report.promoted} rejected\n"
        f"tokens spent [bold]{report.budget.total_tokens}[/bold]",
        border_style="green" if report.promoted else "blue",
    ))
    if not dry_run:
        console.print(f"blue playbook: [bold]{cfg.blue_playbook}[/bold]")
        console.print(f"red playbook:  [bold]{cfg.red_playbook}[/bold]")


def _findings_from_ledger(ledger: Ledger):
    """Reconstruct findings referenced by recorded attempts (best effort).

    Attempts carry the severity, line, and title they were raised with, so a dashboard
    built purely from the ledger still renders accurate priorities.
    """
    from .models import Finding

    seen: dict[str, Finding] = {}
    for row in ledger.rows("attempt"):
        fid = row.get("finding_id") or ""
        if not fid or fid in seen:
            continue
        try:
            severity = Severity(row.get("severity") or "high")
        except ValueError:
            severity = Severity.high
        seen[fid] = Finding(
            id=fid, cwe=row.get("cwe", "CWE-Other"),
            title=row.get("title") or row.get("technique", ""),
            severity=severity, confidence=0.8, file=row.get("file", ""),
            line=int(row.get("line") or 0), symbol_id=row.get("symbol", ""),
            checker="ledger", evidence=row.get("impact", "")[:300],
            reachable_from_entrypoint=True,
        )
    return list(seen.values())


@app.command("eval")
def eval_cmd(
    config: str | None = typer.Option(None, "--config", "-c"),
    workdir: str | None = typer.Option(None, "--workdir"),
    fixture_root: str | None = typer.Option(None, "--fixtures"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Score the harness against the frozen fixtures."""
    cfg = _load(config, workdir)
    cfg.semgrep = False
    cfg.osv = False
    score = run_eval(cfg, Path(fixture_root) if fixture_root else None)
    if json_out:
        console.print_json(json.dumps(score.as_dict()))
        if not score.passed:
            raise typer.Exit(1)
        return
    t = _table(
        "Frozen evaluation",
        "fixture", ("expected", _NUM), ("matched", _NUM), ("recall", _NUM),
        ("FP", _NUM), ("crit/high FP", _NUM),
    )
    for f in score.fixtures:
        t.add_row(f.name, str(f.expected), str(f.matched), f"{f.recall:.0%}",
                  str(f.false_positive_count), str(f.critical_or_high))
    console.print(t)
    for f in score.fixtures:
        for m in f.missed:
            console.print(f"  [yellow]missed[/yellow] {f.name}: {m}")
        for fp in f.false_positives[:8]:
            console.print(f"  [red]false positive[/red] {f.name}: {fp}")
    console.print(Panel(
        f"recall [bold]{score.recall:.1%}[/bold] · FP [bold]{score.false_positives}[/bold]"
        f" · composite [bold]{score.composite():.4f}[/bold] · "
        f"[{'bold green' if score.passed else 'bold red'}]{'PASS' if score.passed else 'FAIL'}[/]",
        border_style="green" if score.passed else "red",
    ))
    # Non-zero on FAIL so CI (and any script) can gate on the frozen eval.
    if not score.passed:
        raise typer.Exit(1)


@app.command()
def cost(
    config: str | None = typer.Option(None, "--config", "-c"),
    workdir: str | None = typer.Option(None, "--workdir"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Show token spend and cache effectiveness per run."""
    cfg = _load(config, workdir)
    ledger = Ledger(cfg.ledger_path)
    by_run = ledger.cost_by_run()
    if json_out:
        console.print_json(json.dumps({"by_run": by_run, "totals": ledger.totals()}))
        return
    t = _table(
        "Cost per run",
        "run", ("calls", _NUM), ("tokens", _NUM), ("cached", _NUM), ("hit rate", _NUM),
    )
    for rid, v in by_run.items():
        rate = v["cached"] / v["calls"] if v["calls"] else 0
        t.add_row(rid, str(v["calls"]), f"{v['tokens']:,}", str(v["cached"]), f"{rate:.0%}")
    console.print(t)
    tot = ledger.totals()
    console.print(Panel(
        f"runs [bold]{tot['runs']}[/bold] · calls [bold]{tot['llm_calls']}[/bold] · "
        f"tokens [bold]{tot['tokens']:,}[/bold] · cache hit [bold]{tot['cache_hit_rate']:.0%}[/bold]\n"
        f"attempts [bold]{tot['attempts']}[/bold] · outcomes {tot['outcomes']}",
        border_style="blue",
    ))


@app.command()
def tactics(
    config: str | None = typer.Option(None, "--config", "-c"),
    workdir: str | None = typer.Option(None, "--workdir"),
    min_tries: int = typer.Option(2, "--min-tries"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Show which techniques worked on which structures - the red team's memory."""
    cfg = _load(config, workdir)
    ledger = Ledger(cfg.ledger_path)
    stats = ledger.tactic_stats()
    if json_out:
        console.print_json(json.dumps(stats))
        return

    base: dict[str, dict] = {}
    structured: dict[str, list[tuple[str, dict]]] = {}
    for key, s in stats.items():
        parts = key.split("|")
        if len(parts) < 2:
            continue
        tech_key = f"{parts[0]}|{parts[1]}"
        if len(parts) == 2:
            base[tech_key] = s
        else:
            structured.setdefault(tech_key, []).append((parts[2], s))

    def style(rate: float) -> str:
        return "red" if rate >= 0.6 else ("yellow" if rate > 0 else "dim")

    t = _table(
        "Tactic performance (aggregate)",
        "cwe", "technique", ("tries", _NUM), ("wins", _NUM),
        ("blocked", _NUM), ("rate", _NUM),
    )
    for key, s in sorted(base.items(), key=lambda kv: (-kv[1]["win_rate"], -kv[1]["tries"])):
        if s["tries"] < min_tries:
            continue
        cwe, tech = key.split("|")
        t.add_row(cwe, tech, str(s["tries"]), str(s["exploited"]), str(s["blocked"]),
                  f"[{style(s['win_rate'])}]{s['win_rate']:.0%}[/{style(s['win_rate'])}]")
    console.print(t)

    # Structure rows only earn a line when they disagree with the aggregate. On a fixture
    # where every handler is an unauthenticated entrypoint all five features restate the
    # same number, which buries the signal the view exists to show.
    divergent = []
    for key, rows in structured.items():
        b = base.get(key)
        for feature, s in rows:
            if s["tries"] < min_tries or b is None:
                continue
            if abs(s["win_rate"] - b["win_rate"]) >= 0.15:
                divergent.append((key, feature, s, b))
    if divergent:
        t2 = _table(
            "Structure-conditioned signals (differ from aggregate by >=15pp)",
            "cwe", "technique", "structure", ("tries", _NUM),
            ("rate", _NUM), ("vs base", _NUM),
        )
        for key, feature, s, b in sorted(divergent,
                                         key=lambda r: -abs(r[2]["win_rate"] - r[3]["win_rate"])):
            cwe, tech = key.split("|")
            delta = s["win_rate"] - b["win_rate"]
            colour = "red" if delta > 0 else "cyan"
            t2.add_row(cwe, tech, feature, str(s["tries"]),
                       f"{s['win_rate']:.0%}", f"[{colour}]{delta:+.0%}[/{colour}]")
        console.print(t2)
    else:
        console.print(
            "[dim]No structure-conditioned signal yet: every attempted target had the same "
            "shape, so per-feature rates merely restate the aggregate. Structural divergence "
            "appears once a codebase mixes authenticated and unauthenticated, exposed and "
            "internal handlers.[/dim]"
        )


@app.command()
def bypasses(
    config: str | None = typer.Option(None, "--config", "-c"),
    workdir: str | None = typer.Option(None, "--workdir"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Show model-authored bypass attempts and the payloads they produced.

    This is the adversarial-learning audit trail: what the reason tier invented when a
    stock technique was blocked, and whether it actually worked.
    """
    cfg = _load(config, workdir)
    ledger = Ledger(cfg.ledger_path)
    attempts = [a for a in ledger.attempts() if a.technique.endswith("+bypass")]
    events = [
        r for r in ledger.rows("event") if r.get("stage") == "red.bypass"
    ]
    if json_out:
        console.print_json(json.dumps({
            "attempts": [a.model_dump(mode="json") for a in attempts],
            "declined": [e.get("note", "") for e in events],
        }))
        return
    declined = [e.get("note", "") for e in events if "judged the control sufficient" in e.get("note", "")]

    t = _table(
        f"Model-authored bypasses ({len(attempts)} executed)",
        ("round", _NUM), "cwe", "technique", ("outcome", _NOWRAP), "payload", "result",
    )
    for a in sorted(attempts, key=lambda x: (x.round, x.cwe)):
        st = OUT_STYLE.get(a.outcome.value, "dim")
        t.add_row(
            str(a.round), a.cwe, a.technique.replace("+bypass", "")[:22],
            f"[{st}]{a.outcome.value}[/{st}]",
            (a.payload or "(not recorded)")[:44], (a.impact or "")[:44],
        )
    console.print(t)
    if declined:
        console.print(Panel(
            "\n".join(f"• {d[:150]}" for d in declined[:10]),
            title=f"Declined - model judged the control sufficient ({len(declined)})",
            border_style="green",
        ))
    won = [a for a in attempts if a.outcome == Outcome.exploited]
    if won:
        console.print(Panel(
            "\n".join(
                f"[bold]{a.cwe}[/bold] on {a.symbol.split('.')[-1]} (round {a.round})\n"
                f"  payload: [yellow]{a.payload[:200]}[/yellow]\n"
                f"  impact:  {a.impact[:160]}"
                for a in won[:6]
            ),
            title=f"Successful bypasses ({len(won)})", border_style="red",
        ))


@app.command()
def viz(
    target: str = typer.Argument(...),
    config: str | None = typer.Option(None, "--config", "-c"),
    workdir: str | None = typer.Option(None, "--workdir"),
    port: int = typer.Option(8765, "--port", "-p"),
    host: str = typer.Option("127.0.0.1", "--host"),
    nodes: int = typer.Option(400, "--nodes", help="Node budget for the force layout"),
    language: str | None = typer.Option(None, "--language", "-l"),
    all_nodes: bool = typer.Option(False, "--all", help="Render every symbol (slow)"),
    no_browser: bool = typer.Option(False, "--no-browser"),
    export_only: str | None = typer.Option(None, "--export-only",
                                              help="Write the JSON bundle here and exit"),
    standalone: str | None = typer.Option(
        None, "--standalone",
        help="Write one self-contained HTML file (three.js and data inlined) and exit. "
             "Opens by double-clicking; needs no server and no network.",
    ),
) -> None:
    """Serve the 3D attack-surface and trace-replay dashboard."""
    from .viz import export_bundle
    from .viz.server import prepare, serve_blocking

    cfg = _load(config, workdir)
    root = _resolve_target(target, cfg)
    cache = Cache(cfg.db_path, enabled=cfg.cache_graph)
    ledger = Ledger(cfg.ledger_path)
    graph = _build_graph(root, cache if cfg.cache_graph else None, language)

    # Scan live rather than trusting the ledger: the blue pass is content-hash cached and
    # token-free by default, and it carries severity, line, and title accurately. Attempts
    # still come from the ledger, so previous rounds remain replayable.
    from .blue import BlueTeam

    report = BlueTeam(cfg, cache=cache).analyse(graph, root, use_llm=False)
    # Include dismissed findings too: showing what the harness examined and cleared, and
    # which control cleared it, is as informative as showing what it flagged.
    findings = list(report.findings) + list(report.dismissed)
    if not findings:
        findings = _findings_from_ledger(ledger)

    serve_dir = cfg.workdir / "viz"
    data_path = export_bundle(
        graph, findings, ledger, serve_dir, node_budget=nodes,
        include_all=all_nodes, target=str(root),
    )
    cache.close()
    if standalone:
        import json as _json

        from .viz.standalone import build_standalone, standalone_size_note

        out = build_standalone(_json.loads(data_path.read_text()), Path(standalone))
        console.print(Panel(
            f"[bold]{out}[/bold]  ({standalone_size_note(out)})\n"
            f"{len(graph.symbols)} symbols mapped · {len(findings)} findings · "
            f"{len(ledger.attempts())} recorded attempts\n"
            "Self-contained: opens by double-clicking, no server or network needed.",
            title="Standalone 3D dashboard", border_style="cyan",
        ))
        return
    if export_only:
        Path(export_only).write_text(data_path.read_text())
        console.print(f"wrote [bold]{export_only}[/bold]")
        return

    prepare(serve_dir, data_path)
    url = f"http://{host}:{port}/"
    console.print(Panel(
        f"{len(graph.symbols)} symbols mapped, "
        f"{'all' if all_nodes else min(nodes, len(graph.symbols))} rendered\n"
        f"{len(findings)} findings · {len(ledger.attempts())} recorded attempts\n"
        f"[bold]{url}[/bold]",
        title="Spectre 3D dashboard", border_style="cyan",
    ))
    if not no_browser:
        with contextlib.suppress(Exception):
            webbrowser.open(url)
    serve_blocking(serve_dir, host, port)


@app.command()
def sandbox(action: str = typer.Argument("status", help="status | build")) -> None:
    """Check or build the exploit containment image."""
    from .red.sandbox import Sandbox

    cfg = _load(None, None)
    sb = Sandbox(cfg.sandbox)
    if not sb.docker_available():
        err.print("docker daemon not reachable - exploits will be refused, never run on host")
        raise typer.Exit(1)
    if action == "status":
        import subprocess
        r = subprocess.run(["docker", "image", "inspect", cfg.sandbox.image],
                           capture_output=True, text=True)
        if r.returncode == 0:
            size = json.loads(r.stdout)[0].get("Size", 0)
            console.print(f"[green]present[/green] {cfg.sandbox.image} ({size / 1e6:.0f} MB)")
        else:
            console.print(f"[yellow]absent[/yellow] {cfg.sandbox.image} - run `spectre sandbox build`")
    elif action == "build":
        with console.status("building sandbox image"):
            ok, msg = sb.ensure_image()
        console.print(("[green]ok[/green] " if ok else "[red]failed[/red] ") + msg)
        if not ok:
            raise typer.Exit(1)
    else:
        err.print("action must be 'status' or 'build'")
        raise typer.Exit(2)


@app.command()
def version() -> None:
    """Print the Spectre version."""
    console.print(f"spectre {__version__}")


def main() -> None:
    app(prog_name="spectre")


if __name__ == "__main__":
    main()
