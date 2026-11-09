"""The blue -> red -> learn cycle.

Each round: map (cached), scan, attack, record, learn. Cost is reported per round so the
claim that incremental runs get cheaper is something you can check rather than take on
faith.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..blue import BlueTeam
from ..blue.engine import BlueReport
from ..cache import Cache
from ..config import Config
from ..graph import GraphBuilder
from ..graph.builder import CodeGraph
from ..llm.budget import Budget
from ..llm.client import Router
from ..models import Finding
from ..red import RedTeam
from ..red.engine import RedReport
from .gate import EvalScore, run_eval
from .learn import Learner, LearnReport
from .ledger import Ledger


@dataclass
class RoundResult:
    index: int
    run_id: str
    ms: int = 0
    blue: BlueReport | None = None
    red: RedReport | None = None
    learn: LearnReport | None = None
    tokens: int = 0
    cache_hit_rate: float = 0.0
    findings: int = 0
    exploited: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "round": self.index,
            "run_id": self.run_id,
            "seconds": round(self.ms / 1000, 2),
            "tokens": self.tokens,
            "cache_hit_rate": round(self.cache_hit_rate, 4),
            "findings": self.findings,
            "exploited": self.exploited,
            "blue": self.blue.summary() if self.blue else None,
            "red": self.red.summary() if self.red else None,
            "learn": self.learn.summary() if self.learn else None,
        }


@dataclass
class LoopReport:
    target: str
    rounds: list[RoundResult] = field(default_factory=list)
    budget: Budget = field(default_factory=Budget)
    graph_stats: dict[str, Any] = field(default_factory=dict)
    cache_stats: dict[str, Any] = field(default_factory=dict)
    final_eval: EvalScore | None = None

    def as_dict(self) -> dict[str, Any]:
        first = self.rounds[0].tokens if self.rounds else 0
        last = self.rounds[-1].tokens if self.rounds else 0
        return {
            "target": self.target,
            "rounds": [r.as_dict() for r in self.rounds],
            "budget": self.budget.report(),
            "graph": self.graph_stats,
            "cache": self.cache_stats,
            "token_trend": {"first_round": first, "last_round": last,
                            "reduction": round(1 - (last / first), 4) if first else None},
            "final_eval": self.final_eval.as_dict() if self.final_eval else None,
        }


class Orchestrator:
    def __init__(
        self,
        cfg: Config,
        target: Path,
        *,
        router: Router | None = None,
        ledger: Ledger | None = None,
        cache: Cache | None = None,
        budget: Budget | None = None,
    ):
        self.cfg = cfg
        self.target = target.resolve()
        self.router = router
        self.budget = budget or Budget()
        self.cache = cache or Cache(cfg.db_path, enabled=cfg.cache_graph or cfg.cache_llm)
        self.ledger = ledger or Ledger(cfg.ledger_path)
        self._log_cost = lambda payload: None

    def _wire_router(self, run_id: str) -> None:
        if self.router is None:
            return
        ledger = self.ledger

        def on_call(payload: dict[str, Any]) -> None:
            ledger.record_cost(run_id, payload)

        self.router.on_call = on_call

    # ---- stages ------------------------------------------------------------
    def map(self) -> CodeGraph:
        builder = GraphBuilder(self.target, self.cache if self.cfg.cache_graph else None)
        graph = builder.build()
        self.cache.set_meta("last_graph_stats", graph.stats())
        return graph

    def scan(self, graph: CodeGraph, run_id: str, *, use_llm: bool = True) -> BlueReport:
        blue = BlueTeam(self.cfg, router=self.router, cache=self.cache, budget=self.budget)
        return blue.analyse(graph, self.target, use_llm=use_llm)

    def attack(
        self, findings: list[Finding], graph: CodeGraph, run_id: str, round_no: int
    ) -> RedReport:
        red = RedTeam(
            self.cfg, self.ledger, root=self.target,
            router=self.router, budget=self.budget,
        )
        return red.attack(findings, graph, round_no=round_no, run_id=run_id)

    def learn(
        self, findings: list[Finding], run_id: str, *, dry_run: bool = False
    ) -> LearnReport:
        learner = Learner(self.cfg, self.ledger, router=self.router, budget=self.budget)
        report = learner.learn(findings, self.ledger.attempts(), dry_run=dry_run)
        if not dry_run:
            learner.write_playbooks(report)
        self.ledger.record_event(
            run_id, "learn",
            f"{len(report.weaknesses)} weaknesses, {len(report.proposals)} proposals, "
            f"{report.promoted} promoted",
        )
        return report

    # ---- full cycle --------------------------------------------------------
    def run(
        self,
        rounds: int = 1,
        *,
        use_llm: bool = True,
        learn_between_rounds: bool = True,
        limit: int | None = None,
    ) -> LoopReport:
        report = LoopReport(target=str(self.target))
        graph = self.map()
        report.graph_stats = graph.stats()
        findings: list[Finding] = []

        for i in range(1, rounds + 1):
            run_id = f"{time.strftime('%Y%m%d-%H%M%S')}-r{i}"
            self._wire_router(run_id)
            started = time.time()
            rr = RoundResult(index=i, run_id=run_id)
            tokens_before = self.budget.total_tokens

            if i > 1:
                # Re-map so edits made by a human (or a fix commit) between rounds are
                # picked up; unchanged files come straight from the content-hash cache.
                graph = self.map()

            blue_report = self.scan(graph, run_id, use_llm=use_llm)
            findings = blue_report.findings
            rr.blue = blue_report
            rr.findings = len(blue_report.confirmed)

            rr.red = self.attack(findings, graph, run_id, i)
            rr.exploited = len(rr.red.exploited)

            if learn_between_rounds:
                rr.learn = self.learn(findings, run_id)

            rr.ms = int((time.time() - started) * 1000)
            rr.tokens = self.budget.total_tokens - tokens_before
            rr.cache_hit_rate = self.cache.stats.hit_rate
            report.rounds.append(rr)
            self.ledger.record_run(run_id, rr.as_dict())

        report.budget = self.budget
        report.cache_stats = self.cache.stats.as_dict()
        # Feed the proven exploitations into the gate so red coverage is scored too.
        exploited = sorted({
            a.cwe
            for r in report.rounds if r.red
            for a in r.red.attempts if a.outcome.value == "exploited"
        })
        report.final_eval = run_eval(self.cfg, exploited_cwes=exploited)
        return report

    def close(self) -> None:
        self.cache.close()
