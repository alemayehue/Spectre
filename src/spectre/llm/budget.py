"""Token budget tracking and enforcement.

Cost is a first-class output of a run, not an afterthought: every stage reports what it
spent, and the budget can hard-stop a run that is burning tokens without producing
findings.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any


@dataclass
class Budget:
    max_tokens: int | None = None
    max_calls: int | None = None
    by_stage: dict[str, dict[str, int]] = field(default_factory=lambda: defaultdict(
        lambda: {"calls": 0, "tokens": 0, "prompt": 0, "completion": 0, "cached": 0}
    ))
    by_tier: dict[str, dict[str, int]] = field(default_factory=lambda: defaultdict(
        lambda: {"calls": 0, "tokens": 0, "cached": 0}
    ))
    by_model: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    total_tokens: int = 0
    total_calls: int = 0
    cached_calls: int = 0
    exhausted: bool = False

    def add(self, stage: str, tier: str, model: str, pt: int, ct: int, cached: bool) -> None:
        s = self.by_stage[stage]
        s["calls"] += 1
        s["tokens"] += pt + ct
        s["prompt"] += pt
        s["completion"] += ct
        s["cached"] += 1 if cached else 0
        t = self.by_tier[tier]
        t["calls"] += 1
        t["tokens"] += pt + ct
        t["cached"] += 1 if cached else 0
        self.by_model[model] += pt + ct
        self.total_tokens += pt + ct
        self.total_calls += 1
        if cached:
            self.cached_calls += 1
        if self.max_tokens and self.total_tokens >= self.max_tokens:
            self.exhausted = True
        if self.max_calls and self.total_calls >= self.max_calls:
            self.exhausted = True

    @property
    def cache_hit_rate(self) -> float:
        return (self.cached_calls / self.total_calls) if self.total_calls else 0.0

    def can_spend(self) -> bool:
        return not self.exhausted

    def report(self) -> dict[str, Any]:
        return {
            "total_tokens": self.total_tokens,
            "total_calls": self.total_calls,
            "cached_calls": self.cached_calls,
            "cache_hit_rate": round(self.cache_hit_rate, 4),
            "by_tier": dict(self.by_tier),
            "by_stage": {k: dict(v) for k, v in sorted(
                self.by_stage.items(), key=lambda kv: -kv[1]["tokens"]
            )},
            "by_model": dict(self.by_model),
            "exhausted": self.exhausted,
        }

    def merge(self, other: Budget) -> None:
        for stage, s in other.by_stage.items():
            for k, v in s.items():
                self.by_stage[stage][k] += v
        for tier, t in other.by_tier.items():
            for k, v in t.items():
                self.by_tier[tier][k] += v
        for m, v in other.by_model.items():
            self.by_model[m] += v
        self.total_tokens += other.total_tokens
        self.total_calls += other.total_calls
        self.cached_calls += other.cached_calls
