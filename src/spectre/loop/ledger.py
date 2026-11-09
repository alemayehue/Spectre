"""Append-only run ledger.

Two streams share one file, discriminated by `kind`:
  * `cost`    - every LLM call, its tokens, and whether the cache served it
  * `attempt` - every exploit the red team ran and what actually happened

The ledger is the substrate for the whole learning loop: weakness mining reads attempts,
the cost report reads costs, and promotion decisions compare both across runs.
"""

from __future__ import annotations

import json
import time
from collections import defaultdict
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from ..models import Attempt, LedgerEntry, Outcome


class Ledger:
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)

    # ---- write -------------------------------------------------------------
    def _append(self, record: dict[str, Any]) -> None:
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, default=str) + "\n")

    def record_cost(self, run_id: str, payload: dict[str, Any]) -> None:
        entry = LedgerEntry(run_id=run_id, **payload)
        self._append({"kind": "cost", **entry.model_dump()})

    def record_attempt(self, run_id: str, attempt: Attempt) -> None:
        self._append({"kind": "attempt", "run_id": run_id, **attempt.model_dump()})

    def record_event(self, run_id: str, stage: str, note: str, **extra: Any) -> None:
        self._append({
            "kind": "event", "run_id": run_id, "ts": time.time(),
            "stage": stage, "note": note, **extra,
        })

    def record_run(self, run_id: str, summary: dict[str, Any]) -> None:
        self._append({"kind": "run", "run_id": run_id, "ts": time.time(), **summary})

    # ---- read --------------------------------------------------------------
    def rows(self, kind: str | None = None) -> Iterator[dict[str, Any]]:
        if not self.path.exists():
            return
        with self.path.open(encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if kind is None or row.get("kind") == kind:
                    yield row

    def attempts(self) -> list[Attempt]:
        out = []
        for row in self.rows("attempt"):
            row.pop("kind", None)
            row.pop("run_id", None)
            try:
                out.append(Attempt.model_validate(row))
            except Exception:
                continue
        return out

    def runs(self) -> list[dict[str, Any]]:
        return list(self.rows("run"))

    # ---- aggregation -------------------------------------------------------
    def signature_history(self) -> dict[str, dict[str, Any]]:
        """Per exploit-signature rollup used to stop red repeating itself.

        Also carries the structure features of each outcome, which is what lets the
        learning loop answer "which *kind* of code did this technique work on?".
        """
        hist: dict[str, dict[str, Any]] = defaultdict(
            lambda: {"tries": 0, "outcomes": defaultdict(int), "last_ts": 0.0, "best": ""}
        )
        rank = {o.value: i for i, o in enumerate(Outcome)}
        for a in self.attempts():
            h = hist[a.signature]
            h["tries"] += 1
            h["outcomes"][a.outcome.value] += 1
            h["last_ts"] = max(h["last_ts"], a.ts)
            if not h["best"] or rank.get(a.outcome.value, 9) < rank.get(h["best"], 9):
                h["best"] = a.outcome.value
        return {k: {**v, "outcomes": dict(v["outcomes"])} for k, v in hist.items()}

    def tactic_stats(self) -> dict[str, dict[str, Any]]:
        """Win rate per (technique, structure-feature) pair.

        This is the red team's memory: it is how "which ones worked based on certain
        structures" becomes a number rather than a hunch.

        `not_weaponised` outcomes are counted but excluded from the denominator. They mean
        the class has no attack in the arsenal at all, so charging them against a technique
        would eventually retire a tactic that was never given a chance to run.
        """
        stats: dict[str, dict[str, Any]] = defaultdict(
            lambda: {"tries": 0, "exploited": 0, "blocked": 0, "failed": 0,
                     "not_weaponised": 0, "scored": 0}
        )
        for row in self.rows("attempt"):
            feat = row.get("structure_features") or {}
            cwe = row.get("cwe", "?")
            tech = row.get("technique", "?")
            outcome = row.get("outcome")
            scored = outcome != Outcome.not_weaponised.value
            key = f"{cwe}|{tech}"
            s = stats[key]
            s["tries"] += 1
            if outcome in s:
                s[outcome] += 1
            if scored:
                s["scored"] += 1
            for fk in ("is_entrypoint", "has_auth", "reachable_from_entrypoint", "kind"):
                if fk in feat:
                    gkey = f"{key}|{fk}={feat[fk]}"
                    g = stats[gkey]
                    g["tries"] += 1
                    if outcome in g:
                        g[outcome] += 1
                    if scored:
                        g["scored"] += 1
        for s in stats.values():
            s["win_rate"] = round(s["exploited"] / s["scored"], 4) if s["scored"] else 0.0
        return dict(stats)

    def cost_by_run(self) -> dict[str, dict[str, int]]:
        agg: dict[str, dict[str, int]] = defaultdict(
            lambda: {"tokens": 0, "calls": 0, "cached": 0}
        )
        for row in self.rows("cost"):
            a = agg[row.get("run_id", "?")]
            a["tokens"] += int(row.get("prompt_tokens", 0)) + int(row.get("completion_tokens", 0))
            a["calls"] += 1
            a["cached"] += 1 if row.get("cache_hit") else 0
        return dict(agg)

    def totals(self) -> dict[str, Any]:
        costs = list(self.rows("cost"))
        attempts = list(self.rows("attempt"))
        tokens = sum(
            int(r.get("prompt_tokens", 0)) + int(r.get("completion_tokens", 0)) for r in costs
        )
        cached = sum(1 for r in costs if r.get("cache_hit"))
        outcomes = defaultdict(int)
        for r in attempts:
            outcomes[r.get("outcome", "?")] += 1
        return {
            "runs": len(self.runs()),
            "llm_calls": len(costs),
            "tokens": tokens,
            "cached_calls": cached,
            "cache_hit_rate": round(cached / len(costs), 4) if costs else 0.0,
            "attempts": len(attempts),
            "outcomes": dict(outcomes),
        }
