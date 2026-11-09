"""Impact adjudication.

Verdicts come from what the sandbox actually observed - canary files, executed SQL text,
outbound URLs, served paths - not from the model's opinion. A model is consulted only
when the observations are genuinely contradictory, and even then it can only downgrade an
unproven result to "needs review", never upgrade it to "exploited".
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from ..llm.budget import Budget
from ..llm.client import Router
from ..models import Exploit, Finding, Outcome
from .sandbox import SandboxResult

ADJUDICATE_SYSTEM = """You adjudicate the result of an automated exploit attempt against \
a Python codebase. You are given the observation record produced by an instrumented \
sandbox: what SQL the application actually executed, what outbound requests it made, what \
files it served, and any canary the injected command created.

Decide whether impact was genuinely achieved. Be conservative: an exception, a timeout, or \
a sink that was reached without observable effect is NOT a successful exploit.

Reply with JSON only:
{"outcome":"exploited|blocked|failed|error","impact":"<=20 words","reason":"<=30 words"}"""

ADJUDICATE_PROMPT = """Weakness: {cwe}  Technique: {technique}
Payload: {payload}
Target: {file}:{symbol}

Sandbox result:
  exit_code={exit_code} executed={executed} error={error}
  canary_created={canary}
  observations={observations}
  executed_sql={sql}
  outbound={outbound}
  redirects={redirects}
  served_files={served}
  exception={exception}
  response_excerpt={response}

Verdict (JSON only):"""


@dataclass
class Verdict:
    outcome: Outcome
    impact: str
    evidence: str
    adjudicated_by: str = "deterministic"


class Judge:
    def __init__(self, router: Router | None = None, budget: Budget | None = None):
        self.router = router
        self.budget = budget or Budget()

    def verdict(
        self, result: SandboxResult, exploit: Exploit, finding: Finding
    ) -> Verdict:
        ev = self._evidence(result)

        if result.refused:
            return Verdict(Outcome.refused, "execution refused", result.error or ev)
        if result.impact.get("exploited") or result.canaries or result.impact.get("canary"):
            reasons = result.impact.get("reasons") or ["canary created"]
            return Verdict(
                Outcome.exploited,
                "; ".join(str(r) for r in reasons[:3])[:400],
                ev,
            )
        if result.error and "timeout" in result.error:
            return Verdict(Outcome.error, "execution timed out", ev)
        # Confirmed-but-unweaponisable must be checked before the generic not-executed
        # branch below, or an honest "we cannot attack this class" is reported as a crash
        # and then counted against the technique's win rate.
        if result.impact.get("not_weaponised"):
            reasons = result.impact.get("reasons") or ["no automated weaponisation"]
            return Verdict(Outcome.not_weaponised, str(reasons[0])[:300], ev)
        if result.impact.get("outcome") == "blocked" or (result.exit_code == 0 and (
            result.impact.get("sql_trace") or result.impact.get("outbound")
            or result.impact.get("served_files") or result.impact.get("redirects")
        )):
            blocked_by = result.impact.get("blocked_by") or "control held"
            return Verdict(Outcome.blocked, str(blocked_by)[:300], ev)
        if result.impact.get("outcome") == "error" or result.exit_code not in (0, None):
            return self._maybe_adjudicate(result, exploit, finding, Outcome.error, ev)
        if not result.executed:
            return Verdict(Outcome.error, "exploit did not execute", ev)

        return self._maybe_adjudicate(result, exploit, finding, Outcome.failed, ev)

    # ---- ambiguous cases ---------------------------------------------------
    def _maybe_adjudicate(
        self, result: SandboxResult, exploit: Exploit, finding: Finding,
        default: Outcome, ev: str,
    ) -> Verdict:
        """Ask the reason tier only when the record is self-contradictory.

        The model may explain a failure but may not invent a success: without an observed
        canary, leaked row, or attacker-controlled outbound request there is no impact,
        whatever it thinks.
        """
        impact = result.impact or {}
        contradictory = bool(
            impact.get("exception") and (impact.get("sql_trace") or impact.get("outbound"))
        ) or (default == Outcome.error and bool(impact.get("observations")))
        if not contradictory or not (self.router and self.router.available("reason")):
            # Surface the harness's own error if it reported one: "no observable impact"
            # is technically true of a crash but hides the actual reason.
            note = (impact.get("exception") or impact.get("error") or result.error
                    or "no observable impact")
            return Verdict(default, str(note)[:300], ev)

        prompt = ADJUDICATE_PROMPT.format(
            cwe=exploit.cwe, technique=exploit.technique, payload=exploit.payload[:200],
            file=finding.file, symbol=finding.symbol_id[:16],
            exit_code=result.exit_code, executed=result.executed, error=result.error,
            canary=result.canaries or impact.get("canary"),
            observations=json.dumps(impact.get("observations", []))[:700],
            sql=json.dumps(impact.get("sql_trace", []))[:500],
            outbound=json.dumps(impact.get("outbound", []))[:300],
            redirects=json.dumps(impact.get("redirects", []))[:300],
            served=json.dumps(impact.get("served_files", []))[:300],
            exception=impact.get("exception", "")[:300],
            response=str(impact.get("response_excerpt", ""))[:500],
        )
        resp = self.router.complete(
            "reason", prompt, system=ADJUDICATE_SYSTEM, json_mode=True,
            stage="red.judge", ref=exploit.id,
        )
        self.budget.add("red.judge", "reason", resp.model,
                        resp.prompt_tokens, resp.completion_tokens, resp.cached)
        data = resp.json() if resp.text else None
        if not isinstance(data, dict):
            return Verdict(default, "adjudication unavailable", ev)
        claimed = str(data.get("outcome", default.value)).lower()
        try:
            outcome = Outcome(claimed)
        except ValueError:
            outcome = default
        if outcome == Outcome.exploited:
            # Refuse to upgrade: exploitation requires observation, not assertion.
            outcome = Outcome.blocked
            note = f"model claimed exploitation without observable impact; downgraded. {data.get('reason','')}"
        else:
            note = str(data.get("impact") or data.get("reason") or "")[:300]
        return Verdict(outcome, note, ev, adjudicated_by=f"llm:{resp.model}")

    @staticmethod
    def _evidence(result: SandboxResult) -> str:
        impact = result.impact or {}
        parts = []
        if result.exit_code is not None:
            parts.append(f"exit={result.exit_code}")
        if result.error:
            parts.append(f"error={result.error[:120]}")
        if impact.get("reasons"):
            parts.append("impact=" + "; ".join(str(r) for r in impact["reasons"][:3]))

        def _urls(items) -> list[str]:
            """The Python harness records {method, url}; the Node harness records bare
            URL strings. Evidence formatting must not care which."""
            out = []
            for o in items[:3]:
                out.append(str(o.get("url", "")) if isinstance(o, dict) else str(o))
            return out

        sql = impact.get("sql_trace") or impact.get("records") or []
        if sql:
            parts.append("sql=" + " | ".join(str(s)[:150] for s in sql[:3]))
        if impact.get("outbound"):
            parts.append("outbound=" + ",".join(u[:80] for u in _urls(impact["outbound"])))
        served = impact.get("served_files") or impact.get("fs_ops") or []
        if served:
            parts.append("fs=" + ",".join(
                (str(s.get("real") or s.get("path", "")) if isinstance(s, dict) else str(s))[:90]
                for s in served[:3]
            ))
        if impact.get("redirects"):
            parts.append("redirect=" + ",".join(str(s)[:80] for s in impact["redirects"][:3]))
        if impact.get("child"):
            parts.append("child=" + ",".join(str(s)[:90] for s in impact["child"][:2]))
        if impact.get("exception"):
            parts.append(f"exception={str(impact['exception'])[:160]}")
        if impact.get("error") and impact.get("outcome") == "error":
            parts.append(f"target_error={str(impact['error'])[:160]}")
        if impact.get("observations"):
            parts.append("obs=" + "; ".join(str(o)[:80] for o in impact["observations"][:4]))
        if result.stderr.strip():
            parts.append("stderr=" + result.stderr.strip()[-300:])
        return " | ".join(parts)[:2000] or "(no evidence)"
