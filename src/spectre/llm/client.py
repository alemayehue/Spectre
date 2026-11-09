"""Model router with tiered backends.

The hybrid design: a `triage` tier (local, cheap, high-volume) and a `reason` tier
(strongest available model, called rarely). Callers ask for a tier, never a model, so
routing can change without touching agent logic.

Every call is logged to the ledger with its token cost, and identical prompts on the
same model are served from the content-hash cache - which is what makes re-running an
unchanged codebase nearly free.
"""

from __future__ import annotations

import json
import os
import re
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
from pydantic import BaseModel

from ..cache import Cache
from ..config import ModelRoute, Tier


class LLMResponse(BaseModel):
    text: str
    model: str
    backend: str
    tier: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cached: bool = False
    ms: int = 0
    error: str | None = None

    @property
    def tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens

    def json(self) -> Any:
        """Best-effort JSON extraction, tolerant of models that wrap output in prose."""
        t = self.text.strip()
        if t.startswith("```"):
            t = re.sub(r"^```(?:json)?\s*", "", t)
            t = re.sub(r"\s*```$", "", t)
        try:
            return json.loads(t)
        except json.JSONDecodeError:
            pass
        m = re.search(r"[\{\[].*[\}\]]", t, re.S)
        if m:
            try:
                return json.loads(m.group(0))
            except json.JSONDecodeError:
                return None
        return None


def _estimate_tokens(text: str) -> int:
    return max(1, len(text) // 4)


class Router:
    # Liveness probe tuning. Generous, because a false "model unavailable" warning is
    # worse than a slow start: it tells the user their working setup is broken.
    _PROBE_TIMEOUT_S = 6.0
    _PROBE_TTL_S = 30.0

    def __init__(
        self,
        routes: dict[Tier, ModelRoute],
        cache: Cache | None = None,
        use_cache: bool = True,
        on_call: Callable[[dict[str, Any]], None] | None = None,
    ):
        self.routes = routes
        self.cache = cache
        self._ollama_probe: dict[str, tuple[bool, float]] = {}
        self.use_cache = use_cache and cache is not None
        self.on_call = on_call
        self._client = httpx.Client(timeout=300.0)

    # ---- public API --------------------------------------------------------
    def available(self, tier: Tier) -> bool:
        route = self.routes.get(tier)
        if route is None or route.backend == "none":
            return False
        if route.backend == "ollama":
            return self._ollama_alive(route)
        if route.backend == "openai":
            return bool(self._api_key(route))
        return route.backend == "replay"

    def complete(
        self,
        tier: Tier,
        prompt: str,
        *,
        system: str = "",
        json_mode: bool = False,
        max_tokens: int | None = None,
        temperature: float | None = None,
        stage: str = "",
        ref: str = "",
    ) -> LLMResponse:
        route = self.routes.get(tier) or ModelRoute(backend="none")
        started = time.time()
        model_key = f"{route.backend}:{route.model}"
        ctx = f"{tier}|json={json_mode}|sys={system}|{prompt}"

        if self.use_cache:
            hit = self.cache.get_llm(model_key, ctx)  # type: ignore[union-attr]
            if hit:
                text, pt, ct = hit
                resp = LLMResponse(
                    text=text, model=route.model, backend=route.backend, tier=tier,
                    prompt_tokens=pt, completion_tokens=ct, cached=True,
                    ms=int((time.time() - started) * 1000),
                )
                self._log(resp, stage, ref)
                return resp

        if route.backend == "ollama":
            resp = self._ollama(route, tier, prompt, system, json_mode, max_tokens, temperature)
        elif route.backend == "openai":
            resp = self._openai(route, tier, prompt, system, json_mode, max_tokens, temperature)
        elif route.backend == "replay":
            resp = self._replay(route, tier, prompt, system)
        else:
            resp = LLMResponse(
                text="", model=route.model, backend="none", tier=tier,
                error="no backend configured",
            )

        resp.ms = int((time.time() - started) * 1000)
        if self.use_cache and resp.text and not resp.error:
            self.cache.put_llm(  # type: ignore[union-attr]
                model_key, ctx, resp.text, resp.prompt_tokens, resp.completion_tokens
            )
        self._log(resp, stage, ref)
        return resp

    def _log(self, resp: LLMResponse, stage: str, ref: str) -> None:
        if self.on_call:
            self.on_call({
                "stage": stage or resp.tier, "model": resp.model, "backend": resp.backend,
                "prompt_tokens": resp.prompt_tokens, "completion_tokens": resp.completion_tokens,
                "cache_hit": resp.cached, "ms": resp.ms, "ref": ref,
                "note": resp.error or "",
            })

    # ---- backends ----------------------------------------------------------
    def _ollama_alive(self, route: ModelRoute) -> bool:
        """Probe the daemon, with a retry and a short-lived verdict cache.

        A single 2s probe is too tight on a small machine: with Docker holding 4 GB and a
        model resident, the daemon can take longer than that to answer even when healthy.
        The result is cached because `available()` and `_ollama()` would otherwise probe
        twice for every generation, and a transient miss would print a warning telling the
        user their working model is unavailable.
        """
        now = time.time()
        key = route.base_url
        cached = self._ollama_probe.get(key)
        if cached and now - cached[1] < self._PROBE_TTL_S:
            return cached[0]

        alive = False
        for attempt in range(2):
            try:
                r = self._client.get(
                    f"{route.base_url.rstrip('/')}/api/version",
                    timeout=self._PROBE_TIMEOUT_S if attempt == 0 else self._PROBE_TIMEOUT_S * 2,
                )
                if r.status_code == 200:
                    alive = True
                    break
            except Exception:
                if attempt == 0:
                    time.sleep(0.4)
        self._ollama_probe[key] = (alive, now)
        return alive

    def _ollama(
        self, route: ModelRoute, tier: str, prompt: str, system: str,
        json_mode: bool, max_tokens: int | None, temperature: float | None,
    ) -> LLMResponse:
        if not self._ollama_alive(route):
            return LLMResponse(
                text="", model=route.model, backend="ollama", tier=tier,
                error=f"ollama not reachable at {route.base_url}",
            )
        messages = ([{"role": "system", "content": system}] if system else []) + [
            {"role": "user", "content": prompt}
        ]
        payload: dict[str, Any] = {
            "model": route.model,
            "messages": messages,
            "stream": False,
            "options": {
                "temperature": route.temperature if temperature is None else temperature,
                "num_predict": max_tokens or route.max_tokens,
            },
        }
        if json_mode:
            payload["format"] = "json"
        try:
            r = self._client.post(
                f"{route.base_url.rstrip('/')}/api/chat",
                json=payload,
                timeout=route.timeout_s,
            )
            r.raise_for_status()
            data = r.json()
        except Exception as exc:
            return LLMResponse(
                text="", model=route.model, backend="ollama", tier=tier,
                error=f"{type(exc).__name__}: {exc}"[:300],
            )
        msg = data.get("message", {})
        return LLMResponse(
            text=msg.get("content", ""),
            model=data.get("model", route.model),
            backend="ollama", tier=tier,
            prompt_tokens=int(data.get("prompt_eval_count") or _estimate_tokens(prompt)),
            completion_tokens=int(data.get("eval_count") or _estimate_tokens(msg.get("content", ""))),
        )

    @staticmethod
    def _api_key(route: ModelRoute) -> str:
        if not route.api_key_env:
            return ""
        return os.environ.get(route.api_key_env, "")

    def _openai(
        self, route: ModelRoute, tier: str, prompt: str, system: str,
        json_mode: bool, max_tokens: int | None, temperature: float | None,
    ) -> LLMResponse:
        key = self._api_key(route)
        if not key:
            return LLMResponse(
                text="", model=route.model, backend="openai", tier=tier,
                error=f"missing API key in env {route.api_key_env or '(unset)'}",
            )
        messages = ([{"role": "system", "content": system}] if system else []) + [
            {"role": "user", "content": prompt}
        ]
        payload: dict[str, Any] = {
            "model": route.model,
            "messages": messages,
            "max_tokens": max_tokens or route.max_tokens,
            "temperature": route.temperature if temperature is None else temperature,
        }
        if json_mode:
            payload["response_format"] = {"type": "json_object"}
        try:
            r = self._client.post(
                f"{route.base_url.rstrip('/')}/chat/completions",
                json=payload,
                headers={"Authorization": f"Bearer {key}"},
                timeout=route.timeout_s,
            )
            r.raise_for_status()
            data = r.json()
        except Exception as exc:
            return LLMResponse(
                text="", model=route.model, backend="openai", tier=tier,
                error=f"{type(exc).__name__}: {exc}"[:300],
            )
        text = data.get("choices", [{}])[0].get("message", {}).get("content", "") or ""
        usage = data.get("usage", {})
        return LLMResponse(
            text=text, model=data.get("model", route.model), backend="openai", tier=tier,
            prompt_tokens=int(usage.get("prompt_tokens") or _estimate_tokens(prompt)),
            completion_tokens=int(usage.get("completion_tokens") or _estimate_tokens(text)),
        )

    def _replay(
        self, route: ModelRoute, tier: str, prompt: str, system: str
    ) -> LLMResponse:
        """Deterministic offline backend: reads canned responses from a directory.

        Lets the whole blue/red/learn loop be exercised in tests and on machines with
        no model installed, without pretending the model said something it did not.
        """
        base = Path(os.environ.get("SPECTRE_REPLAY_DIR", "evals/replays"))
        from ..cache import sha256_text

        digest = sha256_text(f"{tier}:{system}\n{prompt}")[:16]
        for cand in (base / f"{tier}_{digest}.json", base / f"{tier}.json"):
            if cand.exists():
                data = json.loads(cand.read_text())
                text = data if isinstance(data, str) else data.get("text", "")
                return LLMResponse(
                    text=text, model=f"replay:{cand.name}", backend="replay", tier=tier,
                    prompt_tokens=_estimate_tokens(prompt), completion_tokens=_estimate_tokens(text),
                )
        return LLMResponse(
            text="", model="replay", backend="replay", tier=tier,
            error=f"no replay fixture for {tier} ({digest})",
        )

    def close(self) -> None:
        self._client.close()
