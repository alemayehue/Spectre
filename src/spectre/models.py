"""Core data types shared by the graph, blue team, red team, and ledger."""

from __future__ import annotations

import hashlib
import time
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field


def _uid(prefix: str, *parts: Any) -> str:
    h = hashlib.sha1("\x1f".join(str(p) for p in parts).encode()).hexdigest()[:16]
    return f"{prefix}_{h}"


class Severity(StrEnum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"

    @property
    def rank(self) -> int:
        return ["info", "low", "medium", "high", "critical"].index(self.value)


class SymbolKind(StrEnum):
    module = "module"
    function = "function"
    method = "method"
    class_ = "class"


class EdgeKind(StrEnum):
    call = "call"
    import_ = "import"
    inherit = "inherit"
    contains = "contains"
    taint = "taint"


class Symbol(BaseModel):
    """A named unit of code in the property graph."""

    id: str
    name: str
    qualified: str
    kind: SymbolKind
    file: str
    line_start: int
    line_end: int
    signature: str = ""
    decorators: list[str] = Field(default_factory=list)
    is_async: bool = False
    doc: str = ""
    # Structure features feed the red team's prioritiser and the learning loop.
    is_entrypoint: bool = False
    entrypoint_kind: str | None = None  # http | cli | task | test | main
    route: str | None = None
    has_auth_decorator: bool = False
    fan_in: int = 0
    fan_out: int = 0
    params: list[str] = Field(default_factory=list)
    body_sha: str = ""

    @property
    def span(self) -> int:
        return max(0, self.line_end - self.line_start)


class Edge(BaseModel):
    src: str
    dst: str
    kind: EdgeKind
    file: str = ""
    line: int = 0
    resolved: bool = True  # False = name matched heuristically, not proven


class TaintSlice(BaseModel):
    """The ONLY unit of source code ever handed to an LLM.

    A slice is the minimal source->sink path plus just enough surrounding lines to
    judge it. Keeping this small is the primary token-cost lever in Spectre.
    """

    id: str
    file: str
    symbol_id: str
    source: str
    sink: str
    source_line: int
    sink_line: int
    cwe: str
    # Lines are stored as (lineno, text) so prompts can be built without re-reading
    # the file from disk on every run.
    lines: list[tuple[int, str]] = Field(default_factory=list)
    flow: list[str] = Field(default_factory=list)  # variable names the taint passes through
    sanitized: bool = False
    sanitizer: str | None = None
    # Which positional parameter of the vulnerable function carries the taint, when the
    # flow was resolved across a call boundary. `findUser(db, name)` is injected at
    # index 1, not 0 - without this the red team feeds the payload to the wrong argument
    # and records a syntax error as a defensive success.
    param_index: int | None = None
    param_arity: int | None = None

    @property
    def code(self) -> str:
        return "\n".join(f"{n:>4} | {t}" for n, t in self.lines)

    @property
    def token_estimate(self) -> int:
        return len(self.code) // 4

    def fingerprint(self) -> str:
        return _uid("slice", self.file, self.cwe, self.source, self.sink, self.code)


class Finding(BaseModel):
    id: str
    cwe: str
    title: str
    severity: Severity
    confidence: float  # 0..1
    file: str
    line: int
    symbol_id: str
    checker: str
    evidence: str = ""
    slice_id: str | None = None
    reachable_from_entrypoint: bool = False
    status: Literal["open", "confirmed", "false_positive", "fixed"] = "open"
    triage_model: str | None = None


class Exploit(BaseModel):
    id: str
    finding_id: str
    cwe: str
    technique: str
    hypothesis: str
    code: str
    payload: str = ""
    author_model: str = ""
    structure_features: dict[str, Any] = Field(default_factory=dict)

    def signature(self) -> str:
        """Stable identity used to dedupe against the ledger.

        Deliberately excludes the exploit body: re-rolling wording is not progress,
        and treating it as such is how a red team burns tokens in a loop.
        """
        return _uid("sig", self.cwe, self.technique, self.finding_id)


class Outcome(StrEnum):
    exploited = "exploited"  # impact proven in the sandbox
    failed = "failed"  # ran cleanly, no impact
    blocked = "blocked"  # a control (validation/auth) stopped it
    error = "error"  # harness or exploit crashed
    refused = "refused"  # out of scope / guard tripped
    # The weakness is confirmed present, but this class has no automated weaponisation
    # (e.g. a chosen-prefix hash collision, or a Werkzeug debug console that needs a live
    # server). Kept distinct from `failed` and `error` because folding it into either
    # would corrupt tactic win rates and train the strategy to retire a technique that
    # never had a chance to run.
    not_weaponised = "not_weaponised"


class Attempt(BaseModel):
    id: str
    exploit_id: str
    signature: str
    outcome: Outcome
    impact: str = ""
    evidence: str = ""
    sandbox_log: str = ""
    exit_code: int | None = None
    duration_ms: int = 0
    ts: float = Field(default_factory=time.time)
    round: int = 0
    # Denormalised from the exploit so the ledger can be mined without a join: the
    # learning loop aggregates on these directly.
    cwe: str = ""
    technique: str = ""
    finding_id: str = ""
    file: str = ""
    symbol: str = ""
    line: int = 0
    severity: str = ""
    title: str = ""
    # The payload that produced this outcome. For a model-authored bypass this is the most
    # valuable artifact of the run - a novel technique that actually worked - and it is
    # unrecoverable from the exploit code once the container is torn down.
    payload: str = ""
    structure_features: dict[str, Any] = Field(default_factory=dict)


class LedgerEntry(BaseModel):
    """One append-only record of everything a run cost and what it produced."""

    run_id: str
    ts: float = Field(default_factory=time.time)
    stage: str
    model: str = ""
    backend: str = ""
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cache_hit: bool = False
    ms: int = 0
    ref: str = ""
    note: str = ""

    @property
    def tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens
