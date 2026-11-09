"""Content-hash caches. This module is where incremental runs get cheaper.

Three caches:
  * graph    - file sha256 -> parsed property-graph fragment (skip re-parsing)
  * checker  - (checker, file sha256) -> findings (skip re-running static analysis)
  * llm      - (model, prompt sha256) -> response (skip re-spending tokens)

All three are keyed on *content*, not path or mtime, so a branch switch that restores
identical bytes is a full cache hit.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

PARSER_VERSION = "spectre-graph-v17"


@dataclass
class CacheStats:
    graph_hits: int = 0
    graph_misses: int = 0
    checker_hits: int = 0
    checker_misses: int = 0
    llm_hits: int = 0
    llm_misses: int = 0

    @property
    def total_hits(self) -> int:
        return self.graph_hits + self.checker_hits + self.llm_hits

    @property
    def total_lookups(self) -> int:
        return self.total_hits + self.graph_misses + self.checker_misses + self.llm_misses

    @property
    def hit_rate(self) -> float:
        return (self.total_hits / self.total_lookups) if self.total_lookups else 0.0

    def as_dict(self) -> dict[str, Any]:
        return {
            "graph": [self.graph_hits, self.graph_misses],
            "checker": [self.checker_hits, self.checker_misses],
            "llm": [self.llm_hits, self.llm_misses],
            "hit_rate": round(self.hit_rate, 4),
        }


_SCHEMA = """
CREATE TABLE IF NOT EXISTS graph (
    sha TEXT PRIMARY KEY,
    path TEXT NOT NULL,
    version TEXT NOT NULL,
    payload TEXT NOT NULL,
    ts REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS checker (
    key TEXT PRIMARY KEY,
    payload TEXT NOT NULL,
    ts REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS llm (
    key TEXT PRIMARY KEY,
    model TEXT NOT NULL,
    response TEXT NOT NULL,
    prompt_tokens INTEGER DEFAULT 0,
    completion_tokens INTEGER DEFAULT 0,
    ts REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class Cache:
    def __init__(self, db_path: Path, enabled: bool = True):
        self.enabled = enabled
        self.stats = CacheStats()
        self.db_path = db_path
        if enabled:
            db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(db_path) if enabled else ":memory:")
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    # ---- graph fragments -----------------------------------------------------
    def get_graph(self, sha: str) -> dict | None:
        if not self.enabled:
            self.stats.graph_misses += 1
            return None
        row = self._conn.execute(
            "SELECT payload FROM graph WHERE sha=? AND version=?", (sha, PARSER_VERSION)
        ).fetchone()
        if row:
            self.stats.graph_hits += 1
            return json.loads(row[0])
        self.stats.graph_misses += 1
        return None

    def put_graph(self, sha: str, path: str, payload: dict) -> None:
        if not self.enabled:
            return
        self._conn.execute(
            "INSERT OR REPLACE INTO graph(sha,path,version,payload,ts) VALUES(?,?,?,?,?)",
            (sha, path, PARSER_VERSION, json.dumps(payload), time.time()),
        )
        self._conn.commit()

    # ---- checker results -----------------------------------------------------
    def get_checker(self, checker: str, sha: str) -> list | None:
        key = f"{checker}\x1f{sha}"
        if not self.enabled:
            self.stats.checker_misses += 1
            return None
        row = self._conn.execute("SELECT payload FROM checker WHERE key=?", (key,)).fetchone()
        if row:
            self.stats.checker_hits += 1
            return json.loads(row[0])
        self.stats.checker_misses += 1
        return None

    def put_checker(self, checker: str, sha: str, findings: list) -> None:
        if not self.enabled:
            return
        key = f"{checker}\x1f{sha}"
        self._conn.execute(
            "INSERT OR REPLACE INTO checker(key,payload,ts) VALUES(?,?,?)",
            (key, json.dumps(findings), time.time()),
        )
        self._conn.commit()

    # ---- llm responses -------------------------------------------------------
    def get_llm(self, model: str, prompt: str) -> tuple[str, int, int] | None:
        key = f"{model}\x1f{sha256_text(prompt)}"
        if not self.enabled:
            self.stats.llm_misses += 1
            return None
        row = self._conn.execute(
            "SELECT response,prompt_tokens,completion_tokens FROM llm WHERE key=?", (key,)
        ).fetchone()
        if row:
            self.stats.llm_hits += 1
            return row[0], row[1], row[2]
        self.stats.llm_misses += 1
        return None

    def put_llm(self, model: str, prompt: str, response: str, pt: int, ct: int) -> None:
        if not self.enabled:
            return
        key = f"{model}\x1f{sha256_text(prompt)}"
        self._conn.execute(
            "INSERT OR REPLACE INTO llm(key,model,response,prompt_tokens,completion_tokens,ts)"
            " VALUES(?,?,?,?,?,?)",
            (key, model, response, pt, ct, time.time()),
        )
        self._conn.commit()

    # ---- misc ----------------------------------------------------------------
    def set_meta(self, key: str, value: Any) -> None:
        self._conn.execute(
            "INSERT OR REPLACE INTO meta(key,value) VALUES(?,?)", (key, json.dumps(value))
        )
        self._conn.commit()

    def get_meta(self, key: str, default: Any = None) -> Any:
        row = self._conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return json.loads(row[0]) if row else default

    def close(self) -> None:
        self._conn.close()
