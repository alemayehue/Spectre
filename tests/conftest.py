"""Shared fixtures for the Spectre test suite."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from spectre.cache import Cache
from spectre.config import Config
from spectre.graph import GraphBuilder, GraphQuery
from spectre.loop.ledger import Ledger

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "evals" / "fixtures"


@pytest.fixture(scope="session")
def vuln_dir() -> Path:
    return (FIXTURES / "vuln_webapp").resolve()


@pytest.fixture(scope="session")
def benign_dir() -> Path:
    return (FIXTURES / "benign_webapp").resolve()


@pytest.fixture
def cfg(tmp_path: Path) -> Config:
    """Config with every network/optional dependency disabled - tests stay hermetic."""
    c = Config(
        workdir=tmp_path / ".spectre",
        semgrep=False,
        osv=False,
        cache_graph=True,
        cache_llm=True,
    )
    c.routes["triage"].backend = "none"
    c.routes["reason"].backend = "none"
    c.ensure_dirs()
    return c


@pytest.fixture
def cache(cfg: Config) -> Cache:
    c = Cache(cfg.db_path, enabled=True)
    yield c
    c.close()


@pytest.fixture
def vuln_graph(vuln_dir: Path, cache: Cache):
    g = GraphBuilder(vuln_dir, cache).build()
    return g, GraphQuery(g)


@pytest.fixture
def benign_graph(benign_dir: Path, cache: Cache):
    g = GraphBuilder(benign_dir, cache).build()
    return g, GraphQuery(g)


@pytest.fixture
def ledger(cfg: Config) -> Ledger:
    return Ledger(cfg.ledger_path)


@pytest.fixture
def sandbox_target(tmp_path: Path, vuln_dir: Path) -> Path:
    """A disposable copy of the vulnerable fixture, so no test writes near the real one."""
    dst = tmp_path / "target"
    shutil.copytree(vuln_dir, dst)
    return dst


@pytest.fixture(scope="session")
def docker_available() -> bool:
    from spectre.red.sandbox import Sandbox

    return Sandbox.docker_available()


def write_app(tmp_path: Path, source: str, name: str = "app.py") -> Path:
    d = tmp_path / "proj"
    d.mkdir(exist_ok=True)
    (d / name).write_text(source)
    return d
