"""Code property graph: modules, symbols, call/import edges, and taint slices.

Built with tree-sitter and cached per file-content hash. This graph is what makes
Spectre cheap: the blue team queries it instead of reading files, and the red team
reads structure features off it instead of re-discovering them.

Two builders share one output model (`CodeGraph`), so everything downstream - blue,
red, the ledger, the learning loop, the 3D view - is language agnostic.
"""

from pathlib import Path

from .builder import CodeGraph, GraphBuilder
from .query import GraphQuery
from .ts_builder import TS_EXTENSIONS, TSGraphBuilder

PY_EXTENSIONS = {".py"}

__all__ = [
    "PY_EXTENSIONS",
    "TS_EXTENSIONS",
    "CodeGraph",
    "GraphBuilder",
    "GraphQuery",
    "TSGraphBuilder",
    "builder_for",
    "detect_languages",
    "languages_supported",
]


def detect_languages(root: Path) -> dict[str, int]:
    """Count source files per language family, skipping vendored/generated trees."""
    skip = {".git", ".venv", "venv", "node_modules", "__pycache__", ".next", ".turbo",
            "dist", "build", "out", "coverage", ".tox", ".spectre", "site-packages",
            ".vercel", ".swc"}
    counts = {"python": 0, "typescript": 0}
    for p in Path(root).rglob("*"):
        if not p.is_file() or any(part in skip for part in p.parts):
            continue
        if p.suffix in PY_EXTENSIONS:
            counts["python"] += 1
        elif p.suffix in TS_EXTENSIONS:
            stem = p.stem
            if not (stem.endswith((".test", ".spec", ".stories", ".d")) or stem == "next-env"):
                counts["typescript"] += 1
    return counts


def builder_for(root: Path, cache=None, *, language: str | None = None):
    """Return the builder matching the codebase's dominant language.

    A repo can contain both. Without an explicit `language`, the dominant family wins;
    a Python-only scan of a JS project silently finds nothing, and the reverse is
    equally misleading, so the choice is logged by the caller.
    """
    root = Path(root)
    if language == "python":
        return GraphBuilder(root, cache)
    if language in ("typescript", "ts", "javascript", "js"):
        return TSGraphBuilder(root, cache)
    counts = detect_languages(root)
    if counts["typescript"] > counts["python"]:
        return TSGraphBuilder(root, cache)
    return GraphBuilder(root, cache)


def languages_supported() -> list[str]:
    return ["python", "typescript", "javascript"]
