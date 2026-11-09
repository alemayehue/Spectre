"""Code property graph: modules, symbols, call/import edges, and taint slices.

Built with tree-sitter and cached per file-content hash. This graph is what makes
Spectre cheap: the blue team queries it instead of reading files, and the red team
reads structure features off it instead of re-discovering them.
"""

from .builder import CodeGraph, GraphBuilder
from .query import GraphQuery

__all__ = ["CodeGraph", "GraphBuilder", "GraphQuery"]
