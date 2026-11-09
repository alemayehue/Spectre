"""Spectre - a self-improving blue/red adversarial security harness.

The design principle throughout is *deterministic-first*: cheap static analysis and a
cached code-property graph do the finding, and LLM tokens are spent only on compact
taint slices that a machine cannot judge on its own.
"""

__version__ = "0.1.0"
