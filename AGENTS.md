# AGENTS.md — rules for any AI agent working in Spectre

## Setup and checks
- Install: `uv sync --extra dev --extra semgrep`
- Before every commit, all of these must pass:
  `uv run ruff check .`, `uv run pytest`, `uv run spectre eval`

## Hard rules
- Never edit evals/fixtures/expected.json (it is the benchmark the loop is graded on)
- Never let a model's opinion mark an attack as "exploited" — only observed evidence counts
- Exploits only run inside the Docker sandbox, never on the host