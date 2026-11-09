# Spectre

A self-improving **blue team / red team** adversarial security harness for Python codebases.

Blue scans a codebase against a pre-loaded vulnerability library. Red reads blue's findings and
tries to actually exploit them inside a locked-down container. Every outcome is written to an
append-only ledger, and that ledger is mined to strengthen blue's detection signatures and to
re-rank red's tactics for the next round — gated against a frozen eval set, so a change is only
promoted when it measurably improves.

```
                 ┌─────────────────────────────────────────────────┐
                 │                  knowledge/                     │
                 │   blue_playbook.md   red_playbook.md            │
                 │   signatures.jsonl   tactics.jsonl              │
                 └───────▲───────────────────────────────┬─────────┘
                         │ promote (gated)               │ read
                         │                               ▼
   target ──► graph ──► BLUE ──► findings ──► RED ──► sandbox ──► attempts
   codebase   (cached)  (0 tok)             (PoC)    (docker)        │
                  │                                                  │
                  └──────────────────► ledger.jsonl ◄────────────────┘
                                        (cost + outcome)
                                             │
                                             ▼
                                     weakness mining ──► eval gate
```

## Verified results

Measured on this machine (Apple M2, 8 GB RAM), `--no-llm`, against the frozen fixtures:

| Metric | Result |
|---|---|
| Frozen eval gate | **recall 100% · 0 false positives · composite 1.0000 · PASS** |
| Vulnerable fixture | 26 findings; **19 exploits proven** across 8 CWE classes |
| Benign fixture (control) | **0 confirmed findings, 0 successful exploits** — all 7 defended sinks dismissed |
| Tokens spent | **0** — every triage decision was mechanically decidable |
| Cache hit rate over 3 rounds | **0% → 50% → 67%** |
| Map 7,538 LOC / 355 symbols | **175 ms** |
| Test suite | **151 passing** (incl. 9 that execute real exploits in Docker) |
| Lint | `ruff check` clean |

Proven exploitations are backed by observation, not assertion: canary files created by injected
commands, the attacker's marker appearing in the SQL statement SQLite actually executed,
`/etc/passwd` served from outside the intended directory, a request to `169.254.169.254`, and a
template engine evaluating `{{7*7}}` to `49`.

## Why it gets cheaper each run

Token spend is treated as a bug, not a budget.

| Lever | Mechanism | Effect |
|---|---|---|
| **Deterministic-first** | tree-sitter graph + control recognition + Semgrep/OSV produce candidates at **zero** tokens | The model never hunts for bugs, only judges ambiguous ones |
| **Taint slicing** | The model sees a 20–60 line source→sink path, never a file | On a 400-line file the triage prompt was **<25%** of the source |
| **Content-hash cache** | Graph fragments, checker results, and LLM responses are keyed on SHA-256 | Unchanged code costs nothing; measured 0%→67% over 3 rounds |
| **Exposure filter** | Reverse-BFS from entrypoints drops unreachable findings before triage | Most findings never reach a model |
| **Tiered routing** | Local Ollama for triage/dedup; paid API only for exploit authoring and judging | Hard reasoning is a small minority of calls |
| **Ledger dedup** | Exploit signatures hash on (CWE, technique, finding) | Red cannot loop on an idea it already proved or already failed |
| **Context-aware payloads** | SQL interpolation site classified as quoted / numeric / identifier | Avoids container runs that fail on syntax rather than on a control |

Cache keys are content-addressed, not path- or mtime-based, and the checker cache also hashes the
taxonomy and learned signatures — so promoting a new detection can never be masked by a stale
entry, and a branch switch that restores identical bytes is a full hit.

## Install

```bash
uv sync                          # core: tree-sitter, typer, rich, pydantic, httpx
uv sync --extra semgrep          # optional: Semgrep engine
uv sync --extra dev              # pytest + ruff

# Local model for the cheap tier (this machine has 8 GB RAM - see below)
brew install ollama
ollama pull qwen2.5-coder:1.5b   # triage tier, ~1.0 GB
ollama pull qwen2.5-coder:3b     # reason tier, ~1.9 GB

spectre sandbox build            # exploit containment image (python:3.12-slim + jinja2)
```

### Hardware note

With Docker Desktop reserving 4 GB of an 8 GB machine, a 7B model will not fit alongside the
sandbox. `qwen2.5-coder:3b` works; `1.5b` is comfortable. Route the `reason` tier to a paid API
in `spectre.yaml` if you want stronger exploit authoring — that is what the hybrid design is for:

```yaml
routes:
  reason:
    backend: openai
    model: <model-name>
    base_url: https://api.openai.com/v1
    api_key_env: OPENAI_API_KEY
```

With no model reachable, Spectre warns and continues deterministically — it never silently
substitutes a guess for a verdict.

## Usage

```bash
spectre init                                   # write spectre.yaml
spectre map    <dir>                           # build/refresh the cached property graph
spectre scan   <dir>                           # blue only: detect + triage, no exploits
spectre red    <dir> [--dry-run]               # attack findings in the sandbox
spectre loop   <dir> --rounds 3                # full blue -> red -> learn cycle
spectre learn  [--dry-run]                     # mine ledger, propose + gate playbook edits
spectre viz    <dir>                           # 3D attack-surface + trace replay dashboard
spectre eval                                   # score against the frozen fixtures
spectre cost / spectre tactics                 # token accounting / technique win rates
spectre sandbox status|build
```

Most commands take `--json` for scripting and `--no-llm` for a fully deterministic run.

## The 3D dashboard

`spectre viz` serves a Three.js force-directed graph of the *same* property graph the blue team
queries, so the visualisation costs nothing extra to maintain.

- **Nodes** are symbols; radius encodes fan-in **and** severity (not colour alone), colour is a
  sequential heat ramp, critical nodes get a halo ring, and the trust boundary is drawn as a
  wireframe shell.
- **Edges** are `exposes` (boundary → entrypoint), `call`, `import`, `inherit`.
- **Replay** steps through every recorded attempt: a pulse travels the entrypoint→sink path and
  bursts in the outcome colour, using a distinct glyph per outcome (`●` exploited, `◐` blocked,
  `○` failed, `✕` error, `■` refused) so nothing depends on colour perception.
- The footer carries a **tokens-per-round** bar chart, which is where the "each run gets cheaper"
  claim is checked rather than trusted.

Palette validated with the dataviz contrast/colourblindness checker; all marks pass at WARN or
better, and every colour is paired with a shape, size, or text encoding.

## Safety

Spectre **generates and executes real exploit code**. Containment is not optional and there is
no host-execution fallback:

- Exploits run in a container with `--network none`, `--read-only` root, `--cap-drop ALL`,
  `no-new-privileges`, capped memory/CPU/PIDs, a non-root user, and a host-enforced timeout.
- The target is **copied** into the container; your working tree is never written to (asserted by
  `test_exploit_never_writes_to_the_target_tree`).
- Credential-shaped files (`.env`, `id_rsa`, `*.pem`, `.aws`, …) are stripped before staging, so
  attacker-authored code never sees host secrets.
- If Docker is unavailable, exploits are **refused**, not run locally.
- Set `allowed_paths` in `spectre.yaml` to restrict which directories may be scanned at all.
- The judge cannot upgrade an outcome to `exploited` on model opinion — it requires an observed
  canary, leaked row, escaped path, or attacker-controlled outbound request.

Two suppression mechanisms exist because a pattern-matching scanner inevitably matches its own
patterns: `.spectreignore` (gitignore-style globs) and inline `# spectre-ignore: CWE-798`
annotations, both of which survive the graph cache.

Do not point Spectre at code you are not authorised to test.

## Layout

```
src/spectre/
  graph/        tree-sitter property graph; reachability, blast radius, digests
  blue/         CWE checkers, control recognition, triage policy, Semgrep/OSV adapters
  red/          tactic strategy, exploit arsenal, docker sandbox, impact judge
  loop/         ledger, weakness mining, frozen-eval gate, gated promotion, orchestrator
  llm/          tiered router (ollama / openai-compatible / replay), token budget
  viz/          export + Three.js dashboard + static server
  cache.py      content-hash caches (graph, checker, llm)
  taxonomy.py   sources, sinks, sanitizers, CWE -> technique map
evals/fixtures/ frozen ground-truth apps the learning loop is graded against
docs/TOOLING.md OSS landscape: what is used, what is not, and why
tests/          151 tests, including 9 that execute real exploits in Docker
```

## Development

```bash
uv run pytest                      # full suite (skips Docker tests if no daemon)
uv run pytest --ignore=tests/test_integration.py   # fast, hermetic
uv run ruff check src tests scripts
uv run spectre eval                # must stay PASS before merging harness changes
```

The learning loop is only trustworthy while `spectre eval` passes. Its fixtures and
`expected.json` ground truth live in the repo rather than in `.spectre/`, so the loop can propose
changes to detection but cannot edit the benchmark it is scored against.

## Licence

MIT. The evaluation fixtures are intentionally vulnerable reference code; do not deploy them.
