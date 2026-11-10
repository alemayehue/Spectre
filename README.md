# Spectre

A self-improving **blue team / red team** adversarial security harness for **Python and
TypeScript/Next.js** codebases.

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

Measured on this machine (Apple M2, 8 GB RAM, Ollama `qwen2.5-coder:1.5b` triage / `:3b` reason),
against the frozen fixtures.

| Metric | Result |
|---|---|
| Frozen eval gate (4 fixtures, 2 languages) | **recall 100% · 0 false positives · composite 1.0000 · PASS** |
| Python vulnerable fixture | 26 findings; **19 exploits proven** across 8 CWE classes |
| Python benign fixture (control) | **0 findings, 0 exploits** — all 7 defended sinks dismissed |
| TypeScript vulnerable fixture | 10 findings; **23 exploits proven** across 7 CWE classes, 18 techniques |
| TypeScript benign fixture (control) | **0 findings, 0 exploits** — all 6 defended sinks dismissed |
| Tokens for all of that triage | **0** — every decision mechanically decidable |
| Warm re-run cache | **graph 100% · checker 100%** |
| Test suite | **229 passing** (incl. tests that execute real exploits in Docker and Node) |
| Lint | `ruff check` clean |

Proven exploitations are backed by observation, not assertion: canary files created by injected
commands, the attacker's marker appearing in the SQL statement the driver actually executed,
`/etc/passwd` read from outside the intended directory, a request to `169.254.169.254`, and a
template engine evaluating `{{7*7}}` to `49`.

## Language support

| | Python | TypeScript / JavaScript |
|---|---|---|
| Parser | tree-sitter-python | tree-sitter-typescript (+ TSX) / -javascript |
| Entry model | Flask/Django/FastAPI decorators, `main()` | Next.js App Router (`app/**/page.tsx`, `route.ts` verbs), Express handlers |
| Taint | intraprocedural def-use | intraprocedural **+ interprocedural join to a fixpoint** |
| Controls | parameterised queries, `shell=False`, argv lists, `realpath`+prefix, allowlists | Zod `parse`/`safeParse`, argv arrays, `$1` placeholders, Prisma tagged templates, `path.resolve`+`startsWith`, host allowlists |
| Sandbox | `python:3.12-slim` + jinja2 | `node:22-slim` + tsx |

The interprocedural join exists because a Next.js route handler is a thin wrapper: `params.id`
enters in `app/repair/[id]/page.tsx` but the `readFileSync` sink lives in `lib/guides/loader.ts`.
Neither half is a finding on its own. The join attributes the result to the **callee's** sink line,
so the controls reported are the ones actually guarding it, and records `param_index` so the red
team injects into the right argument (`findUser(db, name)` takes the payload second, not first).

Names are joined only when unambiguous project-wide. A missed join is a visible false negative; a
wrong one is a false positive nobody can trust.

Language is auto-detected from file counts and announced on every run — scanning a TypeScript
project with the Python parser silently finds nothing, which reads exactly like a clean codebase.
Override with `--language python|typescript`.

## What actually gets cheaper

Token spend is treated as a bug, not a budget — and stated precisely, because the honest
picture is more useful than a slogan.

| Lever | Mechanism | Measured |
|---|---|---|
| **Deterministic-first** | tree-sitter graph + control recognition produce candidates at **zero** tokens | 3-round loop on the fixtures: **0 tokens**, all 26 findings triaged mechanically |
| **Content-hash cache** | Graph fragments, checker results, and LLM responses keyed on SHA-256 | Warm re-run: **graph 100%, checker 100%** |
| **Taint slicing** | The model sees a 20–60 line source→sink path, never a file | On a 400-line file the triage prompt was **<25%** of the source |
| **Exposure filter** | Reverse-BFS from entrypoints drops unreachable findings before triage | Most findings never reach a model |
| **Tiered routing** | Local Ollama for triage; paid API only for exploit authoring and judging | Split reported per tier, e.g. `triage=3,606 / reason=1,186` |
| **Ledger dedup** | Exploit signatures hash on (CWE, technique, finding) | A proven exploit is never re-run |
| **Context-aware payloads** | SQL interpolation site classified as quoted / numeric / identifier | Avoids container runs that fail on syntax rather than on a control |

**Where cost does *not* fall.** A red round that escalates costs *more* than the one before it,
because it is doing new work — authoring bypasses aimed at the specific control that held.
Measured with models enabled: round 1 ≈ **4.8k** tokens, round 2 ≈ **10.8k**. That is correct
behaviour, not a regression. The savings are in *repeating* work, not in *escalating* work, and
the two should not be conflated.

Two details that make the caching real rather than nominal:

- Keys are content-addressed, not path- or mtime-based, so a branch switch that restores
  identical bytes is a full hit. The checker cache also hashes the taxonomy and the learned
  signatures, so promoting a detection can never be masked by a stale entry.
- The taxonomy fingerprint is computed over a **hash-seed-stable** serialisation. An earlier
  version hashed Python `set` objects via `str()`, whose ordering follows `PYTHONHASHSEED`; the
  fingerprint changed every process and the checker cache never hit across runs. A test now
  asserts stability across three subprocesses with different seeds.

### Guarding against a self-improving loop fooling itself

Three failure modes were hit during development and are now closed by tests:

- **Inert signatures.** The 3B model returned the judge's impact text (`"application redirected
  the user to an external host"`) as a detection "pattern". It matched no source, changed no
  metric, and was accepted as harmless — while invalidating the checker cache every round. A
  signature is now rejected unless it *fires on the file where the weakness was proven*.
- **Severity laundering.** The triage model downgraded a confirmed, HTTP-reachable command
  injection from critical to `low`. A model may now raise severity but never lower it on a
  finding it is not dismissing; the deterministic sink rating is the floor.
- **Unfalsifiable red coverage.** Scoring `must_exploit` CWEs from every fixture against a run
  that only attacked one of them reported a spurious FAIL. Coverage is now scoped to what red
  actually attempted, and credits exploitations proven in earlier rounds — since deliberately
  skipping an already-proven exploit is saving, not failure.

## Install

```bash
uv sync                          # core: tree-sitter, typer, rich, pydantic, httpx
uv sync --extra semgrep          # optional: Semgrep engine
uv sync --extra dev              # pytest + ruff

# Local models (already installed on this machine, 2026-11-04)
brew install ollama              # -> 0.40.14, pulls MLX for Apple Silicon
brew services start ollama       # launchd service on 127.0.0.1:11434
ollama pull qwen2.5-coder:1.5b   # triage tier,  986 MB
ollama pull qwen2.5-coder:3b     # reason tier,  1.9 GB

spectre sandbox build            # exploit containment image (python:3.12-slim + jinja2)
```

Stop the daemon with `brew services stop ollama` — it is not needed for `--no-llm` runs, which
are fully deterministic and cost zero tokens.

### Hardware note

With Docker Desktop reserving 4 GB of an 8 GB machine, a 7B model will not fit alongside the
sandbox. `qwen2.5-coder:3b` works; `1.5b` is comfortable; both were verified loaded together
during a full loop with ~52% system memory still free.

Route the `reason` tier to a paid API in `spectre.yaml` for stronger exploit authoring — that is
what the hybrid design is for. At 3B the model is good enough to author bypasses but **not**
trustworthy as an evaluator, which is why every model verdict is bounded:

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
spectre bypasses                               # audit trail of model-authored bypasses
spectre sandbox status|build
```

Most commands take `--json` for scripting and `--no-llm` for a fully deterministic run.

## The 3D dashboard

> **New here?** Read [`docs/DEMO_GUIDE.md`](docs/DEMO_GUIDE.md) first — it explains every label,
> colour, glyph, and result in the demo dashboards, what "exploited" actually requires as evidence,
> how to read the cost numbers honestly, and the known limitations.

`spectre viz` renders the *same* property graph the blue team queries, so the visualisation costs
nothing extra to maintain. Two delivery modes from one page:

```bash
spectre viz <dir>                              # serve locally, opens a browser
spectre viz <dir> --standalone out.html        # one self-contained file, no server needed
```

The standalone build inlines the vendored three.js (r137, MIT) and the scan payload into a single
~700 KB HTML file that opens by double-clicking — **no server, no network, no CDN**. It survives
the session and can be archived or shared. `demo/` contains two examples:

- `demo/spectre-vuln-nextapp.html` — 25 recorded attempts (**23 exploited, 2 blocked**) over 2
  rounds, 22 of them with a replayable entrypoint→sink trace
- `demo/spectre-hephaestus.html` — a real defended codebase: 142 symbols, one examined-and-cleared
  flow, no successful exploits

- **Nodes** are symbols; radius encodes fan-in **and** severity (not colour alone), colour is a
  sequential heat ramp, critical nodes get a halo ring, and the trust boundary is drawn as a
  wireframe shell.
- **Edges** are `exposes` (boundary → entrypoint), `call`, `import`, `inherit`.
- **Replay** steps through every recorded attempt: a pulse travels the entrypoint→sink path and
  bursts in the outcome colour, using a distinct glyph per outcome (`●` exploited, `◐` blocked,
  `○` failed, `✕` error, `■` refused, `◇` not weaponisable) so nothing depends on colour
  perception.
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
