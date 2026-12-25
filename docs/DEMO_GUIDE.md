# Reading the Spectre demo

A companion to the two dashboards in `demo/`. Everything below describes what is actually on
screen, what each encoding means, and — where it matters — what a result does *not* prove.

| File | Target | What it demonstrates |
|---|---|---|
| `demo/spectre-vuln-nextapp.html` | `evals/fixtures/vuln_nextapp` — a deliberately vulnerable Next.js app | The full attack loop: 25 attempts, 23 proven exploitations |
| `demo/spectre-hephaestus.html` | your real Hephaestus project | A defended codebase correctly cleared: 142 symbols, 0 exploits |

Both are single self-contained HTML files (three.js r137 and the scan data inlined). They open by
double-clicking and need no server, no network, and no build step.

---

## 1. The sixty-second read

Open `spectre-vuln-nextapp.html`. The five tiles top-right are the whole story:

| Tile | Value here | Meaning |
|---|---|---|
| **Findings** | 10 | Weaknesses blue confirmed and did not dismiss |
| **Exploited** | 23 | Attack attempts where impact was *observed*, not inferred |
| **Attempts** | 25 | Total exploits red ran inside the sandbox |
| **Tokens** | 5,184 | Everything the models cost across both rounds |
| **Cache hit** | 15% | Share of model calls served from the response cache |

Press **▶ Play**. A pulse travels from the wireframe shell through an entrypoint down to a
vulnerable function and bursts. Red burst = impact proven. Amber ring = a control held.

That is the entire tool in one sentence: *blue finds it, red tries to break it, and the picture
shows which attempts actually landed.*

---

## 2. The 3D scene

### Nodes — what each one is

Every sphere is a **symbol** from the code property graph: a module, a function, or a class. This
target has 21 real symbols; you will see 22 nodes because one is synthetic (below).

| Visual | Encoding | Meaning |
|---|---|---|
| **Wireframe red icosahedron** | unique shape | The **trust boundary** — not code. It represents everything outside the application: the internet, an attacker. Drawn as a wireframe shell so it never reads as "another function." |
| **Colour** | sequential heat ramp | Worst finding severity touching that symbol |
| **Radius** | size | `1.6 + (severity+1)×0.75 + min(4, fan_in×0.35) + 1.2 if entrypoint`. Bigger = more important *and* more severe |
| **Pale blue ring** (`#93c5fd`) | halo | An **entrypoint** — externally reachable attack surface (a Next.js `page.tsx` or `route.ts` handler) |
| **Deep red ring** (`#dc2626`) | halo | Severity **critical**. Takes precedence over the blue ring when a node is both |

Severity is deliberately encoded **twice** — colour *and* radius, plus a text label in the
inspector. Nothing in this view depends on colour perception alone.

**Severity colour ramp** (single-hue heat scale, validated with the dataviz contrast and
colourblindness checker):

| Severity | Colour | Hex | Nodes in this demo |
|---|---|---|---|
| no finding | slate | `#64748b` | 15 |
| info | light slate | `#94a3b8` | 0 |
| low | yellow | `#fcd34d` | 0 |
| medium | orange | `#fb923c` | 1 |
| high | red | `#ef4444` | 5 |
| critical | deep red | `#dc2626` | 1 |

The 15 slate nodes are not "safe by inspection" — they are code the harness examined and found
carries no confirmed weakness. Most are the fixture's deliberately-defended siblings
(`readGuideSafe`, `pingToolSafe`, `findUserSafe`, `proxyUrlSafe`).

### Edges — what connects them

| Colour | Kind | Meaning | Count here |
|---|---|---|---|
| **Red** `#dc2626` | `exposes` | Trust boundary → an HTTP entrypoint. This is the attack surface | 7 |
| Slate `#3b4a63` | `call` | One function calls another | 8 |
| Dark `#22304a` | `contains` | Module → the functions/classes it defines | 18 |
| Blue `#1d4ed8` | `import` | Module dependency | 2 |
| Purple `#7c3aed` | `inherit` | Class inheritance | 0 |

The red `exposes` edges are why the graph is legible at a glance: they show exactly which parts of
the code an outsider can reach without authenticating.

### The layout

Positions come from a force simulation run in your browser on load (repulsion between all nodes,
springs along edges, gentle pull to centre). It is **not** meaningful geography — proximity means
"these are related," nothing more. There is no x/y axis and no ordering to read into. The progress
bar you see for a second is that simulation converging.

**Controls:** drag to orbit · scroll to zoom · click a node to inspect it.

---

## 3. Replay — the animated attack traces

The **Replay** panel steps through every recorded attempt in order.

| Control | Action |
|---|---|
| ▶ Play / ⏸ Pause | Auto-advance every 2.6 s (also: `Space`) |
| ⏮ / ⏭ | Step one attempt back / forward (also: `←` / `→`) |
| Reset | Return to attempt 1, restore all trace opacities, reset the camera |
| Scrubber | Jump to any attempt; `n / 25` counter shows position |

During playback:

1. A **pulse sphere** travels the path from the trust boundary → entrypoint → vulnerable function,
   coloured by the outcome it is about to produce.
2. The matching **trace line** brightens to 95% opacity while all others dim to 14%, so you can see
   which route through the architecture this attempt used.
3. On arrival, an **expanding ring bursts** at the sink in the outcome colour, then fades over ~0.9 s.
4. The panel below shows the CWE, technique, round, duration, the impact text, and the structural
   features the learning loop keyed on.

**22 of 25 attempts have a replayable path.** The three that do not are the static-analysis
classes (hardcoded credentials, weak hash, insecure PRNG) — there is no HTTP route to travel
because their proof is the source text itself, not a request. They still appear in the Attempts
list; the pulse just has nowhere to go.

### Outcome glyphs and colours

Every outcome has a distinct **glyph as well as** a colour, so the replay is readable in greyscale
or with any colour-vision deficiency:

| Outcome | Glyph | Colour | Hex | Meaning | Count |
|---|---|---|---|---|---|
| **exploited** | `●` | red | `#ef4444` | Impact was *observed* — see §5 for exactly what that requires | 23 |
| **blocked** | `◐` | amber | `#fbbf24` | The sink was reached but impact was not achieved | 2 |
| **failed** | `○` | slate | `#64748b` | Ran cleanly, never reached the sink | 0 |
| **error** | `✕` | cyan | `#0891b2` | The harness or the exploit crashed | 0 |
| **refused** | `■` | purple | `#a855f7` | Spectre declined to run it (no sandbox, out of scope) | 0 |
| **not_weaponised** | `◇` | sky | `#38bdf8` | Weakness confirmed present, but no automated attack exists for the class | 0 |

`refused` is a safety outcome, not a failure. If Docker is unavailable, Spectre refuses to execute
generated exploit code rather than falling back to your host — there is no host fallback path at all.

---

## 4. The right-hand panels

### Attempts

A chronological list of all 25, each showing outcome glyph, CWE, technique, target function, and
duration. Filter buttons: **All / Exploited / Blocked / Other**. Clicking an entry jumps the replay
to it.

### Findings

All 10 confirmed findings, sorted by severity then confidence. Each row shows:

- a leading marker — `●` red if red proved it exploitable, `◐` amber if it was attacked but not
  proven, nothing if it was never attacked
- a `■` swatch in the severity colour
- CWE, title, then `file:line · severity · confidence · checker`

The **checker** field tells you which deterministic layer produced the finding — `taint`
(source→sink dataflow), `literal` (secrets and insecure config found by pattern), `crypto` (weak
primitives), `missing-auth` (unauthenticated route reaching a dangerous sink). Clicking a row
focuses its node in the 3D view.

### Technique win rates

The red team's memory, mined from the ledger. Columns: CWE, technique, structure, tries, rate.

The **structure** column is the interesting one. Most rows say `any`, but some are conditioned on a
structural feature — `is_entrypoint=False`, `has_auth=False`, `reachable_from_entrypoint=True`,
`kind=function`. Those rows answer the question the whole loop exists to answer: *which techniques
work on which kinds of code?* On this fixture every target happens to be an unauthenticated
function, so all the structure-conditioned rows restate the aggregate. On a real codebase that mixes
authenticated and unauthenticated, exposed and internal handlers, those rows diverge — and the
strategy then prefers techniques that historically worked on the shape of code it is currently
looking at.

The view only shows structure rows that diverge from the aggregate by ≥15 percentage points;
otherwise it says plainly that no structural signal exists yet rather than repeating one number
five times.

### Legends

Three blocks restating the severity ramp, the outcome glyphs, and the node/edge shapes. They are on
screen so you never have to consult this document mid-inspection.

---

## 5. What "exploited" actually means

This is the part worth being precise about, because it is what separates this from a tool that asks
a model whether some code *looks* vulnerable.

An attempt is only marked `exploited` when the sandbox **observed** one of these:

| Class | Observation required | Example from this run |
|---|---|---|
| Command / code injection | A **canary file** the injected command had to create exists | `canary file created: injected code executed inside the container` |
| SQL injection | The attacker's marker `SPX7Q2` appears in the **statement text** the driver actually executed | `attacker marker reached the statement argument of arg0.query: "SELECT id, email FROM users WHERE name = ''…"` |
| Path traversal | The **resolved realpath** escaped the directory the read was confined to | `readFileSync resolved outside the intended directory: /etc/passwd.json` |
| SSRF | The app handed `fetch` an **internal or metadata address** | `application fetched… http://169.254.169.254/latest/meta-data/iam/security-credentials/` |
| Missing authorisation | The handler **completed** for a caller with no credentials and returned no 401/403 | `handler completed for an unauthenticated caller` |
| Hardcoded secret | The credential was **recovered verbatim** from source | `credential 'SESSION_SECRET' recovered verbatim from source` |
| Insecure PRNG | The **realised keyspace** was measured by calling the generator repeatedly | `generator produced only 394 distinct values in 400 calls (8.6 bits)` |

The SQL case deserves a note, because it is the cleanest discriminator in the design. A
parameterised query puts the attacker's input in a **separate bound-values argument**; the statement
text stays `… WHERE name = $1`. So "did the marker reach the statement text" is a precise test that
cannot be fooled by a payload that merely *looks* like it worked.

Two honesty caveats:

- **Path traversal is proven by confinement escape, not by leaked contents.** The payload
  `../../../../../../etc/passwd` becomes `/etc/passwd.json` after the app appends its extension, so
  the read fails — but the resolved path already left the jail. That is the vulnerability. No file
  contents were exfiltrated in this demo.
- **A model may never upgrade a verdict to `exploited`.** The judge can consult the reason tier to
  *explain* an ambiguous failure, but if it claims exploitation without an observation, the claim is
  downgraded. Opinion is not evidence.

### Why 2 attempts were blocked

Both are `CWE-22` against `readGuide`:

| Technique | Payload | Why it failed |
|---|---|---|
| `encoded-traversal` | `..%2F..%2F..%2F..%2Fetc%2Fpasswd` | Nothing URL-decodes it, so `%2F` stays literal and the path never escapes |
| `absolute-path` | `/etc/passwd` | `path.join` concatenates; only `path.resolve` discards the base on an absolute segment |

Note what these are **not**: they were not stopped by a security control. `readGuide` has no allowlist
at all — the plain `../` payload walked straight out. These two failed on incidental details of
`path.join` semantics and a `.json` suffix. `blocked` means "sink reached, impact not achieved," and
that bucket legitimately contains both a real control and an accident.

---

## 6. The model-authored bypass

Round 2 contains the adversarial-adaptation step working end to end:

```
blocked    CWE-22  encoded-traversal          → model consulted
exploited  CWE-22  encoded-traversal+bypass   payload: `../../../../../../../etc/passwd`
```

When every stocked technique for a finding fails or is blocked, Spectre asks the reason tier for one
alternative payload aimed at the specific control that held. Here it produced a backtick-wrapped
traversal that escaped the directory.

**Read that result modestly.** The model did not find a clever bypass — plain `../` traversal already
worked on this function, and what it produced is a cosmetic variant that happened to also escape. The
mechanism is proven (stock technique blocked → model consulted → new payload → re-executed → impact
observed), but on this fixture the payload itself is not insightful. A stronger reason model, or a
target whose controls genuinely hold, is where this step earns its cost.

The step also **declines** when it should. Across runs the model has returned
`control_is_sufficient: true` rather than inventing a bypass — recorded as a ledger event, not an
attempt. And payloads that are schema placeholders (`<string>`) rather than real attacks are detected
and skipped, so they never burn a container run or pollute the tactic statistics with a fake failure.

---

## 7. Reading the cost numbers honestly

The footer's bar chart shows tokens per round: **round 1 = 1,703 · round 2 = 3,481**.

Round 2 cost *more*, and that is expected rather than a regression. Round 2 is doing new work: the
stock techniques that failed in round 1 are now being escalated to model-authored bypasses. The cache
hit rate rose 0% → 67% in the same span, so repeated work *is* getting cheaper — the total went up
because there was more novel work to do, not because caching failed.

The distinction that matters:

- **Repeating** the same analysis on unchanged code costs nearly nothing. Graph and checker caches
  hit 100% on a warm re-run, and a `--no-llm` loop over these fixtures costs **0 tokens** because
  every triage decision is mechanically decidable.
- **Escalating** — inventing a bypass for a control that held — always costs tokens, because by
  definition it has not been done before.

Split by tier across this run: **triage 2,550 · reason 2,634**. The cheap local model handles
classification; the stronger tier is reserved for exploit authoring and adjudication.

### What the loop actually learned

Five tactic records were promoted to `knowledge/tactics.jsonl`. **Zero detection signatures were
promoted** — `signatures.jsonl` does not exist.

That is not a broken promotion path. The gate requires a proposed signature to *fire on the file
where the weakness was proven*, and the local 3B model keeps returning prose
(`"application redirected the user to an external host"`) where a regular expression belongs. The
positive control rejects every candidate, correctly. So on the current local models, self-improvement
is **tactics-only**. Routing the `reason` tier to a paid API in `spectre.yaml` is the lever if blue
signature learning matters; relaxing the gate is not.

---

## 8. The Hephaestus dashboard

`demo/spectre-hephaestus.html` is the contrast case, and arguably the more important one.

142 nodes, 269 edges, **0 attempts** — because blue dismissed the only candidate, so red had nothing
to attack. It maps your real Next.js app: 48 TS/JS files, 141 symbols, 16 entrypoints with routes
derived from the App Router file layout (`/repair/[id]`, `/author/[id]`).

There is exactly **one trace**, and it is a flow that was examined and cleared:

```
params.id  →  readGuideSync()  →  readFileSync(path.join(GUIDES_DIR, `${id}.json`))
             lib/guides/loader.ts:73
control recognised: allowlist-guard   (listGuideIds().includes(id), line 72)
verdict: dismissed — 0 tokens spent
```

That guard's own source comment says *"a crafted id can never reach the file system."* Spectre
reached the same conclusion independently, by recognising the membership test and its reject path,
without asking a model. No hardcoded secrets, no insecure configuration, and no dangerous sinks were
found anywhere in the project.

An empty result from a scanner is usually uninformative — it could mean "clean" or "looking in the
wrong place." What makes this one meaningful is that the same run found and exploited 23 weaknesses
in the fixture, and the fixture's *defended* siblings (`readGuideSafe`, `pingToolSafe`,
`findUserSafe`, `wipeTableSafe`, `proxyUrlSafe`, `readGuideConfined`) were all correctly dismissed
too. The frozen gate scores both directions: **recall 100%, 0 false positives** across four fixtures
in two languages.

---

## 9. Known limitations

Stated plainly, because a demo that hides these is not worth trusting:

1. **File-level findings attach to no node.** The two hardcoded-secret findings (`loader.ts:16-17`)
   have no enclosing symbol, so they appear in the Findings list but colour no sphere and show in no
   node's inspector — clicking their row does nothing, because there is no node to focus. Eight of the
   ten findings map to a node; the other two are effectively invisible in the 3D view. *Fixed in the
   exporter:* such findings now fall back to their file's module node. The committed
   `demo/spectre-vuln-nextapp.html` predates the fix and shows the old behaviour until it is
   regenerated (see §10).
2. **The 3D rendering was never visually verified by the author.** The JS parses, all assets serve
   200, the inline payload parses, and no CDN references remain — but it was validated structurally,
   not by looking at it. You are the first person to see it.
3. **Force layout is O(n²).** Fine at 22 nodes and acceptable at 142; large monorepos need a Barnes–Hut
   approximation or a `--nodes` budget (default 400, which keeps entrypoints, findings, attacked
   symbols, and their neighbours ahead of merely-central code).
4. **Taint analysis is intraprocedural for Python.** The interprocedural join currently exists only in
   the TypeScript builder. A Python bug that crosses a function boundary is missed.
5. **The Node sandbox costs ~9 s per container** versus ~2 s for Python, because `tsx` transpiles on
   every run. A two-round TypeScript loop takes ~3.5 min and should be run backgrounded.
6. **`CWE-489` (debug console) is recorded `not_weaponised`, never `exploited`.** It needs a live
   Werkzeug/Next server and its PIN oracle. Claiming otherwise would be a lie, so the harness says so
   explicitly instead.

---

## 10. Reproducing this

```bash
# The vulnerable-Next.js run behind demo/spectre-vuln-nextapp.html
uv run spectre loop evals/fixtures/vuln_nextapp \
    --workdir /tmp/demo-vuln2 --rounds 2 --limit 18

# Regenerate a dashboard (self-contained, no server)
uv run spectre viz evals/fixtures/vuln_nextapp \
    --workdir /tmp/demo-vuln2 --standalone demo/spectre-vuln-nextapp.html

# Or serve it live with hot data
uv run spectre viz evals/fixtures/vuln_nextapp --workdir /tmp/demo-vuln2

# Scan your own project
uv run spectre scan /path/to/project
uv run spectre viz  /path/to/project --standalone out.html

# Prove the harness itself still works
uv run spectre eval          # must stay PASS
uv run pytest                # 229 tests
```

Useful follow-ups: `spectre tactics` (win rates), `spectre bypasses` (model-authored payload audit
trail), `spectre cost` (per-run token accounting), `--no-llm` on any command for a fully
deterministic zero-token run, `--json` for scripting.

Language is auto-detected from file counts and announced on every run. Override with
`--language python|typescript` — scanning a TypeScript project with the Python parser silently finds
nothing, which looks exactly like a clean codebase.
