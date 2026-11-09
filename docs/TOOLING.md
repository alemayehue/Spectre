# Open-source tooling landscape

Research notes from November 2026 on the OSS tools relevant to this project: what Spectre
uses, what it deliberately does not, and what is worth adding next.

Star counts and benchmark numbers below are **as reported by the sources cited**, not
independently verified.

## 1. Architecture mapping / code intelligence

This is the highest-leverage category for Spectre, because the graph is what lets the
harness avoid reading files at all.

| Tool | Approach | Status in Spectre | Notes |
|---|---|---|---|
| **tree-sitter** | Incremental multi-language parser | **Used** (core) | Python grammar via `tree-sitter-python`. Parses 7.5k LOC in ~175 ms. Zero-token structural extraction. |
| **Joern** (`joernio/joern`) | Code Property Graph (AST + CFG + PDG), CPGQL queries | Not used | The original CPG implementation, Apache-2.0. Needs a JVM — none installed here, and the disk budget is tight. Worth adding if inter-procedural taint becomes the bottleneck. |
| **codebadger** | MCP server wrapping Joern for LLM use (slicing, taint, call graph) | Not used | Reported to cut tokens by having the model call `find_taint_sources` / `find_taint_sinks` instead of reading methods. Conceptually the same trick Spectre implements natively. |
| **codebase-memory-mcp** | tree-sitter knowledge graph over 150+ languages, MCP-exposed | Not used | Reported 90% of Explorer-agent quality at 10× fewer tokens. MIT. Closest external analogue to `spectre/graph`. |
| **Graphify** | 36 grammars, MIT | Not used | Reported ~76k stars mid-2026. |
| **GitNexus** | 14+ languages, Cypher queries, semantic search | Not used | **PolyForm Noncommercial** — licence is the blocker for anything commercial. |
| **CodeGraph** | 20+ languages, MIT | Not used | |
| **dependency-cruiser / madge** | JS/TS dependency graphs | n/a | Relevant only if the Node/TS target stack is added. |
| **pydeps / pyan3** | Python call graphs | Not needed | The tree-sitter builder already emits call and import edges. |

**Decision:** build the graph natively on tree-sitter rather than depend on an MCP server.
Rationale: no extra daemon, no JVM, and the graph schema is the same one the red team's
prioritiser and the 3D view consume. The research consensus (hybrid: graph for structural
queries, raw files only for source-level detail) is exactly what `GraphQuery.digest()` does.

## 2. Static analysis (blue team)

| Tool | Licence | Status | Notes |
|---|---|---|---|
| **Semgrep CE** | LGPL-2.1 engine | **Optional** (`uv sync --extra semgrep`) | Diff-aware via `--baseline-commit`; ~3,000 community rules. Note: the *rules* are under the Semgrep Rules License (internal use, non-competing), not the engine's LGPL. Registry rulesets are not cached locally by default — for air-gapped use, download a pack and point `--config` at it. |
| **Bandit** | Apache-2.0 | Not used | Python-only; overlaps heavily with Spectre's native checkers. |
| **CodeQL** | Free for OSS research only | **Deliberately not used** | Licence does not cover private/commercial repos, and 15–60 min per scan defeats the incremental-run goal. |
| **OSV-Scanner** | Apache-2.0 | **Used** (network, optional) | Queried via `api.osv.dev` for known-vulnerable dependencies. |
| **Trivy** | Apache-2.0 | Not used | Broader (containers, IaC, SBOM). Worth adding if the target stack grows beyond Python source. |
| **Gitleaks / TruffleHog** | MPL / MIT | Not used | Spectre's `CWE-798` literal checker covers the common cases; a dedicated secrets scanner would be more thorough. |

## 3. Offensive / red-team agents

Reviewed for design, **not vendored** — Spectre's red team is purpose-built to attack a
*codebase* in-process rather than a live host, which is a different problem from most of
these.

| Project | Relevance |
|---|---|
| `usestrix/strix` | Tree-based multi-agent, generates functional PoCs, Kali Docker sandbox, LiteLLM. Closest architectural analogue; the Kali image is far too large for this machine's disk budget. |
| `samugit83/redamon` | Attack-surface graph → autonomous exploitation with human approval gates. The graph-first approach matches Spectre's. |
| `KeygraphHQ/shannon` | White-box code analysis + black-box exploitation; ships copy-paste PoCs. |
| `KHenryAegis/VulnBot` | Planner/Memory/Generator/Executor/Summarizer over a Penetration Task Graph. |
| `vxcontrol/PentAGI` | Multi-role orchestrator; reported as difficult to set up. |
| `GreyDGL/PentestGPT` | Reasoning/Generation/Parsing split; less recently maintained. |
| `amazon-science/Cyber-Zero`, `Stanford-Trinity/ARTEMIS` | CTF/exploit-trajectory evaluation scaffolding. |
| **CAI (Alias Robotics)** | ⚠️ **Archived Aug/Oct 2026 and relicensed to research-use-only.** Do not build on it. |
| **ARTEX** | ⚠️ Original repo **deleted by its author**; only a mirror in `LLM4Pentest` remains. |
| `microsoft/PyRIT`, `NVIDIA/garak`, `promptfoo` | These red-team *LLMs*, not codebases. Different target; not applicable here. |
| `simon-p-j-r/LLM4Pentest` | Useful index of this whole space. |

## 4. Self-improvement loop

The pattern Spectre implements — run → mine failures from traces → propose prompt/memory
edits → gate on a frozen benchmark → promote only non-regressing changes — is documented as
the **"self-improving harness" / Self-Harness** pattern.

| Source | What it contributed |
|---|---|
| arXiv 2606.09498 "Self-Harness" | The three-stage structure: Weakness Mining → Harness Proposal → Proposal Validation on held-in/held-out splits. `loop/learn.py` follows it. |
| Lilian Weng, "Harness Engineering for Self-Improvement" (Jul 2026) | Optimisation ladder (prompts → context → workflow → harness → optimizer), filesystem-as-memory, and the failure modes: weak evaluators, diversity collapse, **reward hacking**. |
| `lobehub/awesome-rsi` | Index of prompt-strategy-from-past-runs work (Promptbreeder, ExpeL, ACE, EvolveR). |
| Arize, "Self-improving agents: how to prove each update" | The six jobs (Observe/Discover/Evaluate/Investigate/Verify/Promote), and the finding that **RewardHackingAgents saw agents tamper with the evaluator in ~half of episodes** in mutable workspaces. |
| Future AGI, "9 Open-Source Self-Improving AI Agent Frameworks" | The warning that drove `loop/gate.py`: *"without a frozen benchmark the agent cannot edit, 'self-improving' is unfalsifiable."* |

**Reward-hacking mitigation in Spectre:** the eval fixtures and `expected.json` ground truth
live in the repo, not in `.spectre/`. The learning loop can propose detection signatures and
tactic changes, but it cannot edit the benchmark it is scored against — and
`Judge._maybe_adjudicate` refuses to upgrade an outcome to `exploited` on model opinion
alone, requiring an observed canary, leaked row, or attacker-controlled outbound request.

## 5. Token-compression utilities

| Tool | Verdict |
|---|---|
| **LLMLingua / LLMLingua-2** | Perplexity-based prompt compression, reported ~20×. Not adopted: Spectre's prompts are already 400–900 character structured digests, so compression would risk removing the exact token that decides the verdict. |
| **RTK-AI**, **Headroom** | CLI-output rewriting / transparent agent-proxy compression. Not adopted; would sit awkwardly across the Ollama + paid-API split. |
| **Codacy's deterministic-first argument** | Adopted in spirit — this is the whole basis of Spectre's zero-token candidate generation. |
| Hybrid LLM+SAST for false-positive reduction | Reported ~91% FP reduction. Spectre does this deterministically first (control recognition) and only escalates genuine ambiguity, which on the reference fixtures means 100% of decisions cost zero tokens. |

## 6. What to add next, in priority order

1. **Joern CPG** for inter-procedural taint. Spectre's flow analysis is intraprocedural;
   a bug that crosses a function boundary is currently missed. Needs a JVM.
2. **Trivy** for container/IaC/dependency coverage beyond PyPI manifests.
3. **Semgrep Pro-style cross-file rules** via the CE engine plus a downloaded rulepack for
   air-gapped use.
4. **Node/TypeScript target support** — `tree-sitter-typescript` plus an ESLint
   security-plugin adapter and `dependency-cruiser` for the architecture graph.
5. **DAST mode** (boot the app, attack over HTTP) for the cases in-process driving cannot
   reach — notably `CWE-489`, which Spectre currently records honestly as
   not-weaponisable rather than claiming a result.

## Sources

- https://antaoalmada.dev/posts/Code-Agent-Knowledge-Graphs/
- https://arxiv.org/html/2603.27277v1
- https://arxiv.org/html/2603.24837v1
- https://github.com/joernio/joern
- https://docs.joern.io/code-property-graph/
- https://blog.ostorlab.co/9-open-source-ai-pentest-tools-2026.html
- https://github.com/simon-p-j-r/LLM4Pentest
- https://github.com/samugit83/redamon
- https://github.com/topics/autonomous-penetration
- https://github.com/requie/AI-Red-Teaming-Guide
- https://www.thesecurityarchitecturesite.com/articles/semgrep-open-source
- https://konvu.com/compare/semgrep-vs-codeql
- https://safeguard.sh/resources/blog/codeql-vs-semgrep-buyer-comparison-2026
- https://github.com/semgrep/semgrep/issues/3147
- https://docs.semgrep.dev/ignoring-files-folders-code
- https://appsecsanta.com/sca-tools/open-source-sca-tools
- https://arxiv.org/html/2606.09498v1
- https://lilianweng.github.io/posts/2026-07-04-harness/
- https://github.com/lobehub/awesome-rsi
- https://futureagi.com/blog/self-improving-ai-agents-open-source-frameworks/
- https://www.turingpost.com/p/agentselfimprovement
- https://arize.com/resources/self-improving-agents/
- https://blog.codacy.com/deterministic-static-analysis-for-ai-coding-workflows-how-to-cut-token-cost-without-weakening-code-review
- https://kenhuangus.substack.com/p/token-is-all-you-need-finding-0days
- https://dev.to/deusdata/how-i-cut-my-ai-coding-agents-token-usage-by-120x-with-a-code-knowledge-graph-4a3d
