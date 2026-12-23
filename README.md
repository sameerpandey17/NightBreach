# NightBreach

**Before someone else hacks you, hack yourself — on every commit, every PR, and every night.**

[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=sameerpandey17_NightBreach&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=sameerpandey17_NightBreach)
![Node.js >=22.18](https://img.shields.io/badge/node-%3E%3D22.18-brightgreen)
![TypeScript](https://img.shields.io/badge/TypeScript-ESM-3178C6)
![Omega](https://img.shields.io/badge/Orchestrator-Future%20AGI%20Omega-7C3AED)
![Tirion](https://img.shields.io/badge/Remediation-Tirion%20CLI-0EA5E9)
![License: MIT](https://img.shields.io/badge/License-MIT-yellow)

> **Judges & Reviewers:** See **[JUDGES.md](JUDGES.md)** for a 60-second offline verification path (`37/37` tests, `81.78%` coverage), live [SonarCloud Quality Gate](https://sonarcloud.io/summary/new_code?id=sameerpandey17_NightBreach), and our primary **`6h 45m+` continuous multi-repo run** ([runs-pygoat/](runs-pygoat/) `3h 41m` with live Security Council + [runs-dvga/](runs-dvga/) `3h 04m+` zero-sleep).

NightBreach is an autonomous, crash-safe **Red-Team code-auditing and defensive-remediation crew** built with **Tirion**, orchestrated on **Future AGI Omega** (`@future-agi/omega-core`), and gated by **SonarQube Cloud** + native test suites across **Python, TypeScript/JavaScript, Go, Java, and Rust**.

Instead of dumping noisy lint warnings, NightBreach thinks like a bug-bounty hunter: it maps your architecture, skips boilerplate to save tokens, finds real exploit paths with verbatim evidence and test PoCs, verifies findings against disk to drop hallucinations, hands safe fixes to **headless Tirion** on isolated branches, and wakes you up with a clean **Morning Threat Briefing** in HTML, Markdown, SARIF, **Slack**, and **Discord**.

---

## 3 Ways to Use NightBreach

### 1. One-Shot Security Auditor (Audit Any Repo in Minutes)
Point NightBreach at any local repository (personal project, open-source fork, or `./examples/sample-target`) to get a full security posture grade, CWE/OWASP Threat Dossiers, and reproducible PoCs:

```bash
# Quick red-team audit (0 pacing delay)
npm run breach:run

# Or force a full-repository sweep from scratch
npm run breach -- night --full
```

**What you get:**
- **`runs/morning-report.html`** — Clean, minimalist single-column white executive report (zero clutter, print/PDF ready) with Posture Grade (`A–F`), filterable Findings (**What's wrong**, **How to fix**, `file:line`), code snippets, collapsible PoCs & Tirion patch diffs, Risk Summary table, and Honest Handover.
- **`runs/morning-report.md`** — Crisp executive Markdown summary.
- **`runs/nightbreach.sarif`** — Industry-standard **SARIF 2.1.0** for VS Code & GitHub Security.

---

### 2. Team & PR Review Guard (Catch Bugs Before Merge)
Developers and senior reviewers don't want to re-scan 500 unchanged files on every branch. **`breach diff`** inspects only files changed since `main` (plus uncommitted local edits) in seconds:

```bash
# Run locally before opening a Pull Request
npm run breach:diff

# Or compare against any branch / commit
npm run breach -- diff origin/main
```

In **GitHub Actions**, [.github/workflows/nightbreach-pr.yml](.github/workflows/nightbreach-pr.yml) runs automatically on every Pull Request and uploads `runs/nightbreach.sarif` to **GitHub Code Scanning** — giving reviewers inline security annotations directly on the PR diff with zero PR spam.

---

### 3. Daily Overnight Patrol (Runs While You Sleep)
Leave NightBreach running overnight (`npm run breach:night`) as an autonomous night-shift security team:

```bash
# Start or resume overnight patrol (incremental from yesterday's last commit)
npm run breach:night

# Overnight patrol + automatically open Draft PRs for verified green fixes
npm run breach -- night --open-prs
```

- **Zero wasted work across nights:** At the end of each patrol, NightBreach saves the repo's `HEAD` commit in `state/patrol-cursor.json`. Tomorrow night it diffs **`yesterday's commit → today's HEAD`**, automatically includes **1-hop affected importers**, and audits only what changed (if nothing changed, it finishes in `<1s` with `0` LLM calls).
- **Pull-the-Plug crash safety:** `state/checkpoint.json` is saved atomically after every phase, module, and fix. If your machine restarts or you hit `Ctrl+C`, running the command again resumes cleanly with **0 repeated work**.
- **Morning delivery:** Sends a rich **Slack Block Kit** card and/or **Discord Rich Embed** straight to your team channel, plus optional idempotent **Draft PRs** (capped by `MAX_PRS_PER_SHIFT`) for fixes that passed every gate.

---

## Why NightBreach? (Offline Cost Advantage, Model Scaling & Blind-Spot Delta)

Enterprise autonomous security tools (XBOW, OpenAI Codex Security, Snyk/Semgrep enterprise tiers) are priced for Fortune 500 budgets and require shipping source code to closed clouds. NightBreach is built for real engineering teams and solo builders who want **high-trust overnight security at a fraction of the cost**:

- **Offline / Local Models via Tirion + Ollama (Cost Over Speed):** Overnight shifts don't need 2-second latency — they need **near-zero cost**. Because **Tirion** and **Omega** both support offline local models (`Ollama` / `LM Studio`) alongside free cloud tiers, teams can run continuous nightly audits and sandboxed fixes at **`$0` API spend**, while our 0-token pre-scanner and smart router skip boilerplate files completely.
- **Accuracy Skyrockets with Smarter Models (Zero Code Changes):** NightBreach separates *orchestration & verification* from the underlying model. Start free on a local 7B model or `google:gemini-2.5-flash` to validate workflows, then swap one `.env` line (`PRIMARY_MODEL`) to a frontier model (e.g., Gemini 2.5 Pro, Claude, or a larger local coder model) — detection depth and exploit reasoning scale immediately while the **0-token disk grounding verifier** keeps hallucinations at zero.
- **Blind-Spot Delta vs. SonarQube (Complement, Don't Compete):** Every finding is classified as `sonar_and_agent` (corroborated), `agent_blind_spot` (logic/auth/DoS issues static analysis missed), or `sonar_only`. SonarQube Cloud remains the non-negotiable Quality Gate for every Tirion patch — NightBreach measures and closes what static rules alone miss.

---

## Everything NightBreach Does Under the Hood

```mermaid
flowchart LR
    Repo["Target Repo<br/>(Py · TS/JS · Go · Java · Rust)"] --> Intake["1. Polyglot Intake<br/>Arch & Middleware Map<br/>0-Token Secrets/SCA + SonarQube"]
    Intake --> Router["2. Smart Router<br/>Auth · Taint · Posture<br/>Red-Team Agents"]
    Router --> Verify["3. Grounding Verifier<br/>& Risk Fusion (0–100)"]
    Verify --> Fix["4. Sandboxed Tirion<br/>nightshift/fix-id<br/>Tests + Sonar Gate"]
    Fix --> Report["5. Morning Debrief<br/>HTML · MD · SARIF<br/>Slack · Discord · Draft PRs"]
```

- **Polyglot Architecture Mapping:** Detects **Python** (FastAPI, Flask, Django), **TypeScript/JS** (Express, Fastify, NestJS, Next.js), **Go** (Gin, Echo, `net/http`), **Java** (Spring Boot), and **Rust** (Actix-web, Axum), plus global auth middlewares and native test runners (`pytest`, `npm test`, `go test`, `mvn test`, `cargo test`).
- **Adversarial Security Council (`src/agents/council.ts`, `ENABLE_COUNCIL=true`):** Every surviving candidate finding goes on trial before **2 lawyers** (`council-prosecutor` + `council-defense`) and **3 independent blind Judges** (`judge-exploitability`, `judge-architecture`, `judge-skeptic`). Only `≥ 2/3 KEEP` enters the report; `DROP` verdicts log exact vote tallies in Honest Handover. On `OWASP PyGoat`, the Council filtered **`23 / 30` (`77%`)** borderline findings live.
- **Hybrid Code-Graph + BM25 Code-RAG (`src/integrations/code-rag.ts`):** Indexes symbols, CLI vs. HTTP entrypoints, cross-file callers, and security controls (`tenant_scope`/RLS, AEAD `aad=`, connect-time SSRF guards) at `0` LLM tokens during Intake — injecting verified cross-file context into every auditor prompt to eliminate chunk-isolation false positives without heavy frameworks like LangChain/LangGraph.
- **0-Token Deterministic Pre-Scanner:** Catches leaked AWS/GitHub/Google/Stripe keys, PEM private keys, DB credential URIs, AI-generated hardcoded fallback secrets (`os.getenv("SECRET", "default")`), and insecure manifest dependencies before spending a single LLM token.
- **Smart Token-Aware Routing:** Skips test fixtures and boilerplate at `0` tokens and dispatches only the specialist Red-Team agents needed per file — while never skipping high-risk API/route or config files.
- **3 Research-Backed Red-Team Specialists** (see [AGENTS.md](AGENTS.md) & [docs/RESEARCH.md](docs/RESEARCH.md)):
  - **Auth & Access Breaker (`auth-auditor`):** BOLA/IDOR (`CWE-639`), missing RBAC, JWT `alg=none` / `RS256→HS256`, Mass Assignment (`CWE-915`), TOCTOU race conditions (`CWE-362`), fail-open auth blocks.
  - **Taint & Injection Breaker (`input-auditor`):** SQL/NoSQL/OS/SSTI injection (`CWE-89`/`78`/`94`), Path Traversal (`CWE-22`), SSRF (`CWE-918`), Prototype Pollution, slopsquatting risks.
  - **Posture & Reliability Breaker (`config-auditor`):** Wildcard CORS + credentials, `DEBUG=True`, stack-trace leaks, weak crypto, missing timeouts / DoS (`CWE-400`).
- **Anti-Hallucination & Honest Handover:** Deterministic Grounding Verifier checks every finding's line numbers and `evidenceSnippet` against disk, logging rejected hallucinations and failed fixes honestly in **Honest Handover**.
- **Triple-Gated Tirion Remediation:** Supervises headless `tirion --prompt` via Omega `SubagentSupervisor` + `LocalSandbox` (`inheritEnv: false` so parent secrets never leak). Works strictly on `nightshift/fix-<id>` branches (never touches `main`), enforces patch integrity (zero deleted tests, bounded diff), and requires both native tests and SonarQube Quality Gate to pass.
- **Zero-Cost Free-Tier Resilience:** Works with local **Ollama** (`ollama:qwen2.5-coder:7b`), **Google Gemini** (`google:gemini-2.5-flash`), **Groq** (`groq:llama-3.3-70b-versatile`), and **OpenRouter**, with HTTP `429`/5xx exponential backoff, automatic `FALLBACK_MODEL` failover, and a hard `MAX_LLM_CALLS` safety cap.

---

## Quick Start

**Prerequisites:** Node.js `>= 22.18.0`, Tirion CLI, target repo's test runner (e.g. `pytest`), and one LLM provider (local Ollama or free Gemini/Groq API key).

```bash
npm install
cp .env.example .env
# Edit .env: set TARGET_REPO_PATH, PRIMARY_MODEL, and optional keys/webhooks
npm run verify
```

### Command Reference

*(You can run via `npm run breach:<cmd>` — or run `npm link` once to use `breach <cmd>` anywhere.)*

| Command | npm Script | What It Does |
|---|---|---|
| `breach run` | `npm run breach:run` | Fast one-shot Red-Team audit (0 pacing) |
| `breach diff [base]` | `npm run breach:diff` | Audit only files changed vs. `main` (PR / local check) |
| `breach night` | `npm run breach:night` | Overnight shift (incremental from last commit; `--full`, `--open-prs`) |
| `breach report` | `npm run breach:report` | Regenerate HTML/MD/SARIF & send Slack/Discord briefings |
| `breach status` | `npm run breach:status` | Inspect live shift progress from `state/checkpoint.json` |
| `breach reset` | `npm run breach:reset` | Clear saved checkpoint for a fresh shift |
| — | `npm run verify` | Clean build + TypeScript check + all 36 unit tests |
| — | `npm run test:coverage` | Run all 36 tests with TypeScript source-mapped LCOV coverage (`83%+`) |

---

## Pull-the-Plug Test (Crash Recovery)

1. Point `TARGET_REPO_PATH=./examples/sample-target` in `.env` and run `npm run breach:run`.
2. After at least one module logs in `runs/night-shift.log`, hard-kill the process (`Ctrl+C` or close the terminal).
3. Run `npm run breach:run` again.
4. Confirm `runs/night-shift.log` shows `checkpoint.resumed` and `module.skipped` — finishing remaining modules with **0 repeated work** and displaying the **Crash Recoveries** badge in `runs/morning-report.html`.

---

## Project Structure

```text
├── src/
│   ├── index.ts                 # `breach` CLI entrypoint (run, diff, night, report, status, reset)
│   ├── config.ts                # Zod-validated .env config, provider key hydration & safety caps
│   ├── llm/client.ts            # Omega LLM client (429 backoff, failover, JSON sanitizer/repair)
│   ├── state/                   # Atomic CheckpointStore, PatrolCursorStore & JSONL ShiftLogger
│   ├── integrations/            # Polyglot adapters, Code-RAG (symbol-graph + BM25), static SCA, SonarQube, GitOps, Tirion, Draft PRs
│   ├── agents/                  # 3 Red-Team auditors, CoVe Critic agent, Orchestrator router/fusion, Grounding verifier, Remediator
│   ├── workflow/nightshift.ts   # Crash-safe 5-phase Omega workflow graph
│   └── report/                  # Clean light-mode SaaS HTML/MD report, SARIF 2.1.0, Slack Block Kit & Discord Embeds
├── tests/                       # 36 unit tests across 14 suites (zero live API calls, 83%+ coverage)
├── examples/sample-target/      # Built-in vulnerable demo target + pytest suite
├── docs/                        # RESEARCH.md (peer-reviewed papers & bug-bounty research)
├── AGENTS.md                    # Full multi-agent roster, routing rules & guardrails
└── .github/workflows/           # SonarQube Cloud Quality Gate & PR SARIF review workflows
```

---

## Research Foundations & Credits

NightBreach's anti-hallucination and precision architecture directly builds on peer-reviewed research (see full synthesis in [docs/RESEARCH.md](docs/RESEARCH.md)):

- **Chain-of-Verification (CoVe)** — Dhuliawala et al., Meta AI ([arXiv:2309.11495](https://arxiv.org/abs/2309.11495)): drives our independent `critic-verifier` falsification agent (`src/agents/critic.ts`).
- **RepoAudit** — Guo, Wang, Xu, Su, Zhang, Purdue University (**ICML 2025**, [arXiv:2501.18160](https://arxiv.org/abs/2501.18160)): inspired our 0-token repository-level symbol & caller-graph Code-RAG (`src/integrations/code-rag.ts`).
- **IRIS: LLM-Assisted Static Analysis** — Li, Dutta, Naik (**ICLR 2025**): guided our neuro-symbolic fusion of SonarQube Cloud with LLM contextual triage and blind-spot tagging.
- **AI-Generated Code Security** — Perry, Srivastava, Kumar, Boneh, Stanford University (**ACM CCS 2023**, [arXiv:2211.03622](https://arxiv.org/abs/2211.03622)): shaped our Red-Team playbooks for fail-open auth, fallback secrets, and JWT confusion.
- **Self-Consistency** (Wang et al., [arXiv:2203.11171](https://arxiv.org/abs/2203.11171)) & **Self-Refine** (Madaan et al., [arXiv:2303.17651](https://arxiv.org/abs/2303.17651)): applied in multi-agent corroboration and test-feedback remediation retries.
- **Multiagent Debate** (Du et al., MIT / Google Brain, **ICML 2024**, [arXiv:2305.14325](https://arxiv.org/abs/2305.14325)) & **LLM-as-a-Judge** (Zheng et al., UC Berkeley, **NeurIPS 2023**, [arXiv:2306.05685](https://arxiv.org/abs/2306.05685)): power our Adversarial Security Council (`src/agents/council.ts` — Prosecutor + Defense + 3 independent blind Judges).

---

## AI Tools Used

- **Tirion (Primary Builder & Remediation Worker):** Primary development environment , coding and headless defensive-remediation engineer (`tirion --prompt`).
- **Future AGI Omega** (`@future-agi/omega-core`, `@future-agi/omega-sdk`, `@future-agi/omega-memory`): Multi-agent workflow orchestration & CLI subagent supervision.
- **Antigravity / Gemini:** Assisted with architecture planning, security research synthesis.
- **google colab** used for hosting primary coding and testing model qwen 32b

---

## License

MIT — see [LICENSE](LICENSE).
