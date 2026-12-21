# NightBreach

**Before someone else hacks you, hack yourself — every night and on every PR.**

![Node.js >=22.18](https://img.shields.io/badge/node-%3E%3D22.18-brightgreen)
![TypeScript](https://img.shields.io/badge/TypeScript-ESM-3178C6)
![Omega](https://img.shields.io/badge/Orchestrator-Future%20AGI%20Omega-7C3AED)
![Tirion](https://img.shields.io/badge/Remediation-Tirion%20CLI-0EA5E9)
![License: MIT](https://img.shields.io/badge/License-MIT-yellow)

NightBreach is an autonomous, crash-safe **Red-Team auditing and defensive-remediation crew** built with **Tirion**, orchestrated on **Future AGI Omega** (`@future-agi/omega-core`), and gated by **SonarQube Cloud** + native test suites across **Python, TypeScript/JavaScript, Go, Java, and Rust**.

---

## Core Capabilities

- **Smart Token-Aware Routing:** Maps repository architecture, frameworks, global auth middlewares, and runs a **0-token deterministic secret & SCA pre-scanner** first — then dispatches only the relevant Red-Team specialists per file (saving 40–65% of tokens).
- **Research-Backed Red-Team Crew:** Three specialized agents ([AGENTS.md](AGENTS.md), [docs/RESEARCH.md](docs/RESEARCH.md)) hunt for BOLA/IDOR, JWT bypasses, TOCTOU race conditions, mass assignment, SQL/OS/SSTI injection, SSRF, AI-generated fallback secrets, and chaos/DoS misconfigurations.
- **Triple-Gated Remediation:** Hands scoped findings (with CWE, OWASP, verbatim evidence, and Verification PoC) to headless **`tirion --prompt`** inside Omega's `LocalSandbox` (`inheritEnv: false`). Never touches `main` — keeps a `nightshift/fix-<id>` branch only if **patch integrity** (zero deleted tests, bounded diff), **native tests**, and **SonarQube Cloud's Quality Gate** all pass.
- **Everyday Developer & CI Workflow:** Audit only changed files (`nightbreach guard main`), upload **SARIF 2.1.0** (`runs/nightbreach.sarif`) to GitHub Code Scanning, or open idempotent **Draft PRs** (`--open-prs`) for verified green fix branches.
- **Pull-the-Plug Crash Safety:** Atomic disk checkpoints (`state/checkpoint.json`) after every phase, module, and fix — hard kills resume with **0 repeated work**.

---

## Architecture

```mermaid
flowchart LR
    Repo["Target Repo<br/>(Py / TS-JS / Go / Java / Rust)"] --> Intake["1. Polyglot Intake<br/>Arch map + 0-token Secrets/SCA<br/>+ SonarQube Cloud"]
    Intake --> Router["2. Smart Router<br/>Auth · Taint · Posture<br/>Red-Team Agents"]
    Router --> Triage["3. Grounding Verifier<br/>& Risk Fusion (0–100)"]
    Triage --> Fix["4. Sandboxed Tirion<br/>nightshift/fix-id<br/>Tests + Sonar Gate"]
    Fix --> Report["5. Executive Debrief<br/>HTML · MD · SARIF<br/>Draft PRs · Webhook"]
```

---

## Quick Start

**Prerequisites:** Node.js `>= 22.18.0`, Tirion CLI, target repo test runner (`pytest` / `npm test` / `go test`), and one LLM provider (**Ollama** local `qwen2.5-coder:7b`, Google Gemini, Groq, or OpenRouter).

```bash
npm install
cp .env.example .env
# Edit .env: set TARGET_REPO_PATH=./examples/sample-target and PRIMARY_MODEL=ollama:qwen2.5-coder:7b
npm run verify
```

### Commands

| Command | Script | Purpose |
|---|---|---|
| `nightbreach strike` | `npm run nb:strike` | Fast Red-Team smoke test (0 pacing, max 2 modules) |
| `nightbreach patrol` | `npm run nb:patrol` | Overnight shift (incremental from last commit; `--full` / `--open-prs`) |
| `nightbreach guard [ref]` | `npm run nb:guard` | Incremental PR/branch diff audit (changed files only) |
| `nightbreach debrief` | `npm run nb:debrief` | Regenerate HTML, Markdown, and SARIF 2.1.0 reports |
| `nightbreach status` | `npm run nb:status` | Inspect live shift progress from `state/checkpoint.json` |
| `nightbreach reset` | `npm run nb:reset` | Clear saved checkpoint to start a fresh shift |

---

## Pull-the-Plug Test (Crash Recovery)

1. Run `npm run nb:strike` against `./examples/sample-target`.
2. After at least one module logs in `runs/night-shift.log`, hard-kill the process (`Ctrl+C` or close the terminal).
3. Run `npm run nb:strike` again.
4. Confirm `runs/night-shift.log` prints `checkpoint.resumed` and `module.skipped` — finishing remaining modules with **0 repeated work** and showing the **Crash Recoveries** badge in `runs/morning-report.html`.

---

## Project Structure

```text
├── src/
│   ├── index.ts                 # Branded CLI entrypoint (patrol, strike, guard, debrief, status)
│   ├── config.ts                # Zod-validated environment configuration & safety caps
│   ├── llm/client.ts            # Omega LLM client (429 backoff, failover, JSON sanitizer/repair)
│   ├── state/                   # Atomic CheckpointStore & structured JSONL ShiftLogger
│   ├── integrations/            # Polyglot adapters, repo scanner, static secret/SCA, SonarQube, GitOps, Tirion, Draft PRs
│   ├── agents/                  # 3 Red-Team auditors, Orchestrator router/fusion, Grounding verifier, Remediator
│   ├── workflow/nightshift.ts   # Crash-safe 5-phase Omega workflow graph
│   └── report/                  # Executive HTML/MD dashboard, SARIF 2.1.0 exporter, shift history
├── tests/                       # 29 unit tests across 11 suites (zero live API calls)
├── examples/sample-target/      # Built-in vulnerable mini-app + pytest suite for instant demos
├── docs/                        # RESEARCH.md (bug bounty & AI-code papers) and PLAN.md
├── AGENTS.md                    # Complete multi-agent roster, trigger rules & guardrails
└── .github/workflows/           # SonarQube Cloud Quality Gate & PR SARIF review workflows
```

---

## AI Tools Used

- **Tirion (Primary Builder & Remediation Worker):** Primary builder and headless defensive-remediation engineer (`tirion --prompt`).
- **Future AGI Omega** (`@future-agi/omega-core`, `@future-agi/omega-sdk`, `@future-agi/omega-memory`): Multi-agent workflow orchestration & CLI subagent supervision.
- **Antigravity / Gemini:** Assisted with architecture planning, security research synthesis, TypeScript implementation, and testing.

---

## License

MIT — see [LICENSE](LICENSE).
