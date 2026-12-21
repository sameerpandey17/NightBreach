# NightBreach

**Before someone else hacks you, hack yourself — every night and on every PR.**

NightBreach is an autonomous, crash-safe **Red-Team code-auditing and defensive-remediation platform** built with **Tirion**, orchestrated on **Future AGI Omega** (`@future-agi/omega-core`), and gated by **SonarQube Cloud** and native test suites across **Python, TypeScript/JavaScript, Go, Java, and Rust**.

---

## Why Teams Leave NightBreach Running Every Day

- **Overnight Full-Repo Patrol (`nightbreach patrol`):** Runs unattended for 6+ hours with atomic per-module and per-fix checkpoints, surfacing **Adversarial Blind Spots** beyond static SAST rules and leaving verified green `nightshift/fix-<id>` branches (or opt-in Draft PRs) for morning review.
- **Daily PR & Branch Guard (`nightbreach guard main`):** Audits **only changed files** (`git diff main...HEAD` + local edits) in seconds — run locally before opening a PR or automatically in GitHub Actions with **SARIF 2.1.0** inline annotations in GitHub's Security Tab.
- **Smart Token-Aware Orchestration:** Maps repo architecture, frameworks, global auth middlewares, and runs a **0-token deterministic secret & SCA pre-scanner** first — then dispatches **only** the relevant Red-Team specialists per file, skipping boilerplate and test fixtures.
- **Triple-Gated Remediation:** Hands scoped findings (with CWE, OWASP, verbatim evidence, and Verification PoC) to headless **`tirion --prompt`** inside Omega's `LocalSandbox` (`inheritEnv: false`). Nothing is kept unless **patch integrity** (no deleted tests, bounded diff), **native tests**, and **SonarQube Cloud's Quality Gate** all pass.

---

## Architecture & Multi-Agent Roster

See **[AGENTS.md](AGENTS.md)** for the full agent charter and **[docs/RESEARCH.md](docs/RESEARCH.md)** for the peer-reviewed AI-code & bug-bounty research behind every playbook.

```mermaid
flowchart TD
    Target["Target Repo (Python / TS-JS / Go / Java / Rust)"] --> Intake["1. Polyglot Intake & 0-Token Pre-Scan<br/>Architecture & middleware map + grep secrets/SCA + SonarQube Cloud"]
    Intake --> State[("state/checkpoint.json<br/>Atomic write after every step, module & fix")]
    State --> Router["2. Smart Orchestrator Router<br/>Dispatches only relevant Red-Team agents per file"]
    Router --> Auth["Auth & Access Breaker<br/>BOLA/IDOR, RBAC, JWT, TOCTOU, Mass Assignment"]
    Router --> Input["Taint & Injection Breaker<br/>SQL/OS/SSTI, SSRF, Path Traversal, AI Fallback Secrets"]
    Router --> Config["Posture & Chaos Breaker<br/>CORS, Debug/Error Oracles, Weak Crypto, DoS/Timeouts"]
    Auth --> Verify["3. Grounding Verifier & Evidence Fusion<br/>0-token line/snippet verification + SonarQube correlation + Risk Score (0-100)"]
    Input --> Verify
    Config --> Verify
    Verify --> State
    Verify --> Remediate["4. Sandboxed Tirion Remediation<br/>Omega SubagentSupervisor + LocalSandbox (inheritEnv: false)<br/>nightshift/fix-id → Patch Guard → Native Tests + SonarQube Gate → Optional Draft PR"]
    Remediate --> State
    Remediate --> Report["5. Executive Debrief<br/>morning-report.html · morning-report.md · nightbreach.sarif · shift-history.json"]
```

---

## Prerequisites

- **Node.js** `>= 22.18.0`
- **Tirion CLI** (`tirion` on `PATH` or auto-detected at `%LOCALAPPDATA%\Programs\tirion\tirion.exe` on Windows)
- **Native test runner** for your target repo (`pytest`, `npm test`, `go test`, `mvn test`, or `cargo test`)
- **LLM provider:** Local **Ollama** (`ollama:qwen2.5-coder:7b` — free, zero rate limits), **Google Gemini**, **Groq**, or **OpenRouter**
- **SonarQube Cloud** (`SONAR_TOKEN` + `SONAR_PROJECT_KEY` — optional for local smoke tests, required for remote Quality Gate & CI)

---

## Quick Start

```bash
npm install
cp .env.example .env
# Set TARGET_REPO_PATH=./examples/sample-target and PRIMARY_MODEL=ollama:qwen2.5-coder:7b (or Google/Groq key)
npm run build
npm test
```

### Branded NightBreach Commands

```bash
# Fast targeted Red-Team strike (0 pacing, max 2 modules)
npm run nb:strike

# Full 6+ hour unattended overnight patrol
npm run nb:patrol

# Incremental PR / local branch diff guard (audits ONLY changed files)
npm run nb:guard
# or against any ref:
node dist/src/index.js guard origin/main

# Open idempotent Draft PRs for verified green fix branches (requires GITHUB_TOKEN)
node dist/src/index.js patrol --open-prs

# Regenerate Executive Morning Threat Briefing (HTML + MD + SARIF 2.1.0)
npm run nb:debrief

# Inspect live checkpoint progress without mutating state
npm run nb:status

# Reset checkpoint for a fresh shift
npm run nb:reset
```

*(Legacy flags `--fast-test`, `--overnight`, `--diff [ref]`, `--open-prs`, `--report-only`, `--reset` remain fully supported.)*

---

## Pull-the-Plug Test (Crash Recovery)

NightBreach persists `state/checkpoint.json` atomically (`write .tmp` → `renameSync`) after every phase, module, and fix attempt:

1. Point `TARGET_REPO_PATH=./examples/sample-target` in `.env` and run `npm run nb:strike`.
2. After at least one module completes in `runs/night-shift.log`, hard-kill the process (`Ctrl+C` or close the terminal).
3. Run `npm run nb:strike` again.
4. Confirm `runs/night-shift.log` prints `checkpoint.resumed` and `module.skipped` for completed modules, finishing the rest with **0 repeated work** and displaying the **Crash Recoveries** badge in `runs/morning-report.html`.

---

## GitHub Actions CI Integration

- **[.github/workflows/sonarqube.yml](.github/workflows/sonarqube.yml):** Runs build, unit tests, and SonarQube Cloud's default Quality Gate on every push to `main` and every PR.
- **[.github/workflows/nightbreach-pr.yml](.github/workflows/nightbreach-pr.yml):** Runs `nightbreach guard` on every PR diff and uploads `runs/nightbreach.sarif` to **GitHub Code Scanning** for inline PR annotations.

---

## AI Tools Used

- **Tirion (Primary Builder & Remediation Worker):** Primary development environment and headless defensive-remediation engineer (`tirion --prompt`).
- **Future AGI Omega** (`@future-agi/omega-core`, `@future-agi/omega-sdk`, `@future-agi/omega-memory`): Multi-agent workflow orchestration & CLI subagent supervision runtime.
- **Antigravity / Gemini:** Assisted with architecture planning, security research synthesis, TypeScript implementation, and test authoring.

---

## License

MIT — see [LICENSE](LICENSE).
