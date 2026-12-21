# NightBreach — Architecture & Implementation Plan

## Goal Description
Build **NightBreach** (Node.js 22+ / TypeScript / ESM), an overnight multi-agent **adversarial code-auditing and defensive-remediation crew** built with **Tirion**, orchestrated on **Omega**, and gated by **SonarQube Cloud** for Python repositories (FastAPI / Django / Flask / scripts).

While you sleep (6+ hours unattended), NightBreach:
1. Maps a target Python repository and pulls open **SonarQube Cloud** issues & security hotspots.
2. Runs **3 specialized adversarial auditors** module-by-module to uncover auth/access flaws, injection/data-flow vulnerabilities, and config/reliability edge cases (explicitly surfacing *blind spots* beyond static rules).
3. Triages, deduplicates, ranks severity (`Critical` / `High` / `Medium` / `Low`), and discards low-confidence false positives honestly.
4. Hands safe, scoped findings to **`tirion --prompt`** (supervised via Omega's `SubagentSupervisor` + `LocalSandbox`) on isolated git branches to write a minimal **defensive fix + `pytest` regression test**, gated by `pytest` and **SonarQube Cloud** before marking any branch ready.
5. Saves disk checkpoints after every superstep and module so a **pull-the-plug crash (`SIGKILL`/Ctrl+C)** resumes cleanly with **zero repeated work**.
6. Generates an honest, high-impact **Morning Threat Briefing** (`runs/morning-report.html` + `runs/morning-report.md` + optional Discord/Slack webhook).

> [!IMPORTANT]
> **Hackathon Timing & Rule Reminders**
> - **Deadline:** Wednesday, **Dec 23, 2026 at 11:59 PM IST** (~59.5 hours remaining).
> - **Target schedule:** Build today (Dec 21) → Run **6+ hour unattended shift tonight** (Dec 21→22) → Polish, backup run if needed, record ≤3-min demo video & submit (Dec 22–23).
> - **Primary builder:** Open your new repo folder in **Tirion Desktop** and build the project there (Rule 03). List any helper AI tools used (including planning here) in your `README.md`.
> - **Never install `@omega/*`:** The monorepo uses `@omega/core`, but the published npm packages are **`@future-agi/omega-core`**, **`@future-agi/omega-sdk`**, and **`@future-agi/omega-memory`** (all verified at **`v1.9.0`**).

---

## System Architecture

```mermaid
flowchart TD
    Target["Target Python Repo (TARGET_REPO_PATH)"] --> Intake["Step 1: Orchestrator / Shift Lead<br/>Repo map + route index + SonarQube Cloud API"]
    SQ["SonarQube Cloud API<br/>(Issues & Security Hotspots)"] --> Intake
    Intake --> Queue[("state/checkpoint.json<br/>Atomic write after every superstep & module")]

    Queue --> Auth["Step 2A: Auth & Access Auditor<br/>(RBAC, IDOR, JWT/sessions, unprotected routes)"]
    Queue --> Input["Step 2B: Input & Data-Flow Auditor<br/>(SQL/cmd/path injection, eval/pickle, secrets)"]
    Queue --> Config["Step 2C: Config & Chaos Auditor<br/>(CORS, debug flags, error leaks, timeouts)"]

    Auth --> Triage["Step 3: Triage & Deduplication<br/>Severity rank + confidence gate + false-positive log"]
    Input --> Triage
    Config --> Triage
    Triage --> Queue

    Triage -->|"Safe, bounded finding"| Fixer["Step 4: Remediation & Gatekeeper<br/>Omega SubagentSupervisor (Recipe 52)"]
    Triage -->|"High-risk / architectural"| Report
    Fixer -->|"git branch nightshift/fix-id"| Tirion["Headless Tirion CLI Worker<br/>tirion -C repo --prompt --timeout 300<br/>--permission-mode allow-and-record"]
    Tirion --> Gate["Verify: pytest + SonarQube check<br/>(Max 2 retries; else revert & log honest failure)"]
    Gate --> Queue
    Gate --> Report["Step 5: Morning Report Generator<br/>runs/morning-report.html + .md + optional webhook"]

    Log[("runs/night-shift.log<br/>Append-only JSONL with timestamps")]
    Intake -.-> Log
    Auth -.-> Log
    Input -.-> Log
    Config -.-> Log
    Fixer -.-> Log
    Gate -.-> Log
    Report -.-> Log
```

### Verified Omega `v1.9.0` Primitives to Use
- **Crash-safe workflow (Cookbook 39):** `AgentWorkflowRunner`, `OmegaRuntime`, `ProviderRegistry`, `ToolRegistry`, `agentStep`, `defineWorkflow`, `inputStep`, `outputStep`, `tool`, `toolStep` from `@future-agi/omega-core`
- **CLI subagent supervision (Cookbook 52):** `CommandSubagentRunner`, `FileSubagentSessionStore`, `InMemoryTraceSink`, `LocalSandbox`, `SubagentSupervisor`, `createShellSubagentProfile` from `@future-agi/omega-core`
- **Scheduled overnight loop (Cookbook 41):** Configurable pacing window + `--once` / `--overnight` mode so you can run both fast demo tests and the full 6+ hour shift cleanly.

### Verified Tirion `v0.5.0.983` Headless CLI Flags
- `tirion -C <target-repo> --prompt "<instruction>" --timeout 300 --result-file <path> --format jsonl --output-last-message <path> --ephemeral`
- Unattended permission policy: `allow-and-record` (auto-allows ordinary workspace edits/tests, records every decision, and blocks unexpected network access without hanging overnight!).
- Bonus metric hook: optionally run `tirion savings` at shift end to include real token savings in the Morning Report.

---

## User Review Required

> [!IMPORTANT]
> **Approve these 3 decisions before building in Tirion:**
> 1. **Target Python Repo (`TARGET_REPO_PATH`):** Point it at **one** personal Python repo first (no employer code, per Rule 08). Once the full loop works end-to-end, pointing it at a forked open-source Python repo is just changing `TARGET_REPO_PATH` in `.env`.
> 2. **6-Hour Free-Tier Pacing:** To avoid hitting Gemini Free Tier / Groq rate limits overnight, NightBreach processes **1 module per pacing interval** (configurable via `PACING_INTERVAL_MS`, default e.g. `480000` = 8 min during `--overnight`, `0` during `--fast-test`). Multiple passes (*Pass 1: Audit → Pass 2: Cross-file flow → Pass 3: SonarQube correlation → Pass 4: Tirion fixes → Pass 5: Report*) naturally span **6.5+ hours** of real work with exponential backoff on HTTP `429`.
> 3. **Safe Git Guardrails:** The Remediation Agent **never commits directly to `main`** — it creates `nightshift/fix-<id>` branches in `TARGET_REPO_PATH` and leaves clean commits (or reverts cleanly after 2 failed retries).

## Open Questions

> [!WARNING]
> Let me know if you want to customize any of these before pasting the Master Prompt into Tirion:
> - **Repo name:** `nightbreach` (default) or another name?
> - **Notification channel for Morning Report:** HTML + Markdown files only, or also add a **Discord / Slack webhook** URL in `.env`?
> - **Backup LLM fallback:** Just your current free model for now, or wire optional `FALLBACK_MODEL` (e.g., `groq:llama-3.3-70b-versatile`) from the start?

---

## Proposed File Structure

All project files go in your new public GitHub repo (e.g., `C:\Users\samee\...\nightbreach`):

### Root & Config
#### [NEW] `package.json`, `tsconfig.json`, `.gitignore`, `.env.example`, `LICENSE` (MIT)
- Node.js `>=22.18` ESM TypeScript project.
- Dependencies: `@future-agi/omega-core`, `@future-agi/omega-sdk`, `@future-agi/omega-memory` (`^1.9.0`), `zod` (schema validation for model JSON outputs).
- Scripts: `build`, `start`, `start:overnight`, `test` (Node built-in test runner or Vitest), `lint`.
- `.gitignore`: excludes `.env`, `node_modules/`, `dist/`, `state/*.tmp`. *(Do NOT gitignore `runs/` if you want to commit your 6-hour log & sample report for judging!)*

#### [NEW] `.github/workflows/sonarqube.yml` & `sonar-project.properties`
- Runs **SonarQube Cloud** analysis on every push to `main` and every PR using `SONAR_TOKEN`.
- Uses SonarQube Cloud's default Quality Gate (never modified or weakened).

---

### Core State, Logging & LLM Guardrails
#### [NEW] `src/config.ts`
- Loads & validates `.env` (`TARGET_REPO_PATH`, `PRIMARY_MODEL`, `FALLBACK_MODEL`, `PACING_INTERVAL_MS`, `MAX_LLM_CALLS`, `SONAR_HOST_URL`, `SONAR_TOKEN`, `SONAR_PROJECT_KEY`, `TIRION_BIN`, `TIRION_TIMEOUT_SEC`, `DISCORD_WEBHOOK_URL`).
- Enforces a **hard `MAX_LLM_CALLS` safety ceiling** so a loop can never burn quota overnight.

#### [NEW] `src/state/checkpoint.ts`
- Atomic disk persistence (`write to .tmp` → `renameSync` to `state/checkpoint.json`) adapted from Omega Cookbook 39.
- Stores: `runId`, `startedAt`, `phase`, `completedModules[]`, `pendingModules[]`, `findings[]`, `fixResults[]`, `discardedFalsePositives[]`, `crashRecoveries[]`, `llmCallsUsed`.

#### [NEW] `src/state/logger.ts`
- Append-only structured JSONL logger writing to `runs/night-shift.log` (timestamp ISO, `runId`, `agent`, `event`, `module`, `detail`).
- Explicitly logs `process.started`, `checkpoint.resumed`, `module.skipped`, `rate_limit.backoff`, `tirion.invoked`, `gate.passed`, `gate.failed`, `fix.reverted`.

#### [NEW] `src/llm/client.ts`
- Thin wrapper calling the configured Omega model (`PRIMARY_MODEL`) with:
  - Exponential backoff + jitter on HTTP `429` / transient `5xx`.
  - Optional automatic failover to `FALLBACK_MODEL`.
  - Strict JSON schema validation with 1 repair attempt so free-tier models never crash the run on malformed JSON.

---

### Integrations
#### [NEW] `src/integrations/repo-scanner.ts`
- Walks `TARGET_REPO_PATH` safely (ignoring `.venv`, `__pycache__`, `.git`, `node_modules`).
- Discovers Python files, detects FastAPI/Flask/Django routes & auth decorators using lightweight regex/line heuristics, and builds bounded code chunks sized to stay well inside free-tier context limits.

#### [NEW] `src/integrations/sonarqube.ts`
- Fetches open issues and security hotspots from SonarQube Cloud REST API (gracefully degrades to local-only mode with a logged warning if `SONAR_TOKEN` / `SONAR_PROJECT_KEY` is unset).
- Can query Quality Gate status after a fix branch runs.

#### [NEW] `src/integrations/tirion-worker.ts`
- Uses Omega Cookbook 52 (`CommandSubagentRunner`, `FileSubagentSessionStore`, `LocalSandbox`, `SubagentSupervisor`, `createShellSubagentProfile`) to launch `tirion` headlessly inside `TARGET_REPO_PATH` with `inheritEnv: false` + explicit allowlisted env vars.
- Uses `--timeout`, `--result-file`, `--ephemeral`, and `--output-last-message`.

#### [NEW] `src/integrations/git-ops.ts`
- Safe branch management inside `TARGET_REPO_PATH`: creates `nightshift/fix-<id>` branches, verifies clean working tree before switching, runs `pytest`, and reverts/cleans up on failed retries. **Never pushes or merges to `main`.**

---

### The 5-Agent Crew & Workflow
#### [NEW] `src/agents/auditors.ts`
- Structured prompts & Zod output schemas for:
  1. **Auth & Access Auditor** (`auth-auditor`)
  2. **Input & Data-Flow Auditor** (`input-auditor`)
  3. **Config & Chaos Auditor** (`config-auditor`)
- Every finding includes: `id`, `sourceAgent`, `file`, `lineStart`, `lineEnd`, `category`, `severity`, `confidence` (0–100), `attackScenario`, `suggestedFix`, `autoFixable` (boolean), `sonarIssueKey` (optional).

#### [NEW] `src/agents/orchestrator.ts`
- Deduplicates overlapping findings across the 3 auditors, correlates with SonarQube issues, tags each as `sonar_and_agent` vs `agent_blind_spot` vs `sonar_only`, discards findings below confidence threshold (recording *why* in `discardedFalsePositives[]`), and ranks the remediation queue.

#### [NEW] `src/agents/remediator.ts`
- Picks top `autoFixable` findings, creates branch `nightshift/fix-<id>`, invokes `tirion-worker` to apply a minimal defensive fix + `pytest` regression test, runs `pytest` + SonarQube check (max 2 retries), keeps green branches, reverts failed ones with honest reason.

#### [NEW] `src/workflow/nightshift.ts`
- Wires the 5 phases using Omega's `defineWorkflow` + `AgentWorkflowRunner` (Cookbook 39) with `SIGINT`/`SIGTERM` graceful flush + full atomic checkpointing after every module so even a hard `SIGKILL` / closed terminal loses **zero** completed work.

---

### Morning Report Generator
#### [NEW] `src/report/generator.ts`
- Produces:
  - **`runs/morning-report.html`**: Self-contained, clean dark-mode dashboard (no external CDN needed) featuring:
    - Shift duration, crash-recovery badge (`Recovered X time(s) — 0 repeated work`), SonarQube Gate status
    - Before vs. After risk counts (`Critical` / `High` / `Medium` / `Low`)
    - **SonarQube vs. Adversarial Blind-Spot** breakdown
    - Interactive filterable finding cards (attack scenario, exact `file:line`, suggested fix, branch status)
    - **Honest "Failed Fixes & Discarded False Positives"** section
  - **`runs/morning-report.md`**: Crisp executive handover summary.
  - Optional **Discord/Slack webhook** post if configured in `.env`.

#### [NEW] `src/index.ts` & `src/demo-crash.ts`
- CLI entrypoint supporting: `--fast-test` (no pacing delay, max 2 modules for rapid testing), `--overnight` (6+ hour paced run), `--report-only`, and `--reset`.

---

### Tests & Documentation
#### [NEW] `tests/*.test.ts`
- Unit tests for: atomic checkpoint resume (proving completed modules are skipped), deduplication & confidence filtering, repo scanner ignoring `.venv`/`.git`, logger JSONL formatting, and morning report HTML/MD generation (zero live API calls required in tests so CI + SonarQube stay fast and free!).

#### [NEW] `README.md`
- Clear overview, architecture diagram, setup steps, `.env` guide, **Pull-the-Plug test command**, list of AI tools used (Tirion as primary builder + planning assistance), sample Morning Report screenshot/preview, and license.

---

## Copy-Paste Master Prompt for Tirion Desktop

Because **Tirion must be your primary builder**, open your new empty repo folder in **Tirion Desktop** and work through **these 5 small turns** (works much better on free-tier models than one giant prompt!):

### Turn 1 — Scaffold, Config, Checkpoint & Logger
```text
Create a new Node.js 22+ TypeScript (ESM) project called "nightbreach" — an overnight multi-agent adversarial code-auditing and defensive-remediation crew for Python repositories.

Install dependencies:
- @future-agi/omega-core
- @future-agi/omega-sdk
- @future-agi/omega-memory
- zod
(CRITICAL: NEVER install anything from the @omega scope — only @future-agi/omega-* packages.)

Plan briefly, then build ONLY Milestone 1 right now:
1. package.json (ESM, Node >=22.18, scripts: build, start, start:overnight, start:fast, test), tsconfig.json, .gitignore (exclude .env, node_modules, dist, state/*.tmp — keep runs/), MIT LICENSE, and .env.example (TARGET_REPO_PATH, PRIMARY_MODEL, FALLBACK_MODEL, PACING_INTERVAL_MS, MAX_LLM_CALLS, SONAR_HOST_URL, SONAR_TOKEN, SONAR_PROJECT_KEY, TIRION_BIN, TIRION_TIMEOUT_SEC, DISCORD_WEBHOOK_URL).
2. src/config.ts — loads and validates env config with Zod and includes safe defaults (hard MAX_LLM_CALLS cap).
3. src/state/checkpoint.ts — atomic checkpoint store (write .tmp then renameSync to state/checkpoint.json) tracking runId, startedAt, phase, completedModules, pendingModules, findings, fixResults, discardedFalsePositives, crashRecoveries, and llmCallsUsed.
4. src/state/logger.ts — append-only structured JSONL logger writing timestamped events to runs/night-shift.log.
5. Unit tests in tests/state.test.ts verifying atomic save/load, crash recovery resume, and JSONL logging.
Run `npm run build` and `npm test` to confirm everything passes cleanly.
```

### Turn 2 — Repo Scanner, SonarQube Client & LLM Wrapper
```text
Now build Milestone 2:
1. src/llm/client.ts — wrapper for calling PRIMARY_MODEL via Omega with exponential backoff on HTTP 429/5xx, optional failover to FALLBACK_MODEL, hard MAX_LLM_CALLS enforcement, and Zod JSON validation with 1 repair retry.
2. src/integrations/repo-scanner.ts — safely walks TARGET_REPO_PATH (ignoring .git, .venv, venv, __pycache__, node_modules), discovers Python files and FastAPI/Flask/Django routes using lightweight heuristics, and chunks files cleanly for LLM token limits.
3. src/integrations/sonarqube.ts — fetches open issues and security hotspots + quality gate status from SonarQube Cloud REST API (gracefully returns empty results with a logged warning if SONAR_TOKEN/SONAR_PROJECT_KEY are unset).
4. Unit tests in tests/scanner.test.ts and tests/llm.test.ts using mocked data (no live API calls).
Run `npm run build` and `npm test`.
```

### Turn 3 — 3 Adversarial Auditors + Orchestrator + Crash-Safe Omega Workflow
```text
Now build Milestone 3, referencing github.com/future-agi/omega examples/cookbook/39-crash-safe-workflow (using @future-agi/omega-core imports: defineWorkflow, AgentWorkflowRunner, tool, toolStep, inputStep, outputStep):
1. src/agents/auditors.ts — structured prompts + Zod schemas for 3 adversarial subagents:
   - auth-auditor (missing auth/RBAC, IDOR, JWT/session flaws, unprotected routes)
   - input-auditor (SQL/shell/path injection, unsafe eval/pickle, validation gaps, hardcoded secrets)
   - config-auditor (CORS, debug flags, error leaks, missing timeouts, unsafe defaults)
   Each finding includes: id, sourceAgent, file, lineStart, lineEnd, category, severity (Critical/High/Medium/Low), confidence (0-100), attackScenario, suggestedFix, autoFixable (boolean), optional sonarIssueKey.
2. src/agents/orchestrator.ts — deduplicates findings, correlates with SonarQube issues (tagging sonar_and_agent vs agent_blind_spot vs sonar_only), drops findings with confidence < 50 into discardedFalsePositives (honestly recording why), and ranks the remediation queue.
3. src/workflow/nightshift.ts — wires Intake -> Audited Modules (checkpointed after EVERY module!) -> Triage -> Report placeholder, with configurable PACING_INTERVAL_MS for 6+ hour unattended runs and clean resume from state/checkpoint.json so killed processes skip completed modules without repeating work.
4. src/index.ts — CLI supporting --fast-test, --overnight, --report-only, and --reset.
5. Unit tests in tests/orchestrator.test.ts verifying dedup, blind-spot tagging, false-positive filtering, and resume-skips-completed logic.
Run `npm run build` and `npm test`.
```

### Turn 4 — Tirion Headless Remediation Worker & Gatekeeper
```text
Now build Milestone 4, referencing github.com/future-agi/omega examples/cookbook/52-supervise-cli-subagents (CommandSubagentRunner, FileSubagentSessionStore, LocalSandbox, SubagentSupervisor, createShellSubagentProfile from @future-agi/omega-core):
1. src/integrations/git-ops.ts — safe git operations inside TARGET_REPO_PATH: creates isolated branch nightshift/fix-<id>, never touches main, runs pytest, and cleanly reverts/restores on failure.
2. src/integrations/tirion-worker.ts — runs the `tirion` CLI headlessly via Omega's SubagentSupervisor with `-C <TARGET_REPO_PATH> --prompt <fix-prompt> --timeout <TIRION_TIMEOUT_SEC> --format jsonl --ephemeral --output-last-message <file> --result-file <file>`. Never leak parent secrets (inheritEnv: false, explicit allowlist).
3. src/agents/remediator.ts — for top autoFixable findings: creates branch -> calls tirion-worker to write a minimal defensive fix + pytest regression test -> runs pytest + SonarQube check -> max 2 retries -> keeps green branches or reverts cleanly and logs honest failure reason. Checkpoint after each fix attempt so crash recovery skips completed fixes.
4. Integrate Remediator into src/workflow/nightshift.ts before the Morning Report step.
5. Add mocked unit tests in tests/remediator.test.ts (no real git mutation of external repos or live API calls).
Run `npm run build` and `npm test`.
```

### Turn 5 — Morning Report Generator, SonarQube CI & README
```text
Now build Milestone 5:
1. src/report/generator.ts — generates:
   - runs/morning-report.html: self-contained, sharp dark-mode HTML dashboard (zero external CDN) with shift duration, crash-recovery badge, SonarQube Quality Gate status, before/after risk counts, SonarQube vs. Adversarial Blind-Spot split, finding cards (severity, file:line, attack scenario, suggested fix, branch status), and an honest "Failed Fixes & Discarded False Positives" section.
   - runs/morning-report.md: concise markdown handover digest.
   - Optional Discord/Slack webhook summary sender when DISCORD_WEBHOOK_URL is set.
2. Wire Morning Report into the end of src/workflow/nightshift.ts and `--report-only` flag.
3. Add .github/workflows/sonarqube.yml and sonar-project.properties for SonarQube Cloud default Quality Gate on main.
4. Write a clean, thorough README.md covering: what NightBreach does, architecture, prerequisites (Node 22+, Tirion, Python/pytest, SonarQube Cloud), setup, how to run the pull-the-plug test, how to run the 6-hour overnight shift, and an "AI Tools Used" section (Tirion as primary builder).
5. Add tests/report.test.ts, then run `npm run build` and `npm test`.
```

---

## Verification Plan

### Automated Tests
After Milestone 5 in Tirion, run:
```bash
npm run build && npm test
```
Verify:
- Zero TypeScript errors.
- All unit tests pass without needing live API keys.
- `sonar-project.properties` and `.github/workflows/sonarqube.yml` pass SonarQube Cloud's **default Quality Gate on `main`**.

### Manual Verification (Required Hackathon Checks)
1. **Smoke test (`--fast-test`):** Run against your Python repo with 2 modules → verify `state/checkpoint.json`, `runs/night-shift.log`, `runs/morning-report.html`, and a clean `nightshift/fix-*` branch (or honest failure log) are created.
2. **Pull-the-Plug Test (record this for your ≤3-min demo video!):**
   - Start `npm run start:fast` (or `npm start`).
   - Wait until 1–2 modules complete in `runs/night-shift.log`.
   - Hard-kill it (`Ctrl+C` or close the terminal window).
   - Start it again → confirm `runs/night-shift.log` prints `checkpoint.resumed` and `module.skipped` for completed modules, finishing the rest without redoing work.
3. **6-Hour Unattended Overnight Run (tonight, Dec 21→22):**
   - Set `PACING_INTERVAL_MS` so the full shift spans **≥6.5 hours**.
   - Launch `npm run start:overnight` and **do not touch it** for at least 6 consecutive hours.
   - In the morning, inspect `runs/night-shift.log` timestamps + open `runs/morning-report.html`.
4. **Demo Video (≤3 min):**
   - **0:00–0:25:** The problem (overnight security & tech-debt blind spots) + NightBreach architecture.
   - **0:25–0:55:** Clip of **Tirion Desktop** building NightBreach + SonarQube Cloud Quality Gate green on `main`.
   - **0:55–1:45:** Agents running on **Omega** + live **Pull-the-Plug test** (kill mid-job → restart → resumes cleanly).
   - **1:45–2:30:** Opening **`runs/morning-report.html`** + showing a real `tirion --prompt` defensive fix branch & honest skipped/failed section.
   - **2:30–3:00:** Timestamped 6+ hour `runs/night-shift.log` proof + wrap-up.
