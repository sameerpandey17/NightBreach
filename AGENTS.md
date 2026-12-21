# NightBreach — Multi-Agent Roster & Orchestration Charter (`AGENTS.md`)

NightBreach operates as a **coordinated, crash-safe autonomous AppSec crew** on **Omega** (`@future-agi/omega-core`) with **Tirion** (`tirion --prompt`) as the sandboxed remediation engineer and **SonarQube Cloud** as the static analysis & quality gate authority.

Every agent has an explicit mission, trigger condition, evidence contract, and token-efficiency policy.

---

## 1. Shift Lead / Orchestrator (`orchestrator`)
- **Code:** `src/workflow/nightshift.ts`, `src/agents/orchestrator.ts`
- **Mission:**
  1. **Architecture Mapping (Intake):** Scans the target repository across supported languages (`Python`, `TypeScript`, `JavaScript`, `Go`, `Java`, `Rust`), detects frameworks, HTTP routes, global authentication middlewares, import graphs, and the repository's native test runner (`pytest`, `npm test`, `go test`, `mvn test`, `cargo test`).
  2. **Smart Token-Aware Routing:** Inspects each file's architecture, routes, SonarQube baseline issues, and deterministic grep signals to dispatch **only** the relevant specialist agents — skipping test fixtures and boilerplate files (`0` LLM tokens spent).
  3. **Cross-Agent Evidence Fusion & Risk Ranking:** Merges overlapping findings across agents, tracks independent corroboration (`corroboratedBy`), correlates with SonarQube Cloud (`sonar_and_agent`, `agent_blind_spot`, `sonar_only`), filters low-confidence findings into `discardedFalsePositives`, and ranks the remediation queue by **Composite Risk Score (`0–100`)**.
- **Durability:** Persists `state/checkpoint.json` atomically after every phase, module, and fix attempt.

---

## 2. Deterministic Secret & Supply-Chain Pre-Scanner (`static-analyzer`)
- **Code:** `src/integrations/static-analyzer.ts`
- **Token Cost:** `0` tokens (runs in `<100ms` via regex/grep patterns).
- **Mission:**
  - Scans source files for leaked keys & credentials (AWS `AKIA...`, GitHub PATs, Google API keys, Stripe live keys, embedded PEM private keys, DB credential URIs, hardcoded secret literals) while filtering obvious dummy placeholders.
  - Audits dependency manifests (`requirements.txt`, `package.json`) for plaintext `http://` sources, `--trusted-host`, and unpinned wildcard (`*`/`latest`) dependencies.
  - Extracts per-file grep signals (`SIGNAL_AUTH`, `SIGNAL_INPUT_SINK`, `SIGNAL_CONFIG_POSTURE`) for the Orchestrator Router.

---

## 3. Red-Team Identity & Access Breaker (`auth-auditor`)
- **Code:** `src/agents/auditors.ts`
- **When Orchestrator Calls It:** Only on files containing HTTP routes or authentication/session/RBAC signals.
- **Attack Playbook:**
  - Horizontal IDOR / BOLA (`CWE-639` / `OWASP A01`)
  - Missing AuthN / Vertical Privilege Escalation / Mass Assignment (`CWE-306`, `CWE-862`)
  - JWT & Session Flaws (`alg=none`, unverified signature, weak secrets, timing-unsafe checks — `CWE-287`, `CWE-347`)
  - Business-logic access blind spots missed by static analyzers (accounting for detected global auth middlewares to avoid false positives).
- **Output Contract:** Must cite verbatim `evidenceSnippet`, `cweId`, `owaspCategory`, `cvssScore`, `exploitability`, `blastRadius`, and a safe `proofOfConcept` test trigger.

---

## 4. Red-Team Taint & Injection Breaker (`input-auditor`)
- **Code:** `src/agents/auditors.ts`
- **When Orchestrator Calls It:** Only on files containing dangerous sinks (SQL, subprocess/exec, eval/pickle/yaml, file I/O, outbound HTTP/SSRF, templates) or open SonarQube issues.
- **Attack Playbook:**
  - Source-to-sink taint tracking for SQL/NoSQL injection (`CWE-89`, `CWE-943`)
  - OS Command, Code, Deserialization & Template Injection (`CWE-78`, `CWE-94`, `CWE-502`)
  - Path Traversal (`CWE-22`) & SSRF (`CWE-918`)
  - Hardcoded non-placeholder credentials (`CWE-798`).

---

## 5. Red-Team Posture & Reliability Breaker (`config-auditor`)
- **Code:** `src/agents/auditors.ts`
- **When Orchestrator Calls It:** Only on files containing CORS, debug/error handling, TLS/crypto, timeout, or configuration signals.
- **Attack Playbook:**
  - Wildcard CORS + credentials, `DEBUG=True`, disabled TLS verification (`CWE-16`, `CWE-942`)
  - Stack-trace / error-oracle information leakage (`CWE-209`)
  - Weak cryptography (`md5`/`sha1` for passwords, `random` instead of `secrets` — `CWE-327`, `CWE-338`)
  - Chaos / Resource Exhaustion DoS (missing outbound timeouts, uncapped reads/pagination, ReDoS — `CWE-400`, `CWE-770`).

---

## 6. Anti-Hallucination Grounding Verifier (`verifier`)
- **Code:** `src/agents/verifier.ts`
- **Token Cost:** `0` tokens (deterministic verification).
- **Mission:** Verifies every LLM finding against actual disk source files — rejecting out-of-bounds line numbers or ungrounded `evidenceSnippet` quotes into `discardedFalsePositives` with an honest audit reason before remediation or reporting.

---

## 7. Remediation Gatekeeper & Headless Tirion Worker (`remediator` + `tirion`)
- **Code:** `src/agents/remediator.ts`, `src/integrations/tirion-worker.ts`, `src/integrations/git-ops.ts`
- **Execution Model:** Omega `SubagentSupervisor` + `LocalSandbox` (`inheritEnv: false`, secret-safe env) launching headless `tirion --prompt` with the finding's `cweId`, `evidenceSnippet`, `proofOfConcept`, and `remediationPlan`.
- **Mandatory Guardrails:**
  1. Never mutates or deletes `main`/`master`; works strictly on `nightshift/fix-<id>`.
  2. Patch-integrity check: refuses patches that delete existing test files or exceed scoped diff budgets (`>8` files or `>300` lines).
  3. Verification gate: must pass the repository's native test suite (`pytest` / `npm test` / `go test` / etc.) **and** not fail SonarQube Cloud's Quality Gate (up to `MAX_FIX_RETRIES` retries with failure feedback; otherwise cleanly reverted and honestly logged).
  4. Captures unified `git diff` into the Morning Report for rapid human PR review.

---

## 8. Executive Briefing Reporter (`reporter`)
- **Code:** `src/report/generator.ts`, `src/report/sarif.ts`
- **Outputs:**
  - `runs/morning-report.html` — Self-contained dark-mode executive dashboard (Posture Grade `A–F`, Before → After risk matrix, filterable Threat Dossiers, collapsible Tirion patch diffs, Honest Handover).
  - `runs/morning-report.md` — Concise Markdown handover summary.
  - `runs/nightbreach.sarif` — Industry-standard **SARIF 2.1.0** for GitHub Code Scanning (Security Tab) & IDE ingestion.
  - `runs/shift-history.json` — Historical shift ledger tracking security posture across nights.
  - Optional Discord/Slack webhook digest.
