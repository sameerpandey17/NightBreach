# NightBreach — Judge & Reviewer Verification Guide (`JUDGES.md`)

A 60-second offline verification path for **WeMakeDevs Night Shift** judges (Sonar, Future AGI, WeMakeDevs).

---

## 1. Live Project Links
- **Public Repository:** https://github.com/sameerpandey17/NightBreach
- **Live SonarQube Cloud Quality Gate:** https://sonarcloud.io/summary/new_code?id=sameerpandey17_NightBreach
- **Agent Roster & Contracts:** [AGENTS.md](AGENTS.md)
- **Red-Team Research Basis:** [docs/RESEARCH.md](docs/RESEARCH.md)

---

## 2. 60-Second Offline Verification (Zero API Keys Required)

```bash
# 1. Clean install, TypeScript compile, and 33 mocked unit tests across 12 suites
npm ci
npm run verify

# 2. Generate LCOV test coverage report (same command run by SonarQube Cloud CI)
npm run test:coverage

# 3. Inspect the 3-workflow CLI surface
npm run breach -- help
```

**Expected output:**
- `0` TypeScript errors
- **`33/33` unit tests passing** across 12 suites (including crash-recovery resume, 0-token secret pre-scanner, anti-hallucination disk verifier, Tirion sandboxed remediator, PR diff filtering, SARIF 2.1.0, and Slack/Discord report generation)

---

## 3. Where Omega, Tirion & SonarQube Work Together ("Best" Tier)

| Layer | Implementation | What to Verify |
|---|---|---|
| **Omega Workflow Engine** | [src/workflow/nightshift.ts](src/workflow/nightshift.ts) | `OmegaRuntime`, `ToolRegistry`, `defineWorkflow`, `AgentWorkflowRunner` orchestrating all 5 phases (`intake → audit → triage → remediate → report`). |
| **Omega Multi-Agent LLM** | [src/llm/client.ts](src/llm/client.ts) | `runAgent` from `@future-agi/omega-core` with HTTP 429/5xx exponential backoff, `FALLBACK_MODEL` failover, and hard `MAX_LLM_CALLS` cap. |
| **Omega + Tirion Sandbox** | [src/integrations/tirion-worker.ts](src/integrations/tirion-worker.ts) | Cookbook 52 pattern: `SubagentSupervisor`, `FileSubagentSessionStore`, `LocalSandbox({ inheritEnv: false })`, `createShellSubagentProfile` launching headless `tirion --prompt`. |
| **SonarQube Cloud Gate** | [src/integrations/sonarqube.ts](src/integrations/sonarqube.ts), [src/agents/remediator.ts](src/agents/remediator.ts) | Reads open issues, security hotspots, and Quality Gate status; correlates findings into `sonar_and_agent`, `agent_blind_spot`, `sonar_only`; auto-reverts any Tirion fix branch that fails native tests or SonarQube's gate. |
| **Hybrid Code-Graph + BM25 RAG** | [src/integrations/code-rag.ts](src/integrations/code-rag.ts) | 0-token symbol-graph + BM25 retriever built during Intake; classifies `CLI_ONLY` vs `HTTP_EXPOSED` entrypoints and injects cross-file callers + RLS/AEAD security helpers into auditor prompts to suppress single-chunk false positives. |
| **Atomic Crash Recovery** | [src/state/checkpoint.ts](src/state/checkpoint.ts), [src/state/patrol-cursor.ts](src/state/patrol-cursor.ts) | Atomic tmp+rename writes to `state/checkpoint.json` after every phase, module, and fix attempt; incremental git commit cursor for nightly runs. |

---

## 3b. Verified 6h 30m Overnight Evidence (`runs/night-shift.log`)

- **Run ID:** `shift-2026-12-22-7511b06f` on real OSS FastAPI + SQLAlchemy repo `sameerpandey17/othor-ai` (`814` modules, `203` routes)
- **Duration:** **`6h 30m` continuous unattended** (`2026-12-22T17:55:08Z → 2026-12-23T00:25:13Z`)
- **Model & Cost:** **`160 / 160` audits on `ollama:qwen2.5-coder:32b`** (Colab L4 GPU, **`$0` cloud API spend**, `0` failovers, `20` JSON auto-repairs, `27` boilerplate modules skipped at `0` tokens)
- **SonarQube Quality Gate:** **`PASSED`**
- **Honest Precision Audit:** Manual source review of `othor-ai` showed that single-chunk auditing without cross-file caller/RLS context misread `othor-ai`'s local Typer CLI (`@admin.command`), session-level `tenant_scope`/`system_scope` RLS, and AEAD `aad=` encryption. That finding directly drove our new **0-token Hybrid Code-Graph + BM25 RAG** layer (`src/integrations/code-rag.ts`).

---

## 4. Reproducing the Pull-the-Plug Test Live

```bash
# Point at any local repository (or ./examples/sample-target)
npm run breach:reset
npm run breach:run
# Press Ctrl+C after 1-2 modules print `module.audited`

# Verify checkpoint saved on disk
npm run breach:status

# Resume from exact last saved step (0 repeated modules)
npm run breach:run
```

**Expected log proof in `runs/night-shift.log`:**
- `checkpoint.resumed — Resumed shift ... from phase "audit"`
- `module.skipped [<file>] — Skipping already-audited module (crash-recovery resume)`
- Final summary: `Recoveries: 1 (0 completed modules repeated)`

---

## 5. Why Offline Models + Tirion Matter Here

- **Cost over speed for overnight work:** When an agent runs while you sleep, you don't care whether a scan finishes in 20 seconds or 20 minutes — you care that it doesn't burn \$50/night in API bills. **Tirion** and **Omega** let teams run **100% offline local models (`Ollama` / `LM Studio`)** at `$0` API cost, backed by NightBreach's 0-token secret pre-scanner and smart file router.
- **Accuracy scales cleanly with smarter models:** Swapping `PRIMARY_MODEL` in `.env` from a local 7B model to a stronger cloud or local reasoning model immediately elevates exploit-chain detection while keeping the exact same 0-token disk grounding verifier and triple-gated remediation pipeline.
