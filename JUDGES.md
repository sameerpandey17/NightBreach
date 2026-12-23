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
# 1. Clean install, TypeScript compile, and 37 mocked unit tests across 15 suites
npm ci
npm run verify

# 2. Generate LCOV test coverage report (same command run by SonarQube Cloud CI)
npm run test:coverage

# 3. Inspect the 3-workflow CLI surface
npm run breach -- help
```

**Expected output:**
- `0` TypeScript errors
- **`37/37` unit tests passing** across 15 suites (`81.78%` line coverage) — including crash-recovery resume, 0-token secret pre-scanner, Hybrid Code-RAG, CoVe Critic, **Adversarial Security Council (2 lawyers + 3 blind judges)**, anti-hallucination disk verifier, Tirion sandboxed remediator, PR diff filtering, SARIF 2.1.0, and Slack/Discord report generation

---

## 3. Where Omega, Tirion & SonarQube Work Together ("Best" Tier)

| Layer | Implementation | What to Verify |
|---|---|---|
| **Omega Workflow Engine** | [src/workflow/nightshift.ts](src/workflow/nightshift.ts) | `OmegaRuntime`, `ToolRegistry`, `defineWorkflow`, `AgentWorkflowRunner` orchestrating all 5 phases (`intake → audit → triage → remediate → report`). |
| **Omega Multi-Agent LLM** | [src/llm/client.ts](src/llm/client.ts) | `runAgent` from `@future-agi/omega-core` with HTTP 429/5xx exponential backoff, `FALLBACK_MODEL` failover, and hard `MAX_LLM_CALLS` cap. |
| **Omega + Tirion Sandbox** | [src/integrations/tirion-worker.ts](src/integrations/tirion-worker.ts) | Cookbook 52 pattern: `SubagentSupervisor`, `FileSubagentSessionStore`, `LocalSandbox({ inheritEnv: false })`, `createShellSubagentProfile` launching headless `tirion --prompt`. |
| **SonarQube Cloud Gate** | [src/integrations/sonarqube.ts](src/integrations/sonarqube.ts), [src/agents/remediator.ts](src/agents/remediator.ts) | Reads open issues, security hotspots, and Quality Gate status; correlates findings into `sonar_and_agent`, `agent_blind_spot`, `sonar_only`; auto-reverts any Tirion fix branch that fails native tests or SonarQube's gate. |
| **Adversarial Security Council** | [src/agents/council.ts](src/agents/council.ts) | Courtroom-style verification (`ENABLE_COUNCIL=true`): **Prosecutor** + **Defense Attorney** + **3 independent blind Judges** (`judge-exploitability`, `judge-architecture`, `judge-skeptic`). Majority `≥ 2/3 KEEP` survives into the report; `DROP` verdicts log exact tallies in Honest Handover. |
| **Hybrid Code-Graph + BM25 RAG** | [src/integrations/code-rag.ts](src/integrations/code-rag.ts) | 0-token symbol-graph + BM25 retriever built during Intake; classifies `CLI_ONLY` vs `HTTP_EXPOSED` entrypoints and injects cross-file callers + RLS/AEAD security helpers into auditor prompts to suppress single-chunk false positives. |
| **Atomic Crash Recovery** | [src/state/checkpoint.ts](src/state/checkpoint.ts), [src/state/patrol-cursor.ts](src/state/patrol-cursor.ts) | Atomic tmp+rename writes to `state/checkpoint.json` after every phase, module, and fix attempt; incremental git commit cursor for nightly runs. |

---

## 3b. Primary Verified 6h 45m+ Unattended Shift (`runs-pygoat/` + `runs-dvga/`)

Our headline unattended run chained two real, intentionally vulnerable OWASP repositories back-to-back on **23 Dec 2026** (`08:08:03Z → 14:53:05Z+`, **`6h 45m+` continuous**) using a free Colab L4 GPU (`ollama:qwen2.5-coder:32b`, **`$0` cloud spend**):

| Target Repo | Duration | Modules | Model & Spend | Key Verification Proof |
|---|---|---:|---|---|
| **`adeyosemanputra/pygoat`** (`runs-pygoat/`) | **`3h 41m`** *(completed)* | **`118 / 118`** | `ollama:qwen2.5-coder:32b` (`$0` cloud) | **`359` LLM calls**, `1` crash recovery (`checkpoint.resumed`, 0 repeated work), **`38` merged, `4` ungrounded rejected, `5` CoVe Critic rejected, `30` Security Council trials → `7 KEEP` / `23 DROP` (77% filtered!)**, `73` final findings in [runs-pygoat/morning-report.html](runs-pygoat/morning-report.html) + Slack delivered. |
| **`dolevf/dvga`** (`runs-dvga/`) | **`3h 04m+`** *(chained)* | `24 / 44` | `qwen2.5-coder:32b` → `gemini-2.5-flash` failover | **`0` `pacing.wait` lines** anywhere in log; live automatic failover to `google:gemini-2.5-flash` when Colab connection dropped. |
| **`sameerpandey17/CaloRupee`** *(isolated E2E)* | `<7m` | Auth module | `gemini-2.5-flash` + Tirion | **2/2 real Critical/High bugs (`100%` precision)**: Fail-Open Auth (`CWE-306`) & JWT Alg Confusion (`CWE-347`). Headless Tirion fixed `backend/app/auth.py`, added `test_auth_security.py`, passed `pytest` + SonarQube, and pushed `nightshift/fix-AUTH-8B7830AF` (`e609eb4`). |

**Honest engineering notes from live runs:**
- On `pygoat`, the initial 20 minutes used `260s` pacing (`4` `pacing.wait` lines) before switching to `PACING_INTERVAL_MS=0` for pure GPU compute (`dvga` has `0` `pacing.wait` lines).
- All `15` headless `tirion.exe` attempts on `pygoat` exited fast (`~2s`, `404 model 'qwen2.5-coder:32b' not found` against local Ollama rather than the Colab tunnel) and were **cleanly reverted** with zero repo damage.
- Two live bugs caught during `dvga`/`pygoat` were fixed right after: skipping vendored JS bundles (`static/jquery/jquery.js`) in [repo-scanner.ts](src/integrations/repo-scanner.ts) and accepting `null`/normalized enum values from 32B local models in [auditors.ts](src/agents/auditors.ts).
- *(Earlier `runs/` archive holds an initial `6h 30m` pre-Code-RAG baseline on `sameerpandey17/othor-ai`, whose manual precision audit directly motivated building Code-RAG + the Security Council.)*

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
