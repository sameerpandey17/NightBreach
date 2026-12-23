# NightBreach Security Research Foundation (`docs/RESEARCH.md`)

NightBreach's Red-Team agent playbooks, deterministic pre-scanner, and verification gates are grounded in empirical security research on **AI-generated code vulnerabilities**, **top bug-bounty exploit classes**, and **autonomous verification pipelines**.

---

## 1. Common Vulnerabilities in AI-Generated ("Vibe-Coded") Software
- **Foundational Study — Pearce et al., *"Asleep at the Keyboard? Assessing Vulnerabilities in Coding Assistance"* (IEEE S&P):** Demonstrated that AI-assisted code frequently introduces classic CWEs (SQL injection `CWE-89`, path traversal `CWE-22`, OS command injection `CWE-78`, weak crypto `CWE-327`) while increasing developer overconfidence.
- **Slopsquatting & Package Hallucinations (Seth Larson / USENIX Security 2024–2025):** Coding LLMs hallucinate non-existent PyPI/npm package names in 5–20% of snippets, enabling adversaries to register malicious packages under those names (`CWE-829`).
- **Recurring AI Code Anti-Patterns Targeted by NightBreach:**
  1. **Hardcoded Fallback Secrets:** `os.getenv("JWT_SECRET", "super-secret-default")` or `process.env.SECRET || "dev123"` (`CWE-798` — caught deterministically at 0 tokens by `static-analyzer.ts`).
  2. **Fail-Open Exception Swallowing:** Broad `except Exception: return True / pass` around authentication or validation logic (`CWE-755`).
  3. **Over-Permissive Defaults:** `CORS allow_origins=["*"]` with `allow_credentials=True`, `DEBUG=True`, `verify=False`, and missing outbound HTTP timeouts (`CWE-16`, `CWE-942`, `CWE-400`).
  4. **Missing Ownership Checks on Generated CRUD Routes:** AI scaffolds `GET/PUT/DELETE /items/{id}` cleanly but omits `WHERE owner_id = current_user.id` (`CWE-639`).

---

## 2. High-Impact Bug Bounty & OWASP API Security Top 10 Alignment
Aligned with **HackerOne** top-rewarded vulnerabilities, **PortSwigger Web Security Academy**, and **OWASP API Security Top 10 (2023)**:

| Exploit Class | OWASP / CWE | NightBreach Agent |
|---|---|---|
| **BOLA / IDOR** | API1:2023 / `CWE-639` | `auth-auditor` (Red-Team Identity & Access Breaker) |
| **JWT & Auth Bypasses** (`alg=none`, `RS256→HS256`, weak secrets) | API2:2023 / `CWE-287`, `CWE-347` | `auth-auditor` |
| **Mass Assignment / BOPLA** (`**request.json()`, `Object.assign`) | API3:2023 / `CWE-915` | `auth-auditor` |
| **TOCTOU / Race Conditions** (double-spend, missing DB locks) | API10:2023 / `CWE-362` | `auth-auditor` |
| **SQL / OS / Template / Code Injection** | A03:2021 / `CWE-89`, `CWE-78`, `CWE-94` | `input-auditor` (Red-Team Taint & Injection Breaker) |
| **SSRF** (cloud metadata `169.254.169.254` / internal loopback) | API7:2023 / `CWE-918` | `input-auditor` |
| **Path Traversal & Prototype Pollution** | A01/A03 / `CWE-22`, `CWE-1321` | `input-auditor` |
| **Security Misconfiguration, Error Oracles & DoS** | A05:2021 / `CWE-16`, `CWE-209`, `CWE-400` | `config-auditor` (Red-Team Posture & Reliability Breaker) |

---

## 3. Autonomous Verification & False-Positive Reduction
Inspired by **Google DeepMind & Project Zero's *Big Sleep*** and the **DARPA AI Cyber Challenge (AIxCC)**:
> *"Discovery is cheap; verification is everything."*

NightBreach enforces a **4-layer verification funnel** so senior engineers trust every alert and Draft PR:
1. **0-Token Architecture & Middleware Context Map:** Prevents false positives on globally-protected routes by informing auditors of detected global auth middlewares.
2. **0-Token Deterministic Grounding Verifier (`src/agents/verifier.ts`):** Rejects hallucinated line numbers and ungrounded `evidenceSnippet` quotes into `discardedFalsePositives`.
3. **Proof-of-Vulnerability (PoV) Guided Remediation:** Every finding includes a safe, reproducible `proofOfConcept` test trigger passed to headless `tirion --prompt` to build a real regression test.
4. **Triple-Gate Remediation (`git-ops` + native test runner + SonarQube Cloud):** No branch is kept or opened as a Draft PR unless patch integrity (zero deleted tests, bounded diff), native tests (`pytest`/`npm test`/`go test`), and SonarQube's Quality Gate all pass.
5. **Hybrid Code-Graph + BM25 RAG (`src/integrations/code-rag.ts`):** Indexes symbols, CLI vs. HTTP entrypoints, cross-file callers, and security controls (`tenant_scope`/RLS, AEAD `aad=`, connect-time HostGuard) at `0` LLM tokens to prevent single-chunk context blindness.
6. **Chain-of-Verification (CoVe) Adversarial Critic (`src/agents/critic.ts`):** Cross-examines every candidate finding against surrounding disk code and cross-file Code-RAG context across 4 falsification checks (reachability, existing defenses, real exploit impact, exact attribution), rejecting false positives before they reach the report or remediation queue.
7. **PR Diff Security Regression Analysis (`GitOps.getFileDiff` + `breach diff`):** Feeds unified `git diff` hunks directly into auditor prompts so PR reviews detect removed auth checks, weakened validation, and newly introduced sinks.

---

## Peer-Reviewed Research Papers & Technical Foundations

NightBreach's anti-hallucination, cross-file RAG, and critic-verification architecture directly applies findings from the following peer-reviewed papers and security benchmarks:

| Paper / Source | Authors & Venue | Core Mechanism Applied in NightBreach |
|---|---|---|
| **Chain-of-Verification Reduces Hallucination in Large Language Models** (`arXiv:2309.11495`) | Shehzaad Dhuliawala et al. (Meta AI, 2023) | Implemented in `src/agents/critic.ts`: independent 4-question falsification pass (`critic-verifier`) cross-examining candidate findings against actual disk code before final reporting. |
| **RepoAudit: An Autonomous LLM-Agent for Repository-Level Code Auditing** (`arXiv:2501.18160`) | Jinyao Guo, Chengpeng Wang, Xiangzhe Xu, Zian Su, Xiangyu Zhang (Purdue University, **ICML 2025**) | Inspired `src/integrations/code-rag.ts`: repository-level symbol & caller-graph exploration so auditors reason across entrypoints and security helpers rather than isolated snippets. |
| **IRIS: LLM-Assisted Static Analysis for Detecting Security Vulnerabilities** | Ziyang Li, Saikat Dutta, Mayur Naik (**ICLR 2025**) | Guided our neuro-symbolic fusion in `src/agents/orchestrator.ts`: combining static analysis (SonarQube Cloud + deterministic grep/SCA) with LLM contextual triage and blind-spot tagging. |
| **Do Users Write More Insecure Code with AI Assistants?** (`arXiv:2211.03622`) | Neil Perry, Megha Srivastava, Deepak Kumar, Dan Boneh (Stanford University, **ACM CCS 2023**) | Informed our AI-code vulnerability playbooks (fail-open auth defaults, hardcoded fallback secrets, missing validation, weak JWT algorithm checks). |
| **Self-Consistency Improves Chain of Thought Reasoning in Language Models** (`arXiv:2203.11171`) | Xuezhi Wang et al. (Google Research, 2022) | Reflected in multi-auditor cross-corroboration (`corroboratedBy` fusion across independent Red-Team specialists). |
| **Self-Refine: Iterative Refinement with Self-Feedback** (`arXiv:2303.17651`) | Aman Madaan et al. (2023) | Applied in `src/agents/remediator.ts`: bounded retry loop feeding exact test/Quality-Gate failure feedback back into headless Tirion before reverting on failure. |
| **Improving Factuality and Reasoning in Language Models through Multiagent Debate** (`arXiv:2305.14325`) | Yilun Du, Shuang Li, Antonio Torralba, Joshua B. Tenenbaum, Igor Mordatch (MIT / Google Brain, **ICML 2024**) | Basis for `src/agents/council.ts`: Prosecutor vs. Defense agents argue each finding over shared evidence before any verdict. |
| **Judging LLM-as-a-Judge with MT-Bench and Chatbot Arena** (`arXiv:2306.05685`) | Lianmin Zheng et al. (UC Berkeley, **NeurIPS 2023**) | Shaped the 3 independent blind Judges in `src/agents/council.ts` (separate lenses, no shared votes, majority rule) to reduce single-judge position and verbosity bias. |
| **VulnLLM-R** (2025) & **PRGuard / ZeroFalse** (2025–2026) | Security LLM & SAST-critic literature | Reinforced attributable PR-diff diagnosis (`GitOps.getFileDiff`) and structured critic adjudication to suppress false alarms. |
| **OWASP Top 10 (2021) & OWASP API Security Top 10 (2023)** | OWASP Foundation | Canonical CWE/OWASP taxonomy for BOLA/IDOR (`CWE-639`), Missing AuthN (`CWE-306`), JWT Confusion (`CWE-347`), Injection (`CWE-89`/`78`), SSRF (`CWE-918`), and DoS (`CWE-400`). |
