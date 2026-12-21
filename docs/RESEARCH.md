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
