# NightBreach — Final 2m 11s Demo Script & Exact Voiceover Cue Sheet

**Master Video:** `assets/NightBreach_Demo_Final.mp4` (`1920×1080`, 30fps, **2m 11s**)  
**How to record voiceover:** Hit play on `NightBreach_Demo_Final.mp4` and read each block smoothly at a natural pace (~145–155 WPM). Every cue below is synced to the exact second of the exported video.

---

### `0:00 – 0:16` | Opening Hook & Title Cards
*(Slides: "Even Fortune 500 companies get breached every week" → "What if you hacked your own codebase while you slept..." → "NIGHTBREACH")*

> "Every single week, even massive Fortune 500 companies with full security teams are getting breached — not because they forgot to run a linter, but because static linters catch syntax while real attackers exploit logic. And as teams ship faster with AI-generated code, that gap is only getting wider.
>
> So we asked a simple question: what if you hacked your own codebase while you slept — and woke up to verified fixes every morning? That's **NightBreach**."

---

### `0:16 – 0:34` | Architecture & Repository
*(Slide: 5-Phase Polyglot Pipeline → Clip: GitHub Repo & README)*

> "NightBreach is an autonomous, crash-safe Red-Team auditing and remediation crew orchestrated on **Future AGI Omega**, powered by **Tirion** as our sandboxed remediation engineer, and gated by **SonarQube Cloud**.
>
> Instead of blindly dumping every file into an LLM, our Orchestrator maps your repo across Python, TypeScript, Go, Java, and Rust, runs a zero-token secret scanner, and routes only the relevant files to three specialized Red-Team agents: an Identity & Access Breaker, a Taint & Injection Breaker, and a Posture & Reliability Breaker."

---

### `0:34 – 0:54` | Built with Tirion · Clean CLI & 33/33 Tests
*(Clip: Tirion IDE → Clip: `breach help` & `npm test` passing 33/33)*

> "We built NightBreach inside **Tirion**, and at runtime Omega supervises Tirion headlessly inside an isolated `LocalSandbox` with zero secret inheritance.
>
> We designed the CLI around three everyday developer workflows — `breach run` for one-shot audits, `breach diff` for PR reviews, and `breach night` for daily overnight patrols — all verified by 33 passing unit tests across 12 suites."

---

### `0:54 – 1:26` | The Live "Pull-the-Plug" Crash-Recovery Test
*(Clip 7A: Start audit on watchtower → Clip 7B: 2× fast-forward → Clip 7C: Hard Kill → `breach status` → Resume at 1×)*

> "Now, an overnight agent is useless if a laptop sleeps or a process crashes at 3 AM. So let's pull the plug live on `watchtower`, a real open-source Python logging library.
>
> Our three Red-Team agents are auditing the repository in real time — and right mid-audit, we hard-kill the process. Checking `breach status` confirms the exact state — two of four modules audited — is safely saved on disk in `state/checkpoint.json`.
>
> The moment we restart NightBreach, look at the logs: `checkpoint.resumed`, `module.skipped` for both finished files, zero wasted tokens — finishing cleanly with **1 crash recovery and 0 completed modules repeated**."

---

### `1:26 – 1:41` | Zero-Hallucination Morning Dashboard & Slack Briefing
*(Clip: Watchtower Dark-Mode HTML Dashboard → Clip: Slack Block Kit Briefing)*

> "Every morning, you open one self-contained dark-mode executive dashboard. Our zero-token Anti-Hallucination Verifier checks every line number and code quote against disk — surfacing two real bugs in Watchtower (`CWE-471` and `CWE-400`) with reproducible PoC tests — and pushes a rich Slack threat briefing straight to your team channel."

---

### `1:41 – 1:56` | Everyday Team Workflow & SonarQube Quality Gate
*(Clip: `breach diff` PR Guard → Clip: Green GitHub Actions + SonarQube Cloud)*

> "And this isn't a one-shot hackathon demo: engineers run `breach diff` on pull requests to audit only changed files, and `breach night` uses an incremental git commit pointer so overnight patrols only audit what changed since yesterday — all gated by SonarQube Cloud's default Quality Gate on `main`."

---

### `1:56 – 2:11` | Safety Guardrails & Closing
*(Slide: Production Safety Guardrails → Slide: NightBreach Outro)*

> "Every fix Tirion writes lives on an isolated `nightshift/fix-*` branch — never touching `main` — and must pass native tests and SonarQube's Quality Gate or it auto-reverts cleanly.
>
> With NightBreach, security becomes an autonomous habit while you sleep. Hack yourself at night — ship with confidence in the morning. Thank you."
