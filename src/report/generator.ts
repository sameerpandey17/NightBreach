import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { Checkpoint, Finding, FixResult, Severity } from "../state/checkpoint.js";
import type { AppConfig } from "../config.js";
import type { ShiftLogger } from "../state/logger.js";
import { buildSarifReport } from "./sarif.js";

function escapeHtml(input: string): string {
  return input
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function countBySeverity(findings: readonly Finding[]): Record<Severity, number> {
  const counts: Record<Severity, number> = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  for (const f of findings) {
    counts[f.severity] += 1;
  }
  return counts;
}

export function computePostureScore(counts: Record<Severity, number>): {
  score: number;
  grade: "A" | "B" | "C" | "D" | "F";
} {
  const penalty =
    counts.Critical * 25 + counts.High * 12 + counts.Medium * 5 + counts.Low * 2;
  const score = Math.max(0, Math.min(100, 100 - penalty));
  const grade =
    score >= 90 ? "A" : score >= 78 ? "B" : score >= 62 ? "C" : score >= 45 ? "D" : "F";
  return { score, grade };
}

function formatDuration(startIso: string, endIso: string): string {
  const ms = Math.max(0, Date.parse(endIso) - Date.parse(startIso));
  const totalMin = Math.floor(ms / 60_000);
  const hours = Math.floor(totalMin / 60);
  const mins = totalMin % 60;
  const secs = Math.floor((ms % 60_000) / 1000);
  if (hours > 0) return `${hours}h ${mins}m`;
  if (mins > 0) return `${mins}m ${secs}s`;
  return `${secs}s`;
}

export interface GeneratedReport {
  htmlPath: string;
  mdPath: string;
  sarifPath: string;
  historyPath: string;
  markdown: string;
}

export function buildMorningMarkdown(checkpoint: Checkpoint): string {
  const fixById = new Map<string, FixResult>(checkpoint.fixResults.map((r) => [r.findingId, r]));
  const passedIds = new Set(
    checkpoint.fixResults.filter((r) => r.status === "passed").map((r) => r.findingId),
  );
  const beforeSev = countBySeverity(checkpoint.findings);
  const remainingFindings = checkpoint.findings.filter((f) => !passedIds.has(f.id));
  const afterSev = countBySeverity(remainingFindings);
  const beforePosture = computePostureScore(beforeSev);
  const afterPosture = computePostureScore(afterSev);

  const passedFixes = checkpoint.fixResults.filter((r) => r.status === "passed");
  const failedOrReverted = checkpoint.fixResults.filter(
    (r) => r.status === "failed" || r.status === "reverted" || r.status === "skipped",
  );
  const blindSpots = checkpoint.findings.filter(
    (f) => (f.origin ?? "agent_blind_spot") === "agent_blind_spot",
  );
  const both = checkpoint.findings.filter((f) => f.origin === "sonar_and_agent");
  const sonarOnly = checkpoint.findings.filter((f) => f.origin === "sonar_only");

  const lines: string[] = [
    `# NightBreach — Executive Morning Threat Briefing`,
    ``,
    `- **Run ID:** \`${checkpoint.runId}\``,
    `- **Target Repo:** \`${checkpoint.targetRepoPath}\``,
    `- **Shift Duration:** ${formatDuration(checkpoint.startedAt, checkpoint.updatedAt)} (${checkpoint.startedAt} → ${checkpoint.updatedAt})`,
    `- **Security Posture Grade:** **${beforePosture.grade} (${beforePosture.score}/100)** → **${afterPosture.grade} (${afterPosture.score}/100)** after remediation`,
    `- **Modules Audited:** ${checkpoint.completedModules.length}`,
    `- **SonarQube Quality Gate:** **${checkpoint.sonarQualityGate}**`,
    `- **Crash Recoveries:** ${checkpoint.crashRecoveries.length} (0 completed modules repeated)`,
    `- **LLM Calls Used:** ${checkpoint.llmCallsUsed}`,
    ``,
    `## Risk Reduction Matrix (Before vs. After Remediation)`,
    ``,
    `| Severity | Before | After | Fixed by Tirion |`,
    `|---|---:|---:|---:|`,
    `| Critical | ${beforeSev.Critical} | ${afterSev.Critical} | ${beforeSev.Critical - afterSev.Critical} |`,
    `| High | ${beforeSev.High} | ${afterSev.High} | ${beforeSev.High - afterSev.High} |`,
    `| Medium | ${beforeSev.Medium} | ${afterSev.Medium} | ${beforeSev.Medium - afterSev.Medium} |`,
    `| Low | ${beforeSev.Low} | ${afterSev.Low} | ${beforeSev.Low - afterSev.Low} |`,
    `| **Total** | **${checkpoint.findings.length}** | **${remainingFindings.length}** | **${passedFixes.length}** |`,
    ``,
    `### SonarQube vs. Adversarial Blind-Spot Split`,
    `- **Caught by Adversarial Red-Team Only (Blind Spots):** ${blindSpots.length}`,
    `- **Corroborated by SonarQube + Red-Team:** ${both.length}`,
    `- **Caught by SonarQube Only:** ${sonarOnly.length}`,
    ``,
    `## Threat Dossiers (${checkpoint.findings.length})`,
    ``,
  ];

  if (checkpoint.findings.length === 0) {
    lines.push("No findings survived triage in this shift.", "");
  } else {
    for (const f of checkpoint.findings) {
      const fix = fixById.get(f.id);
      const fixTag = fix ? ` | Fix: **${fix.status}** (\`${fix.branch}\`)` : " | Needs human review";
      const taxonomy = [
        f.cweId ? `\`${f.cweId}\`` : "",
        f.owaspCategory ? `\`${f.owaspCategory}\`` : "",
        f.cvssScore !== undefined ? `CVSS **${f.cvssScore}**` : "",
        f.exploitability ? `Exploitability: **${f.exploitability}**` : "",
        f.blastRadius ? `Blast Radius: **${f.blastRadius}**` : "",
      ].filter(Boolean);

      lines.push(
        `### [${f.severity}] ${f.category} — \`${f.file}:${f.lineStart}-${f.lineEnd}\``,
        `- **Source:** \`${f.sourceAgent}\`${f.corroboratedBy?.length ? ` (+ ${f.corroboratedBy.join(", ")})` : ""} · **Confidence:** ${f.confidence}% · **Origin:** \`${f.origin ?? "agent_blind_spot"}\`${fixTag}`,
        ...(taxonomy.length > 0 ? [`- **Taxonomy:** ${taxonomy.join(" · ")}`] : []),
        `- **Attack Scenario:** ${f.attackScenario}`,
        ...(f.evidenceSnippet ? [`- **Evidence:**\n\`\`\`python\n${f.evidenceSnippet}\n\`\`\``] : []),
        ...(f.proofOfConcept ? [`- **Verification PoC:**\n\`\`\`python\n${f.proofOfConcept}\n\`\`\``] : []),
        `- **Suggested Fix:** ${f.suggestedFix}`,
        ...(f.remediationPlan ? [`- **Remediation Plan:** ${f.remediationPlan}`] : []),
        ...(fix ? [`- **Remediation Outcome (${fix.attempts} attempt(s)):** ${fix.summary}`] : []),
        ``,
      );
    }
  }

  lines.push(`## Honest Handover: Failed Fixes & Discarded False Positives`, ``);
  if (failedOrReverted.length === 0 && checkpoint.discardedFalsePositives.length === 0) {
    lines.push("None recorded in this shift.", "");
  } else {
    for (const r of failedOrReverted) {
      lines.push(`- **Fix \`${r.findingId}\` (${r.status}, \`${r.branch}\`, ${r.attempts} attempt(s)):** ${r.summary}`);
    }
    for (const d of checkpoint.discardedFalsePositives) {
      lines.push(
        `- **Discarded \`${d.finding.category}\` at \`${d.finding.file}:${d.finding.lineStart}\` (${d.finding.confidence}% confidence):** ${d.reason}`,
      );
    }
    lines.push("");
  }

  return lines.join("\n");
}

export function buildMorningHtml(checkpoint: Checkpoint): string {
  const fixById = new Map<string, FixResult>(checkpoint.fixResults.map((r) => [r.findingId, r]));
  const passedIds = new Set(
    checkpoint.fixResults.filter((r) => r.status === "passed").map((r) => r.findingId),
  );
  const beforeSev = countBySeverity(checkpoint.findings);
  const remainingFindings = checkpoint.findings.filter((f) => !passedIds.has(f.id));
  const afterSev = countBySeverity(remainingFindings);
  const beforePosture = computePostureScore(beforeSev);
  const afterPosture = computePostureScore(afterSev);

  const passedFixes = checkpoint.fixResults.filter((r) => r.status === "passed");
  const failedOrReverted = checkpoint.fixResults.filter(
    (r) => r.status === "failed" || r.status === "reverted" || r.status === "skipped",
  );
  const blindSpots = checkpoint.findings.filter(
    (f) => (f.origin ?? "agent_blind_spot") === "agent_blind_spot",
  ).length;
  const both = checkpoint.findings.filter((f) => f.origin === "sonar_and_agent").length;
  const sonarOnly = checkpoint.findings.filter((f) => f.origin === "sonar_only").length;

  const recoveryBadge =
    checkpoint.crashRecoveries.length > 0
      ? `Crash Recoveries: ${checkpoint.crashRecoveries.length} — 0 repeated work`
      : "Crash Recoveries: 0 — Uninterrupted";

  const findingCards =
    checkpoint.findings.length === 0
      ? `<div class="card"><p class="sub">No findings survived triage in this shift.</p></div>`
      : checkpoint.findings
          .map((f) => {
            const fix = fixById.get(f.id);
            const origin = f.origin ?? "agent_blind_spot";
            const statusLabel = fix
              ? `${fix.status.toUpperCase()} (${fix.branch})`
              : f.autoFixable
                ? "NOT ATTEMPTED"
                : "MANUAL REVIEW";
            const statusClass =
              fix?.status === "passed" ? "pill-green" : fix ? "pill-red" : "pill-muted";

            const taxonomyBadges = [
              f.cweId ? `<span class="tag">${escapeHtml(f.cweId)}</span>` : "",
              f.owaspCategory ? `<span class="tag">${escapeHtml(f.owaspCategory)}</span>` : "",
              f.cvssScore !== undefined ? `<span class="tag">CVSS ${f.cvssScore}</span>` : "",
              f.exploitability ? `<span class="tag">Exploit: ${escapeHtml(f.exploitability)}</span>` : "",
              f.blastRadius ? `<span class="tag">Blast: ${escapeHtml(f.blastRadius.replace("_", " "))}</span>` : "",
            ]
              .filter(Boolean)
              .join("");

            return `
    <article class="card finding-card" data-sev="${f.severity.toLowerCase()}" data-origin="${origin}" data-fixed="${fix?.status === "passed" ? "true" : "false"}">
      <div class="card-top">
        <div class="title-row">
          <span class="sev sev-${f.severity.toLowerCase()}">${f.severity}</span>
          <span class="origin-tag origin-${origin}">${origin === "agent_blind_spot" ? "Adversarial Blind Spot" : origin === "sonar_and_agent" ? "SonarQube + Red-Team" : "SonarQube Only"}</span>
          <h3>${escapeHtml(f.category)}</h3>
        </div>
        <span class="pill ${statusClass}">${escapeHtml(statusLabel)}</span>
      </div>
      <div class="meta-row">
        <code>${escapeHtml(f.file)}:${f.lineStart}-${f.lineEnd}</code>
        <span>Agent: <strong>${escapeHtml(f.sourceAgent)}</strong>${f.corroboratedBy?.length ? ` (+ ${escapeHtml(f.corroboratedBy.join(", "))})` : ""}</span>
        <span>Confidence: <strong>${f.confidence}%</strong></span>
        ${taxonomyBadges}
      </div>
      <p><strong>Attack Scenario:</strong> ${escapeHtml(f.attackScenario)}</p>
      ${f.evidenceSnippet ? `<div class="code-label">Vulnerable Evidence</div><pre><code>${escapeHtml(f.evidenceSnippet)}</code></pre>` : ""}
      ${f.proofOfConcept ? `<div class="code-label">Verification PoC / Test Trigger</div><pre><code>${escapeHtml(f.proofOfConcept)}</code></pre>` : ""}
      <p><strong>Suggested Fix:</strong> ${escapeHtml(f.suggestedFix)}</p>
      ${f.remediationPlan ? `<p><strong>Remediation Plan:</strong> ${escapeHtml(f.remediationPlan)}</p>` : ""}
      ${fix ? `<p class="fix-outcome"><strong>Remediation Outcome (${fix.attempts} attempt${fix.attempts === 1 ? "" : "s"}):</strong> ${escapeHtml(fix.summary)}</p>` : ""}
      ${fix?.diffPatch ? `<details><summary style="cursor:pointer;font-size:12px;color:#7dd3fc;">View Tirion Patch Diff${fix.filesChanged ? ` (${fix.filesChanged} file(s))` : ""}</summary><pre><code>${escapeHtml(fix.diffPatch)}</code></pre></details>` : ""}
    </article>`;
          })
          .join("");

  const honestItems = [
    ...failedOrReverted.map(
      (r) =>
        `<li><strong>Fix <code>${escapeHtml(r.findingId)}</code> (${escapeHtml(r.status.toUpperCase())}, <code>${escapeHtml(r.branch)}</code>, ${r.attempts} attempt(s)):</strong> ${escapeHtml(r.summary)}</li>`,
    ),
    ...checkpoint.discardedFalsePositives.map(
      (d) =>
        `<li><strong>Discarded <code>${escapeHtml(d.finding.category)}</code> at <code>${escapeHtml(d.finding.file)}:${d.finding.lineStart}</code> (${d.finding.confidence}% confidence):</strong> ${escapeHtml(d.reason)}</li>`,
    ),
  ].join("");

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>NightBreach — Executive Morning Threat Briefing (${escapeHtml(checkpoint.runId)})</title>
  <style>
    :root {
      --bg: #080c14;
      --surface: #101725;
      --surface-2: #151f32;
      --border: #23324d;
      --text: #e6edf7;
      --muted: #8ea2bf;
      --accent: #38bdf8;
      --green: #22c55e;
      --amber: #f59e0b;
      --red: #ef4444;
      --purple: #c084fc;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.55;
    }
    .wrap { max-width: 1140px; margin: 0 auto; padding: 28px 20px 60px; }
    header {
      background: linear-gradient(135deg, #0e1628 0%, #16233c 100%);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 24px;
      margin-bottom: 20px;
      display: flex;
      justify-content: space-between;
      gap: 20px;
      flex-wrap: wrap;
      align-items: center;
    }
    .eyebrow { font-size: 11px; text-transform: uppercase; letter-spacing: 0.14em; color: var(--accent); font-weight: 700; }
    h1 { margin: 6px 0 10px; font-size: 27px; letter-spacing: -0.02em; }
    h2 { margin: 22px 0 12px; font-size: 18px; }
    h3 { margin: 0; font-size: 16px; }
    .sub { color: var(--muted); font-size: 13px; margin: 0; }
    .badges { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 8px; align-items: center; font-size: 13px; color: var(--muted); }
    .pill {
      display: inline-flex; align-items: center; padding: 3px 10px; border-radius: 999px;
      font-size: 12px; font-weight: 600; border: 1px solid transparent;
    }
    .pill-green { background: rgba(34,197,94,0.14); color: #86efac; border-color: rgba(34,197,94,0.35); }
    .pill-amber { background: rgba(245,158,11,0.15); color: #fcd34d; border-color: rgba(245,158,11,0.35); }
    .pill-red { background: rgba(239,68,68,0.14); color: #fca5a5; border-color: rgba(239,68,68,0.35); }
    .pill-muted { background: rgba(142,162,191,0.14); color: #cbd5e1; border-color: rgba(142,162,191,0.3); }
    .posture-box {
      background: rgba(8,12,20,0.55);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 14px 18px;
      text-align: center;
      min-width: 190px;
    }
    .posture-grade { font-size: 30px; font-weight: 800; color: var(--green); line-height: 1.1; }
    .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 18px; }
    .stat { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }
    .num { font-size: 26px; font-weight: 700; font-variant-numeric: tabular-nums; }
    .lbl { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.06em; }
    .card { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 18px; margin-bottom: 14px; }
    .card-top { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; flex-wrap: wrap; }
    .title-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
    .meta-row { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; font-size: 12px; color: var(--muted); margin: 10px 0; }
    .sev { padding: 2px 8px; border-radius: 6px; font-size: 11px; font-weight: 700; text-transform: uppercase; }
    .sev-critical { background: rgba(239,68,68,0.22); color: #fca5a5; }
    .sev-high { background: rgba(249,115,22,0.22); color: #fdba74; }
    .sev-medium { background: rgba(245,158,11,0.22); color: #fde68a; }
    .sev-low { background: rgba(56,189,248,0.22); color: #7dd3fc; }
    .origin-tag { padding: 2px 8px; border-radius: 6px; font-size: 11px; font-weight: 600; background: rgba(192,132,252,0.16); color: #e9d5ff; }
    .origin-sonar_and_agent { background: rgba(56,189,248,0.16); color: #7dd3fc; }
    .origin-sonar_only { background: rgba(142,162,191,0.16); color: #cbd5e1; }
    .tag { background: var(--surface-2); border: 1px solid var(--border); padding: 2px 7px; border-radius: 5px; font-size: 11px; color: #cbd5e1; }
    .code-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); margin-top: 10px; }
    pre { background: #070b12; border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; overflow-x: auto; margin: 4px 0 10px; font-size: 12px; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; }
    .fix-outcome { color: #bbf7d0; }
    .filters { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }
    .filter-btn { background: var(--surface-2); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 6px 12px; font-size: 12px; font-weight: 600; cursor: pointer; }
    .filter-btn.active { border-color: var(--accent); color: var(--accent); }
    ul { margin: 0; padding-left: 18px; display: grid; gap: 8px; font-size: 13px; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <div class="eyebrow">NightBreach — Autonomous Red-Team &amp; Remediation Crew</div>
        <h1>Executive Morning Threat Briefing</h1>
        <div class="badges">
          <span>Run: <code>${escapeHtml(checkpoint.runId)}</code></span>
          <span>Duration: <strong>${escapeHtml(formatDuration(checkpoint.startedAt, checkpoint.updatedAt))}</strong></span>
          <span class="pill ${checkpoint.crashRecoveries.length > 0 ? "pill-amber" : "pill-green"}">${escapeHtml(recoveryBadge)}</span>
          <span class="pill ${checkpoint.sonarQualityGate === "PASSED" ? "pill-green" : checkpoint.sonarQualityGate === "FAILED" ? "pill-red" : "pill-muted"}">SonarQube: ${escapeHtml(checkpoint.sonarQualityGate)}</span>
        </div>
      </div>
      <div class="posture-box">
        <div class="lbl">Posture Grade</div>
        <div class="posture-grade">${beforePosture.grade} → ${afterPosture.grade}</div>
        <div class="sub">${beforePosture.score} → ${afterPosture.score} / 100</div>
      </div>
    </header>

    <section class="stats">
      <div class="stat"><div class="num" style="color:#ff6b6b">${beforeSev.Critical} → ${afterSev.Critical}</div><div class="lbl">Critical</div></div>
      <div class="stat"><div class="num" style="color:#ff9f43">${beforeSev.High} → ${afterSev.High}</div><div class="lbl">High</div></div>
      <div class="stat"><div class="num" style="color:#f5c451">${beforeSev.Medium} → ${afterSev.Medium}</div><div class="lbl">Medium</div></div>
      <div class="stat"><div class="num" style="color:#63b3ed">${beforeSev.Low} → ${afterSev.Low}</div><div class="lbl">Low</div></div>
      <div class="stat"><div class="num" style="color:#7ee787">${passedFixes.length}</div><div class="lbl">Fixed by Tirion</div></div>
    </section>

    <section class="card">
      <strong>SonarQube vs. Adversarial Blind-Spot Split:</strong>
      &nbsp; Adversarial-Only Blind Spots: <strong>${blindSpots}</strong> · Corroborated (Both): <strong>${both}</strong> · SonarQube Only: <strong>${sonarOnly}</strong> · Modules Audited: <strong>${checkpoint.completedModules.length}</strong> · LLM Calls: <strong>${checkpoint.llmCallsUsed}</strong>
    </section>

    <h2>Threat Dossiers (${checkpoint.findings.length})</h2>
    <div class="filters">
      <button class="filter-btn active" data-f="all">All (${checkpoint.findings.length})</button>
      <button class="filter-btn" data-f="critical">Critical (${beforeSev.Critical})</button>
      <button class="filter-btn" data-f="high">High (${beforeSev.High})</button>
      <button class="filter-btn" data-f="blindspot">Blind Spots (${blindSpots})</button>
      <button class="filter-btn" data-f="fixed">Fixed (${passedFixes.length})</button>
    </div>
    ${findingCards}

    <h2>Honest Handover: Failed Fixes &amp; Discarded False Positives</h2>
    <section class="card">
      ${honestItems ? `<ul>${honestItems}</ul>` : `<p class="sub">None recorded in this shift.</p>`}
    </section>
  </div>
  <script>
    (function(){
      var btns = document.querySelectorAll(".filter-btn");
      var cards = document.querySelectorAll(".finding-card");
      btns.forEach(function(btn){
        btn.addEventListener("click", function(){
          btns.forEach(function(b){ b.classList.remove("active"); });
          btn.classList.add("active");
          var f = btn.getAttribute("data-f");
          cards.forEach(function(c){
            var ok = f === "all" || c.getAttribute("data-sev") === f || (f === "blindspot" && c.getAttribute("data-origin") === "agent_blind_spot") || (f === "fixed" && c.getAttribute("data-fixed") === "true");
            c.style.display = ok ? "" : "none";
          });
        });
      });
    })();
  </script>
</body>
</html>
`;
}

export async function generateMorningReport(options: {
  config: AppConfig;
  checkpoint: Checkpoint;
  logger: ShiftLogger;
  fetchFn?: typeof fetch;
}): Promise<GeneratedReport> {
  const { config, checkpoint, logger } = options;
  mkdirSync(config.runsDir, { recursive: true });

  const markdown = buildMorningMarkdown(checkpoint);
  const html = buildMorningHtml(checkpoint);
  const sarif = buildSarifReport(checkpoint);
  const mdPath = join(config.runsDir, "morning-report.md");
  const htmlPath = join(config.runsDir, "morning-report.html");
  const sarifPath = join(config.runsDir, "nightbreach.sarif");
  const historyPath = join(config.runsDir, "shift-history.json");

  writeFileSync(mdPath, `${markdown}\n`, "utf-8");
  writeFileSync(htmlPath, html, "utf-8");
  writeFileSync(sarifPath, `${JSON.stringify(sarif, null, 2)}\n`, "utf-8");

  // Append shift snapshot to historical ledger for cross-night drift tracking
  const passedIds = new Set(
    checkpoint.fixResults.filter((r) => r.status === "passed").map((r) => r.findingId),
  );
  const afterSev = countBySeverity(checkpoint.findings.filter((f) => !passedIds.has(f.id)));
  const posture = computePostureScore(afterSev);
  let history: Array<Record<string, unknown>> = [];
  if (existsSync(historyPath)) {
    try {
      const parsed = JSON.parse(readFileSync(historyPath, "utf-8")) as unknown;
      if (Array.isArray(parsed)) history = parsed as Array<Record<string, unknown>>;
    } catch {
      history = [];
    }
  }
  history = history.filter((h) => h["runId"] !== checkpoint.runId);
  history.push({
    runId: checkpoint.runId,
    completedAt: new Date().toISOString(),
    modulesAudited: checkpoint.completedModules.length,
    totalFindings: checkpoint.findings.length,
    fixesPassed: passedIds.size,
    postureScore: posture.score,
    postureGrade: posture.grade,
    sonarQualityGate: checkpoint.sonarQualityGate,
    llmCallsUsed: checkpoint.llmCallsUsed,
  });
  writeFileSync(historyPath, `${JSON.stringify(history.slice(-30), null, 2)}\n`, "utf-8");

  logger.log("reporter", "report.generated", `Wrote ${htmlPath}, ${mdPath}, and ${sarifPath}`);

  const fetchFn = options.fetchFn ?? fetch;
  const webhooks: Array<{ name: string; url: string; body: Record<string, unknown> }> = [];
  if (config.discordWebhookUrl.trim()) {
    webhooks.push({ name: "discord", url: config.discordWebhookUrl.trim(), body: buildDiscordPayload(checkpoint) });
  }
  if (config.slackWebhookUrl.trim()) {
    webhooks.push({ name: "slack", url: config.slackWebhookUrl.trim(), body: buildSlackPayload(checkpoint) });
  }

  for (const wh of webhooks) {
    try {
      const resp = await fetchFn(wh.url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(wh.body),
      });
      if (!resp.ok) {
        logger.log("reporter", "webhook.failed", `${wh.name} webhook returned HTTP ${resp.status}`);
      } else {
        logger.log("reporter", "webhook.sent", `Posted morning summary to ${wh.name} webhook`);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      logger.log("reporter", "webhook.failed", `${wh.name} webhook failed: ${msg}`);
    }
  }

  return { htmlPath, mdPath, sarifPath, historyPath, markdown };
}

function severityEmoji(sev: Severity): string {
  if (sev === "Critical") return "🔴";
  if (sev === "High") return "🟠";
  if (sev === "Medium") return "🟡";
  return "🔵";
}

function formatWebhookFindings(checkpoint: Checkpoint, maxItems: number = 5): string {
  if (checkpoint.findings.length === 0) {
    return "_No findings survived triage in this shift._";
  }
  const fixById = new Map<string, FixResult>(checkpoint.fixResults.map((r) => [r.findingId, r]));
  const lines = checkpoint.findings.slice(0, maxItems).map((f) => {
    const fix = fixById.get(f.id);
    const status = fix ? ` · Fix: \`${fix.status.toUpperCase()}\`${fix.prUrl ? ` (<${fix.prUrl}|PR>)` : ""}` : "";
    const cwe = f.cweId ? ` \`${f.cweId}\`` : "";
    return `${severityEmoji(f.severity)} *[${f.severity}]* ${f.category}${cwe}\n     \`${f.file}:${f.lineStart}-${f.lineEnd}\` · ${f.sourceAgent} (${f.confidence}% conf.)${status}`;
  });
  if (checkpoint.findings.length > maxItems) {
    lines.push(`_+ ${checkpoint.findings.length - maxItems} more in morning-report.html_`);
  }
  return lines.join("\n");
}

function computeNotificationSnapshot(checkpoint: Checkpoint) {
  const passedIds = new Set(
    checkpoint.fixResults.filter((r) => r.status === "passed").map((r) => r.findingId),
  );
  const failedOrReverted = checkpoint.fixResults.filter(
    (r) => r.status === "failed" || r.status === "reverted" || r.status === "skipped",
  );
  const beforeSev = countBySeverity(checkpoint.findings);
  const afterSev = countBySeverity(checkpoint.findings.filter((f) => !passedIds.has(f.id)));
  const beforePosture = computePostureScore(beforeSev);
  const afterPosture = computePostureScore(afterSev);
  const blindSpots = checkpoint.findings.filter(
    (f) => (f.origin ?? "agent_blind_spot") === "agent_blind_spot",
  ).length;
  const duration = formatDuration(checkpoint.startedAt, checkpoint.updatedAt);
  const repoName = checkpoint.targetRepoPath.split(/[\\/]/).filter(Boolean).pop() ?? checkpoint.targetRepoPath;

  return {
    passedCount: passedIds.size,
    failedOrRevertedCount: failedOrReverted.length,
    discardedCount: checkpoint.discardedFalsePositives.length,
    beforeSev,
    afterSev,
    beforePosture,
    afterPosture,
    blindSpots,
    duration,
    repoName,
  };
}

export function buildSlackPayload(checkpoint: Checkpoint): Record<string, unknown> {
  const snap = computeNotificationSnapshot(checkpoint);
  const gateEmoji =
    checkpoint.sonarQualityGate === "PASSED"
      ? "✅"
      : checkpoint.sonarQualityGate === "FAILED"
        ? "❌"
        : "⚪";
  const recoveryText =
    checkpoint.crashRecoveries.length > 0
      ? `🛡️ ${checkpoint.crashRecoveries.length} recovered (0 repeated)`
      : "Uninterrupted (0 crashes)";

  const honestNote = [
    snap.failedOrRevertedCount > 0 ? `${snap.failedOrRevertedCount} failed/reverted fix(es)` : "",
    snap.discardedCount > 0 ? `${snap.discardedCount} hallucination/FP dropped` : "",
  ]
    .filter(Boolean)
    .join(" · ");

  const blocks: Array<Record<string, unknown>> = [
    {
      type: "header",
      text: {
        type: "plain_text",
        text: `NightBreach Briefing — ${snap.repoName}`,
        emoji: true,
      },
    },
    {
      type: "section",
      fields: [
        { type: "mrkdwn", text: `*Posture Grade*\n*${snap.beforePosture.grade} (${snap.beforePosture.score}) → ${snap.afterPosture.grade} (${snap.afterPosture.score}/100)*` },
        { type: "mrkdwn", text: `*Shift Duration*\n${snap.duration} · ${checkpoint.llmCallsUsed} LLM calls` },
        { type: "mrkdwn", text: `*Modules Audited*\n${checkpoint.completedModules.length} files · ${snap.blindSpots} blind spot(s)` },
        { type: "mrkdwn", text: `*Tirion Fixes*\n${snap.passedCount} passed · ${snap.failedOrRevertedCount} reverted/failed` },
        { type: "mrkdwn", text: `*SonarQube Gate*\n${gateEmoji} ${checkpoint.sonarQualityGate}` },
        { type: "mrkdwn", text: `*Crash Recovery*\n${recoveryText}` },
      ],
    },
    {
      type: "section",
      text: {
        type: "mrkdwn",
        text: `*Risk Breakdown (Before → After)*\n🔴 Critical: *${snap.beforeSev.Critical} → ${snap.afterSev.Critical}*   🟠 High: *${snap.beforeSev.High} → ${snap.afterSev.High}*   🟡 Medium: *${snap.beforeSev.Medium} → ${snap.afterSev.Medium}*   🔵 Low: *${snap.beforeSev.Low} → ${snap.afterSev.Low}*`,
      },
    },
    { type: "divider" },
    {
      type: "section",
      text: {
        type: "mrkdwn",
        text: `*Top Findings (${checkpoint.findings.length})*\n${formatWebhookFindings(checkpoint)}`,
      },
    },
    {
      type: "context",
      elements: [
        {
          type: "mrkdwn",
          text: `Run: \`${checkpoint.runId}\` · Honest Handover: ${honestNote || "0 failures / 0 dropped"} · Full dashboard: \`runs/morning-report.html\``,
        },
      ],
    },
  ];

  return {
    text: `NightBreach Briefing (${snap.repoName}): Grade ${snap.afterPosture.grade} (${snap.afterPosture.score}/100) · ${checkpoint.findings.length} findings · ${snap.passedCount} fixed`,
    blocks,
  };
}

export function buildDiscordPayload(checkpoint: Checkpoint): Record<string, unknown> {
  const snap = computeNotificationSnapshot(checkpoint);
  const color =
    snap.afterPosture.score >= 78
      ? 0x22c55e
      : snap.afterPosture.score >= 45
        ? 0xf59e0b
        : 0xef4444;

  const findingsText = formatWebhookFindings(checkpoint)
    .replaceAll("*", "**")
    .slice(0, 1020);

  const honestText =
    [
      snap.failedOrRevertedCount > 0 ? `${snap.failedOrRevertedCount} failed/reverted fix(es)` : "",
      snap.discardedCount > 0 ? `${snap.discardedCount} hallucination/low-confidence finding(s) dropped` : "",
    ]
      .filter(Boolean)
      .join(" · ") || "0 failed fixes · 0 dropped false positives";

  return {
    embeds: [
      {
        title: `NightBreach Briefing — ${snap.repoName}`,
        description: `Shift \`${checkpoint.runId}\` completed in **${snap.duration}** (${checkpoint.completedModules.length} modules, ${checkpoint.llmCallsUsed} LLM calls).`,
        color,
        fields: [
          {
            name: "Posture Grade",
            value: `**${snap.beforePosture.grade} (${snap.beforePosture.score}) → ${snap.afterPosture.grade} (${snap.afterPosture.score}/100)**`,
            inline: true,
          },
          {
            name: "SonarQube Gate",
            value: `**${checkpoint.sonarQualityGate}**`,
            inline: true,
          },
          {
            name: "Crash Recovery",
            value:
              checkpoint.crashRecoveries.length > 0
                ? `${checkpoint.crashRecoveries.length}x (0 repeated)`
                : "0 crashes",
            inline: true,
          },
          {
            name: "Risk Matrix (Before → After)",
            value: `🔴 Crit: **${snap.beforeSev.Critical}→${snap.afterSev.Critical}** · 🟠 High: **${snap.beforeSev.High}→${snap.afterSev.High}** · 🟡 Med: **${snap.beforeSev.Medium}→${snap.afterSev.Medium}** · 🔵 Low: **${snap.beforeSev.Low}→${snap.afterSev.Low}**`,
            inline: false,
          },
          {
            name: `Top Findings (${checkpoint.findings.length})`,
            value: findingsText,
            inline: false,
          },
          {
            name: "Honest Handover",
            value: honestText,
            inline: false,
          },
        ],
        footer: {
          text: "NightBreach · Full report in runs/morning-report.html & runs/nightbreach.sarif",
        },
        timestamp: checkpoint.updatedAt,
      },
    ],
  };
}
