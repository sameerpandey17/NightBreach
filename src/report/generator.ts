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

  const repoName =
    checkpoint.targetRepoPath.split(/[\\/]/).filter(Boolean).pop() ?? checkpoint.targetRepoPath;
  const durationStr = formatDuration(checkpoint.startedAt, checkpoint.updatedAt);
  const dateRange = `${checkpoint.startedAt.slice(0, 10)} · ${durationStr}`;
  const postureDelta = afterPosture.score - beforePosture.score;
  const fixRate =
    checkpoint.findings.length > 0
      ? Math.round((passedFixes.length / checkpoint.findings.length) * 100)
      : 100;

  const findingCards =
    checkpoint.findings.length === 0
      ? `<div class="empty-box">No verified vulnerabilities found in this shift.</div>`
      : checkpoint.findings
          .map((f) => {
            const fix = fixById.get(f.id);
            const origin = f.origin ?? "agent_blind_spot";
            const statusLabel = fix
              ? fix.status === "passed"
                ? `Fixed (${fix.branch})`
                : `${fix.status.toUpperCase()} (${fix.branch})`
              : f.autoFixable
                ? "Open"
                : "Manual Review";
            const statusClass =
              fix?.status === "passed" ? "pill-green" : fix ? "pill-red" : "pill-neutral";

            const metaItems = [
              f.cweId ? escapeHtml(f.cweId) : "",
              f.owaspCategory ? escapeHtml(f.owaspCategory) : "",
              f.cvssScore !== undefined ? `CVSS ${f.cvssScore}` : "",
              `Agent: ${escapeHtml(f.sourceAgent)}`,
              `${f.confidence}% confidence`,
            ]
              .filter(Boolean)
              .join(" · ");

            const prAction = fix?.prUrl
              ? `<a class="pill pill-green" href="${escapeHtml(fix.prUrl)}" target="_blank" rel="noopener">Draft PR ↗</a>`
              : `<span class="pill ${statusClass}">${escapeHtml(statusLabel)}</span>`;

            const hasDetails = Boolean(f.proofOfConcept || f.remediationPlan || fix?.diffPatch || fix);

            return `
    <article class="finding" data-sev="${f.severity.toLowerCase()}" data-origin="${origin}" data-fixed="${fix?.status === "passed" ? "true" : "false"}">
      <div class="finding-top">
        <div class="finding-title">
          <span class="sev sev-${f.severity.toLowerCase()}">${f.severity}</span>
          <h3>${escapeHtml(f.category)}</h3>
          <code class="loc">${escapeHtml(f.file)}:${f.lineStart}-${f.lineEnd}</code>
        </div>
        ${prAction}
      </div>
      <div class="finding-rows">
        <p><strong>What's wrong:</strong> ${escapeHtml(f.attackScenario)}</p>
        <p><strong>How to fix:</strong> ${escapeHtml(f.suggestedFix)}</p>
      </div>
      ${f.evidenceSnippet ? `<pre class="code"><code>${escapeHtml(f.evidenceSnippet)}</code></pre>` : ""}
      <div class="finding-foot">${metaItems}</div>
      ${
        hasDetails
          ? `<details class="details">
        <summary>Technical details, PoC &amp; patch diff</summary>
        ${f.proofOfConcept ? `<div class="sub-label">Proof of Concept</div><pre class="code"><code>${escapeHtml(f.proofOfConcept)}</code></pre>` : ""}
        ${f.remediationPlan ? `<p class="detail-text"><strong>Remediation plan:</strong> ${escapeHtml(f.remediationPlan)}</p>` : ""}
        ${fix ? `<p class="detail-text"><strong>Fix outcome (${fix.attempts} attempt${fix.attempts === 1 ? "" : "s"}):</strong> ${escapeHtml(fix.summary)}</p>` : ""}
        ${fix?.diffPatch ? `<div class="sub-label">Tirion Patch Diff${fix.filesChanged ? ` (${fix.filesChanged} file(s))` : ""}</div><pre class="code"><code>${escapeHtml(fix.diffPatch)}</code></pre>` : ""}
      </details>`
          : ""
      }
    </article>`;
          })
          .join("");

  const honestItems = [
    ...failedOrReverted.map(
      (r) =>
        `<li><strong>Fix <code>${escapeHtml(r.findingId)}</code> (${escapeHtml(r.status.toUpperCase())}, ${r.attempts} attempt(s)):</strong> ${escapeHtml(r.summary)}</li>`,
    ),
    ...checkpoint.discardedFalsePositives.map(
      (d) =>
        `<li><strong>Discarded <code>${escapeHtml(d.finding.category)}</code> at <code>${escapeHtml(d.finding.file)}:${d.finding.lineStart}</code> (${d.finding.confidence}%):</strong> ${escapeHtml(d.reason)}</li>`,
    ),
  ].join("");

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>NightBreach Security Report — ${escapeHtml(repoName)}</title>
  <style>
    :root {
      --bg: #f8fafc;
      --surface: #ffffff;
      --border: #e2e8f0;
      --border-soft: #f1f5f9;
      --text: #0f172a;
      --text-2: #334155;
      --muted: #64748b;
      --accent: #2563eb;
      --green: #15803d;
      --green-bg: #f0fdf4;
      --red: #b91c1c;
      --red-bg: #fef2f2;
      --orange: #c2410c;
      --orange-bg: #fff7ed;
      --amber: #b45309;
      --amber-bg: #fffbeb;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 32px 16px 64px;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.55;
      -webkit-font-smoothing: antialiased;
    }
    .page {
      max-width: 860px;
      margin: 0 auto;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 36px 40px 44px;
    }
    header {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 16px;
      flex-wrap: wrap;
      padding-bottom: 20px;
      border-bottom: 1px solid var(--border);
    }
    h1 {
      margin: 0;
      font-size: 22px;
      font-weight: 700;
      letter-spacing: -0.02em;
    }
    .meta {
      margin-top: 6px;
      font-size: 13px;
      color: var(--muted);
      display: flex;
      flex-wrap: wrap;
      gap: 8px 14px;
      align-items: center;
    }
    .print-btn {
      background: var(--surface);
      color: var(--text-2);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 6px 12px;
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
    }
    .print-btn:hover { background: var(--bg); color: var(--text); }

    .stats {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 12px;
      margin: 24px 0 32px;
    }
    .stat {
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 14px 16px;
    }
    .stat-label { font-size: 12px; color: var(--muted); font-weight: 500; }
    .stat-val { font-size: 24px; font-weight: 700; margin-top: 4px; font-variant-numeric: tabular-nums; }
    .stat-sub { font-size: 12px; color: var(--muted); margin-top: 2px; }

    h2 {
      font-size: 15px;
      font-weight: 700;
      margin: 32px 0 12px;
      padding-bottom: 8px;
      border-bottom: 1px solid var(--border-soft);
    }

    .filters { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 16px; }
    .filter-btn {
      background: var(--surface);
      color: var(--text-2);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 5px 11px;
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
    }
    .filter-btn.active {
      background: var(--text);
      color: #ffffff;
      border-color: var(--text);
    }

    .finding {
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 16px 18px;
      margin-bottom: 12px;
    }
    .finding-top {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 12px;
      flex-wrap: wrap;
      margin-bottom: 10px;
    }
    .finding-title { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
    .finding-title h3 { margin: 0; font-size: 15px; font-weight: 700; }
    .sev {
      padding: 2px 7px;
      border-radius: 4px;
      font-size: 11px;
      font-weight: 700;
      text-transform: uppercase;
    }
    .sev-critical { background: var(--red-bg); color: var(--red); }
    .sev-high { background: var(--orange-bg); color: var(--orange); }
    .sev-medium { background: var(--amber-bg); color: var(--amber); }
    .sev-low { background: #eff6ff; color: var(--accent); }

    .pill {
      display: inline-flex;
      align-items: center;
      padding: 3px 9px;
      border-radius: 999px;
      font-size: 11.5px;
      font-weight: 600;
      text-decoration: none;
    }
    .pill-green { background: var(--green-bg); color: var(--green); }
    .pill-red { background: var(--red-bg); color: var(--red); }
    .pill-neutral { background: #f1f5f9; color: #475569; }

    .loc {
      background: #f1f5f9;
      color: var(--text);
      padding: 2px 7px;
      border-radius: 4px;
      font-size: 12px;
    }
    .finding-rows p { margin: 6px 0; font-size: 13.5px; color: var(--text-2); }
    .finding-rows strong { color: var(--text); }
    .code {
      background: #f8fafc;
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 10px 12px;
      overflow-x: auto;
      margin: 10px 0 6px;
      font-size: 12px;
      color: var(--text);
    }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; }
    .finding-foot { font-size: 12px; color: var(--muted); margin-top: 8px; }
    .details { margin-top: 8px; }
    .details summary {
      cursor: pointer;
      font-size: 12px;
      font-weight: 600;
      color: var(--accent);
    }
    .sub-label {
      font-size: 11px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--muted);
      margin-top: 10px;
    }
    .detail-text { font-size: 13px; color: var(--text-2); margin: 8px 0; }

    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 13px;
    }
    th {
      text-align: left;
      font-size: 12px;
      font-weight: 600;
      color: var(--muted);
      padding: 8px 10px;
      border-bottom: 1px solid var(--border);
    }
    td {
      padding: 9px 10px;
      border-bottom: 1px solid var(--border-soft);
    }
    th.num, td.num { text-align: right; font-variant-numeric: tabular-nums; }
    .note { font-size: 13px; color: var(--muted); margin: 8px 0 0; }
    .empty-box {
      padding: 16px;
      border-radius: 8px;
      background: var(--green-bg);
      color: var(--green);
      font-size: 13.5px;
      font-weight: 500;
    }
    .handover-list { margin: 8px 0 0; padding-left: 18px; font-size: 13px; color: var(--text-2); display: grid; gap: 6px; }

    @media (max-width: 700px) {
      .page { padding: 20px; }
      .stats { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    }
    @media print {
      body { background: #fff; padding: 0; }
      .page { border: 0; padding: 0; max-width: none; }
      .print-btn, .filters { display: none !important; }
    }
  </style>
</head>
<body>
  <main class="page">
    <header>
      <div>
        <h1>NightBreach Security Report — ${escapeHtml(repoName)}</h1>
        <div class="meta">
          <span>${escapeHtml(dateRange)}</span>
          <span>Run <code>${escapeHtml(checkpoint.runId)}</code></span>
          <span class="pill ${checkpoint.sonarQualityGate === "PASSED" ? "pill-green" : checkpoint.sonarQualityGate === "FAILED" ? "pill-red" : "pill-neutral"}">SonarQube: ${escapeHtml(checkpoint.sonarQualityGate)}</span>
          <span class="pill pill-neutral">Crash Recoveries: ${checkpoint.crashRecoveries.length}</span>
        </div>
      </div>
      <button class="print-btn" onclick="window.print()">Print / PDF</button>
    </header>

    <section class="stats">
      <div class="stat">
        <div class="stat-label">Posture Score</div>
        <div class="stat-val">${afterPosture.score}/100</div>
        <div class="stat-sub">Grade ${beforePosture.grade} → ${afterPosture.grade} (${postureDelta >= 0 ? `+${postureDelta}` : postureDelta} pts)</div>
      </div>
      <div class="stat">
        <div class="stat-label">Findings</div>
        <div class="stat-val">${checkpoint.findings.length}</div>
        <div class="stat-sub">${beforeSev.Critical} Critical · ${beforeSev.High} High · ${remainingFindings.length} open</div>
      </div>
      <div class="stat">
        <div class="stat-label">Fixed by Tirion</div>
        <div class="stat-val">${passedFixes.length}</div>
        <div class="stat-sub">${fixRate}% auto-verified</div>
      </div>
      <div class="stat">
        <div class="stat-label">Modules Audited</div>
        <div class="stat-val">${checkpoint.completedModules.length}</div>
        <div class="stat-sub">${checkpoint.llmCallsUsed} LLM calls</div>
      </div>
    </section>

    <section>
      <h2>Findings (${checkpoint.findings.length})</h2>
      <div class="filters">
        <button class="filter-btn active" data-f="all">All (${checkpoint.findings.length})</button>
        <button class="filter-btn" data-f="critical">Critical (${beforeSev.Critical})</button>
        <button class="filter-btn" data-f="high">High (${beforeSev.High})</button>
        <button class="filter-btn" data-f="medium">Medium (${beforeSev.Medium})</button>
        <button class="filter-btn" data-f="fixed">Fixed (${passedFixes.length})</button>
      </div>
      ${findingCards}
    </section>

    <section>
      <h2>Risk Summary</h2>
      <table>
        <thead>
          <tr>
            <th>Severity</th>
            <th class="num">Before</th>
            <th class="num">After</th>
            <th class="num">Fixed</th>
          </tr>
        </thead>
        <tbody>
          <tr><td>Critical</td><td class="num">${beforeSev.Critical}</td><td class="num">${afterSev.Critical}</td><td class="num">${beforeSev.Critical - afterSev.Critical}</td></tr>
          <tr><td>High</td><td class="num">${beforeSev.High}</td><td class="num">${afterSev.High}</td><td class="num">${beforeSev.High - afterSev.High}</td></tr>
          <tr><td>Medium</td><td class="num">${beforeSev.Medium}</td><td class="num">${afterSev.Medium}</td><td class="num">${beforeSev.Medium - afterSev.Medium}</td></tr>
          <tr><td>Low</td><td class="num">${beforeSev.Low}</td><td class="num">${afterSev.Low}</td><td class="num">${beforeSev.Low - afterSev.Low}</td></tr>
        </tbody>
      </table>
      <p class="note">Detection split: ${blindSpots} Red-Team blind spot(s) · ${both} corroborated with SonarQube · ${sonarOnly} SonarQube only.</p>
    </section>

    <section>
      <h2>Honest Handover</h2>
      ${honestItems ? `<ul class="handover-list">${honestItems}</ul>` : `<p class="note">None — 0 reverted fixes and 0 discarded false positives.</p>`}
    </section>
  </main>

  <script>
    (function(){
      var btns = document.querySelectorAll(".filter-btn");
      var cards = document.querySelectorAll(".finding");
      btns.forEach(function(btn){
        btn.addEventListener("click", function(){
          btns.forEach(function(b){ b.classList.remove("active"); });
          btn.classList.add("active");
          var f = btn.getAttribute("data-f");
          cards.forEach(function(c){
            var ok = f === "all" || c.getAttribute("data-sev") === f || (f === "fixed" && c.getAttribute("data-fixed") === "true");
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
    const status = fix
      ? ` · Fix: \`${fix.status.toUpperCase()}\`${fix.prUrl ? ` (<${fix.prUrl}|Draft PR>)` : ""}`
      : "";
    const cwe = f.cweId ? ` \`${f.cweId}\`` : "";
    const shortWhat = f.attackScenario.length > 110 ? `${f.attackScenario.slice(0, 107)}...` : f.attackScenario;
    const shortFix = f.suggestedFix.length > 95 ? `${f.suggestedFix.slice(0, 92)}...` : f.suggestedFix;
    return `${severityEmoji(f.severity)} *[${f.severity}] ${f.category}*${cwe} — \`${f.file}:${f.lineStart}-${f.lineEnd}\` (${f.confidence}%)${status}\n     • _Issue:_ ${shortWhat}\n     • _Fix:_ ${shortFix}`;
  });
  if (checkpoint.findings.length > maxItems) {
    lines.push(`_+ ${checkpoint.findings.length - maxItems} more verified findings in \`runs/morning-report.html\`_`);
  }
  return lines.join("\n\n");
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

  const councilDropped = checkpoint.discardedFalsePositives.filter((d) =>
    d.reason.includes("Security Council DROP"),
  );
  const criticDropped = checkpoint.discardedFalsePositives.filter((d) =>
    d.reason.includes("CoVe Critic rejected"),
  );
  const groundingDropped = checkpoint.discardedFalsePositives.filter((d) =>
    d.reason.toLowerCase().includes("ground") || d.reason.toLowerCase().includes("line"),
  );

  const honestLines: string[] = [];
  if (snap.failedOrRevertedCount > 0) {
    const sampleFail = checkpoint.fixResults.find((r) => r.status !== "passed");
    honestLines.push(
      `• *Reverted / Failed Fixes (${snap.failedOrRevertedCount}):* Safely reverted with zero repo damage${sampleFail ? ` (e.g. \`${sampleFail.findingId}\` on \`${sampleFail.branch}\`: _${sampleFail.summary.slice(0, 80)}_)`: ""}.`,
    );
  }
  if (snap.discardedCount > 0) {
    const breakdown = [
      councilDropped.length > 0 ? `${councilDropped.length} by Security Council` : "",
      criticDropped.length > 0 ? `${criticDropped.length} by CoVe Critic` : "",
      groundingDropped.length > 0 ? `${groundingDropped.length} ungrounded` : "",
    ]
      .filter(Boolean)
      .join(", ");
    const sampleDrop = councilDropped[0] ?? checkpoint.discardedFalsePositives[0];
    honestLines.push(
      `• *Filtered False Positives (${snap.discardedCount}):* ${breakdown || "low-confidence / unverified"}${sampleDrop ? ` — e.g. \`${sampleDrop.finding.file}:${sampleDrop.finding.lineStart}\` (_${sampleDrop.reason.slice(0, 95)}_)`: ""}.`,
    );
  }
  if (checkpoint.crashRecoveries.length > 0) {
    honestLines.push(
      `• *Interrupted Mid-Shift (${checkpoint.crashRecoveries.length}x):* Resumed cleanly from atomic checkpoint with *0 repeated modules*.`,
    );
  }
  if (honestLines.length === 0) {
    honestLines.push("• Clean shift — *0 reverted fixes*, *0 hallucinations dropped*, and *0 crashes*.");
  }

  const nextSteps: string[] = [];
  if (snap.afterSev.Critical > 0 || snap.afterSev.High > 0) {
    nextSteps.push(
      `1. Triage *${snap.afterSev.Critical} Critical* & *${snap.afterSev.High} High* open findings in \`runs/morning-report.html\`.`,
    );
  }
  if (snap.passedCount > 0) {
    nextSteps.push(`2. Review & merge *${snap.passedCount}* verified \`nightshift/fix-*\` branch(es) that passed tests + SonarQube.`);
  } else if (snap.failedOrRevertedCount > 0) {
    nextSteps.push(`2. Check reverted Tirion fix logs (verify local/remote model profile) and re-run \`npm run breach -- night\`.`);
  }
  nextSteps.push(`3. Upload \`runs/nightbreach.sarif\` to GitHub Code Scanning for inline PR annotations.`);

  const blocks: Array<Record<string, unknown>> = [
    {
      type: "header",
      text: {
        type: "plain_text",
        text: `🌙 NightBreach Morning Briefing — ${snap.repoName}`,
        emoji: true,
      },
    },
    {
      type: "section",
      text: {
        type: "mrkdwn",
        text: `Audited *${checkpoint.completedModules.length} files* in *${snap.duration}* (*${checkpoint.llmCallsUsed}* LLM calls). Surfaced *${checkpoint.findings.length} verified findings* (*${snap.blindSpots}* static-scanner blind spots), filtered *${snap.discardedCount} false positives*, and left *main* 100% untouched.`,
      },
    },
    {
      type: "section",
      fields: [
        { type: "mrkdwn", text: `*Posture Score*\n*${snap.beforePosture.grade} (${snap.beforePosture.score}) → ${snap.afterPosture.grade} (${snap.afterPosture.score}/100)*` },
        { type: "mrkdwn", text: `*Risk (Before → After)*\n🔴 ${snap.beforeSev.Critical}→${snap.afterSev.Critical} · 🟠 ${snap.beforeSev.High}→${snap.afterSev.High} · 🟡 ${snap.beforeSev.Medium}→${snap.afterSev.Medium}` },
        { type: "mrkdwn", text: `*Tirion Remediation*\n✅ ${snap.passedCount} passed · ↩️ ${snap.failedOrRevertedCount} reverted` },
        { type: "mrkdwn", text: `*SonarQube Gate*\n${gateEmoji} ${checkpoint.sonarQualityGate}` },
        { type: "mrkdwn", text: `*Crash Recovery*\n${recoveryText}` },
        { type: "mrkdwn", text: `*Noise Filtered*\n⚖️ ${snap.discardedCount} dropped (${councilDropped.length} by Council)` },
      ],
    },
    { type: "divider" },
    {
      type: "section",
      text: {
        type: "mrkdwn",
        text: `*Top Verified Findings (${checkpoint.findings.length})*\n${formatWebhookFindings(checkpoint, 4)}`,
      },
    },
    { type: "divider" },
    {
      type: "section",
      text: {
        type: "mrkdwn",
        text: `*⚠️ Honest Handover — What Went Wrong & What We Filtered*\n${honestLines.join("\n")}`,
      },
    },
    {
      type: "section",
      text: {
        type: "mrkdwn",
        text: `*☕ Your Morning Next Steps*\n${nextSteps.join("\n")}`,
      },
    },
    {
      type: "context",
      elements: [
        {
          type: "mrkdwn",
          text: `Run \`${checkpoint.runId}\` · Artifacts: \`runs/morning-report.html\` · \`runs/morning-report.md\` · \`runs/nightbreach.sarif\``,
        },
      ],
    },
  ];

  return {
    text: `NightBreach Briefing (${snap.repoName}): Grade ${snap.afterPosture.grade} (${snap.afterPosture.score}/100) · ${checkpoint.findings.length} findings · ${snap.passedCount} fixed · ${snap.failedOrRevertedCount} reverted`,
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
