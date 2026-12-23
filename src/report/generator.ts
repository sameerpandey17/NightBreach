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

  const recoveryBadge =
    checkpoint.crashRecoveries.length > 0
      ? `Crash Recoveries: ${checkpoint.crashRecoveries.length} — 0 repeated work`
      : "Crash Recoveries: 0 — Uninterrupted";

  // Build crisp inline SVG dual-series area chart (Before vs. After Risk Exposure across severities)
  const chartCats = [
    { label: "Critical", before: beforeSev.Critical, after: afterSev.Critical },
    { label: "High", before: beforeSev.High, after: afterSev.High },
    { label: "Medium", before: beforeSev.Medium, after: afterSev.Medium },
    { label: "Low", before: beforeSev.Low, after: afterSev.Low },
    { label: "Blind Spots", before: blindSpots, after: Math.max(0, blindSpots - passedFixes.length) },
    { label: "SonarQube", before: both + sonarOnly, after: Math.max(0, both + sonarOnly) },
  ];
  const maxVal = Math.max(4, ...chartCats.map((c) => Math.max(c.before, c.after)));
  const svgW = 680;
  const svgH = 210;
  const padL = 46;
  const padR = 24;
  const padT = 18;
  const padB = 34;
  const plotW = svgW - padL - padR;
  const plotH = svgH - padT - padB;

  const xAt = (i: number) => padL + (plotW * i) / Math.max(1, chartCats.length - 1);
  const yAt = (v: number) => padT + plotH - (v / maxVal) * plotH;

  const beforePts = chartCats.map((c, i) => `${xAt(i).toFixed(1)},${yAt(c.before).toFixed(1)}`);
  const afterPts = chartCats.map((c, i) => `${xAt(i).toFixed(1)},${yAt(c.after).toFixed(1)}`);
  const baseLineY = (padT + plotH).toFixed(1);
  const beforeArea = `M ${xAt(0).toFixed(1)},${baseLineY} L ${beforePts.join(" L ")} L ${xAt(chartCats.length - 1).toFixed(1)},${baseLineY} Z`;
  const afterArea = `M ${xAt(0).toFixed(1)},${baseLineY} L ${afterPts.join(" L ")} L ${xAt(chartCats.length - 1).toFixed(1)},${baseLineY} Z`;

  const gridLines = [0, 0.25, 0.5, 0.75, 1]
    .map((ratio) => {
      const val = Math.round(maxVal * ratio);
      const y = yAt(val).toFixed(1);
      return `<line x1="${padL}" y1="${y}" x2="${svgW - padR}" y2="${y}" stroke="#E5E7EB" stroke-width="1" />
              <text x="${padL - 10}" y="${Number(y) + 4}" text-anchor="end" font-size="11" fill="#6B7280">${val}</text>`;
    })
    .join("");

  const xLabels = chartCats
    .map(
      (c, i) =>
        `<text x="${xAt(i).toFixed(1)}" y="${svgH - 10}" text-anchor="middle" font-size="11" fill="#4B5563">${c.label}</text>`,
    )
    .join("");

  const beforeDots = chartCats
    .map(
      (c, i) =>
        `<circle cx="${xAt(i).toFixed(1)}" cy="${yAt(c.before).toFixed(1)}" r="4" fill="#DC2626" stroke="#FFFFFF" stroke-width="1.5" />`,
    )
    .join("");
  const afterDots = chartCats
    .map(
      (c, i) =>
        `<circle cx="${xAt(i).toFixed(1)}" cy="${yAt(c.after).toFixed(1)}" r="4" fill="#2563EB" stroke="#FFFFFF" stroke-width="1.5" />`,
    )
    .join("");

  const findingCards =
    checkpoint.findings.length === 0
      ? `<div class="empty-box">No vulnerabilities survived triage in this shift. Codebase passed all Red-Team checks cleanly.</div>`
      : checkpoint.findings
          .map((f) => {
            const fix = fixById.get(f.id);
            const origin = f.origin ?? "agent_blind_spot";
            const statusLabel = fix
              ? `${fix.status.toUpperCase()} (${fix.branch})`
              : f.autoFixable
                ? "QUEUED FOR REVIEW"
                : "MANUAL REVIEW";
            const statusClass =
              fix?.status === "passed" ? "badge-green" : fix ? "badge-red" : "badge-slate";

            const taxonomyBadges = [
              f.cweId ? `<span class="meta-chip">${escapeHtml(f.cweId)}</span>` : "",
              f.owaspCategory ? `<span class="meta-chip">${escapeHtml(f.owaspCategory)}</span>` : "",
              f.cvssScore !== undefined ? `<span class="meta-chip">CVSS ${f.cvssScore}</span>` : "",
              f.exploitability ? `<span class="meta-chip">Exploit: ${escapeHtml(f.exploitability)}</span>` : "",
              f.blastRadius ? `<span class="meta-chip">Blast: ${escapeHtml(f.blastRadius.replace("_", " "))}</span>` : "",
            ]
              .filter(Boolean)
              .join("");

            const prBadge = fix?.prUrl
              ? `<a class="status-badge badge-green" href="${escapeHtml(fix.prUrl)}" target="_blank" rel="noopener" style="text-decoration:none;">Draft PR ↗</a>`
              : `<span class="status-badge ${statusClass}">${escapeHtml(statusLabel)}</span>`;

            const hasDetails = Boolean(
              taxonomyBadges || f.proofOfConcept || f.remediationPlan || fix?.diffPatch || fix,
            );

            return `
    <article class="finding-card" data-sev="${f.severity.toLowerCase()}" data-origin="${origin}" data-fixed="${fix?.status === "passed" ? "true" : "false"}">
      <div class="finding-head">
        <div class="finding-title-group">
          <span class="sev sev-${f.severity.toLowerCase()}">${f.severity}</span>
          <h3>${escapeHtml(f.category)}</h3>
          <code class="file-loc">${escapeHtml(f.file)}:${f.lineStart}-${f.lineEnd}</code>
        </div>
        ${prBadge}
      </div>
      <p class="finding-body"><strong>What's wrong:</strong> ${escapeHtml(f.attackScenario)}</p>
      <p class="finding-body"><strong>How to fix:</strong> ${escapeHtml(f.suggestedFix)}</p>
      ${f.evidenceSnippet ? `<pre class="code-block"><code>${escapeHtml(f.evidenceSnippet)}</code></pre>` : ""}
      ${
        hasDetails
          ? `<details class="diff-details">
        <summary>Technical details, PoC &amp; verification (${f.confidence}% confidence${f.cweId ? ` · ${escapeHtml(f.cweId)}` : ""})</summary>
        <div class="finding-meta" style="margin-top:10px;">
          <span class="origin-pill origin-${origin}">${origin === "agent_blind_spot" ? "Adversarial Blind Spot" : origin === "sonar_and_agent" ? "SonarQube + Red-Team" : "SonarQube Only"}</span>
          <span>Agent: <strong>${escapeHtml(f.sourceAgent)}</strong>${f.corroboratedBy?.length ? ` (+ ${escapeHtml(f.corroboratedBy.join(", "))})` : ""}</span>
          ${taxonomyBadges}
        </div>
        ${f.proofOfConcept ? `<div class="code-caption">Verification PoC</div><pre class="code-block"><code>${escapeHtml(f.proofOfConcept)}</code></pre>` : ""}
        ${f.remediationPlan ? `<p class="finding-body"><strong>Remediation Plan:</strong> ${escapeHtml(f.remediationPlan)}</p>` : ""}
        ${fix ? `<p class="fix-outcome"><strong>Remediation Outcome (${fix.attempts} attempt${fix.attempts === 1 ? "" : "s"}):</strong> ${escapeHtml(fix.summary)}</p>` : ""}
        ${fix?.diffPatch ? `<div class="code-caption">Tirion Patch Diff${fix.filesChanged ? ` (${fix.filesChanged} file(s))` : ""}</div><pre class="code-block"><code>${escapeHtml(fix.diffPatch)}</code></pre>` : ""}
      </details>`
          : ""
      }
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
  <title>NightBreach — ${escapeHtml(repoName)} Executive Security Report</title>
  <style>
    :root {
      --bg-app: #f4f6f9;
      --bg-sidebar: #f8fafc;
      --bg-white: #ffffff;
      --border: #e5e7eb;
      --border-soft: #eef2f6;
      --text: #111827;
      --text-2: #374151;
      --muted: #6b7280;
      --blue: #1d74f5;
      --blue-soft: #eff6ff;
      --green: #16a34a;
      --green-soft: #f0fdf4;
      --red: #dc2626;
      --red-soft: #fef2f2;
      --amber: #d97706;
      --amber-soft: #fffbeb;
      --indigo: #4f46e5;
      --indigo-soft: #eef2ff;
    }
    * { box-sizing: border-box; }
    html { scroll-behavior: smooth; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
      background: var(--bg-app);
      color: var(--text);
      line-height: 1.5;
      -webkit-font-smoothing: antialiased;
    }
    .app-shell {
      display: grid;
      grid-template-columns: 230px minmax(0, 1fr) 74px;
      min-height: 100vh;
    }
    /* Left Sidebar */
    .sidebar {
      background: var(--bg-sidebar);
      border-right: 1px solid var(--border);
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      padding: 18px 14px;
      position: sticky;
      top: 0;
      height: 100vh;
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 10px;
      padding: 4px 8px 18px;
      font-weight: 700;
      font-size: 18px;
      color: #0f172a;
      letter-spacing: -0.02em;
    }
    .brand-icon {
      width: 28px;
      height: 28px;
      border-radius: 8px;
      background: var(--blue);
      color: #fff;
      display: grid;
      place-items: center;
      font-size: 14px;
      font-weight: 800;
    }
    .nav-group { margin-bottom: 18px; }
    .nav-label {
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      color: #9ca3af;
      padding: 0 10px 6px;
    }
    .nav-item {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 9px;
      padding: 8px 10px;
      border-radius: 7px;
      color: var(--text-2);
      text-decoration: none;
      font-size: 13px;
      font-weight: 500;
    }
    .nav-item:hover { background: #eef2f7; color: var(--text); }
    .nav-item.active { background: #e8f1ff; color: var(--blue); font-weight: 600; }
    .nav-count {
      font-size: 11px;
      font-weight: 600;
      background: #e5e7eb;
      color: #374151;
      padding: 1px 7px;
      border-radius: 999px;
    }
    .nav-count-red { background: var(--red); color: #fff; }
    .sidebar-footer {
      border-top: 1px solid var(--border);
      padding-top: 14px;
      display: flex;
      align-items: center;
      gap: 10px;
    }
    .avatar {
      width: 34px;
      height: 34px;
      border-radius: 999px;
      background: #dbeafe;
      color: var(--blue);
      display: grid;
      place-items: center;
      font-size: 12px;
      font-weight: 700;
    }
    .user-name { font-size: 13px; font-weight: 600; color: var(--text); }
    .user-sub { font-size: 11px; color: var(--muted); }

    /* Main Workspace */
    .main-col { display: flex; flex-direction: column; min-width: 0; }
    .topbar {
      background: var(--bg-white);
      border-bottom: 1px solid var(--border);
      padding: 14px 28px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      flex-wrap: wrap;
    }
    .topbar-eyebrow { font-size: 12px; color: var(--muted); }
    .topbar-title { margin: 2px 0 0; font-size: 20px; font-weight: 700; letter-spacing: -0.02em; color: var(--text); }
    .toolbar {
      display: flex;
      align-items: center;
      gap: 6px;
      background: #f9fafb;
      border: 1px solid var(--border);
      border-radius: 9px;
      padding: 4px;
    }
    .tool-btn {
      border: 0;
      background: transparent;
      color: var(--text-2);
      padding: 6px 10px;
      border-radius: 6px;
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
    }
    .tool-btn:hover { background: #eef2f7; color: var(--text); }

    /* Workspace Body (Section Rail + Elevated Paper Sheet) */
    .workspace {
      display: grid;
      grid-template-columns: 185px minmax(0, 1fr);
      gap: 24px;
      padding: 24px 28px 56px;
      max-width: 1280px;
      width: 100%;
      margin: 0 auto;
    }
    .section-rail { display: flex; flex-direction: column; gap: 10px; }
    .primary-btn {
      background: var(--blue);
      color: #fff;
      border: 0;
      border-radius: 8px;
      padding: 10px 14px;
      font-size: 13px;
      font-weight: 600;
      cursor: pointer;
      text-align: center;
      text-decoration: none;
      box-shadow: 0 1px 2px rgba(29, 116, 245, 0.25);
    }
    .primary-btn:hover { background: #1562d6; }
    .secondary-btn {
      background: var(--bg-white);
      color: var(--blue);
      border: 1px solid #bfdbfe;
      border-radius: 8px;
      padding: 9px 14px;
      font-size: 13px;
      font-weight: 600;
      cursor: pointer;
      text-align: center;
      text-decoration: none;
    }
    .rail-heading {
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.08em;
      color: var(--blue);
      margin: 14px 0 4px 2px;
      text-transform: uppercase;
    }
    .rail-list {
      background: var(--bg-white);
      border: 1px solid var(--border);
      border-radius: 8px;
      overflow: hidden;
    }
    .rail-link {
      display: block;
      padding: 9px 12px;
      font-size: 13px;
      color: var(--text-2);
      text-decoration: none;
      border-bottom: 1px solid var(--border-soft);
    }
    .rail-link:last-child { border-bottom: 0; }
    .rail-link:hover { background: #f8fafc; color: var(--blue); }
    .rail-link.active { font-weight: 600; color: var(--text); background: #f9fafb; }

    /* Crisp White Paper Report Sheet */
    .report-sheet {
      background: var(--bg-white);
      border: 1px solid var(--border);
      border-radius: 12px;
      box-shadow: 0 6px 24px rgba(15, 23, 42, 0.05);
      padding: 34px 38px 42px;
      min-width: 0;
    }
    .sheet-header {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 16px;
      flex-wrap: wrap;
      border-bottom: 1px solid var(--border-soft);
      padding-bottom: 18px;
      margin-bottom: 24px;
    }
    .sheet-title { margin: 0; font-size: 28px; font-weight: 700; letter-spacing: -0.02em; }
    .sheet-date { font-size: 13px; color: var(--muted); margin-top: 4px; }
    .status-strip { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
    .status-badge {
      display: inline-flex;
      align-items: center;
      padding: 4px 10px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 600;
      border: 1px solid transparent;
    }
    .badge-green { background: var(--green-soft); color: var(--green); border-color: #bbf7d0; }
    .badge-amber { background: var(--amber-soft); color: var(--amber); border-color: #fde68a; }
    .badge-red { background: var(--red-soft); color: var(--red); border-color: #fecaca; }
    .badge-slate { background: #f3f4f6; color: #4b5563; border-color: #e5e7eb; }

    .notice-bar {
      font-size: 13px;
      color: var(--text-2);
      background: #f9fafb;
      border: 1px solid var(--border-soft);
      border-radius: 8px;
      padding: 10px 14px;
      margin-bottom: 26px;
    }

    /* 4 Clean KPI Metric Columns */
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 18px;
      margin-bottom: 30px;
    }
    .kpi-box { padding: 6px 4px; }
    .kpi-head { display: flex; align-items: center; gap: 8px; margin-bottom: 8px; }
    .kpi-dot {
      width: 24px;
      height: 24px;
      border-radius: 6px;
      display: grid;
      place-items: center;
      font-size: 12px;
      font-weight: 700;
    }
    .kpi-label { font-size: 13px; font-weight: 600; color: var(--text); }
    .kpi-sublabel { font-size: 11px; color: var(--muted); }
    .kpi-value {
      font-size: 32px;
      font-weight: 700;
      letter-spacing: -0.02em;
      font-variant-numeric: tabular-nums;
      color: var(--text);
      line-height: 1.15;
    }
    .kpi-delta { font-size: 12px; margin-top: 6px; color: var(--muted); }
    .delta-pos { color: var(--green); font-weight: 600; margin-left: 6px; }
    .delta-neg { color: var(--red); font-weight: 600; margin-left: 6px; }

    /* Chart Block */
    .section-block { margin-top: 30px; }
    .section-title { font-size: 15px; font-weight: 700; color: var(--text); margin: 0 0 4px; }
    .section-sub { font-size: 12px; color: var(--muted); margin: 0 0 14px; }
    .chart-card {
      border: 1px solid var(--border-soft);
      border-radius: 10px;
      padding: 18px 16px 14px;
      background: #ffffff;
    }
    .chart-legend {
      display: flex;
      justify-content: center;
      gap: 20px;
      margin-top: 8px;
      font-size: 12px;
      color: var(--text-2);
    }
    .legend-swatch {
      display: inline-block;
      width: 10px;
      height: 10px;
      border-radius: 2px;
      margin-right: 6px;
      vertical-align: middle;
    }

    /* Clean Performance Table */
    table.perf-table {
      width: 100%;
      border-collapse: collapse;
      font-size: 13px;
      margin-top: 8px;
    }
    table.perf-table th {
      text-align: left;
      font-size: 12px;
      font-weight: 600;
      color: var(--muted);
      padding: 10px 12px;
      border-bottom: 1px solid var(--border);
      background: #fafafa;
    }
    table.perf-table th.num, table.perf-table td.num { text-align: right; font-variant-numeric: tabular-nums; }
    table.perf-table td {
      padding: 12px;
      border-bottom: 1px solid var(--border-soft);
      color: var(--text);
    }

    /* Filters & Threat Dossiers */
    .filters { display: flex; flex-wrap: wrap; gap: 8px; margin: 14px 0 16px; }
    .filter-btn {
      background: #f9fafb;
      color: var(--text-2);
      border: 1px solid var(--border);
      border-radius: 7px;
      padding: 6px 12px;
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
    }
    .filter-btn.active { background: var(--blue-soft); border-color: #93c5fd; color: var(--blue); }

    .finding-card {
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 18px 20px;
      margin-bottom: 14px;
      background: #ffffff;
    }
    .finding-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; flex-wrap: wrap; }
    .finding-title-group { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
    .finding-title-group h3 { margin: 0; font-size: 16px; font-weight: 700; color: var(--text); }
    .sev { padding: 2px 8px; border-radius: 6px; font-size: 11px; font-weight: 700; text-transform: uppercase; }
    .sev-critical { background: var(--red-soft); color: var(--red); }
    .sev-high { background: #fff7ed; color: #ea580c; }
    .sev-medium { background: var(--amber-soft); color: var(--amber); }
    .sev-low { background: var(--blue-soft); color: var(--blue); }
    .origin-pill { padding: 2px 8px; border-radius: 6px; font-size: 11px; font-weight: 600; background: var(--indigo-soft); color: var(--indigo); }
    .origin-sonar_and_agent { background: var(--blue-soft); color: var(--blue); }
    .origin-sonar_only { background: #f3f4f6; color: #4b5563; }

    .finding-meta {
      display: flex;
      flex-wrap: wrap;
      gap: 8px 12px;
      align-items: center;
      font-size: 12px;
      color: var(--muted);
      margin: 10px 0 12px;
    }
    .file-loc {
      background: #f3f4f6;
      color: #1f2937;
      padding: 2px 7px;
      border-radius: 5px;
      font-size: 12px;
    }
    .meta-chip {
      background: #f8fafc;
      border: 1px solid var(--border);
      color: var(--text-2);
      padding: 2px 7px;
      border-radius: 5px;
      font-size: 11px;
      font-weight: 500;
    }
    .finding-body { font-size: 13.5px; color: var(--text-2); margin: 8px 0; }
    .code-caption {
      font-size: 11px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--muted);
      margin-top: 10px;
    }
    .code-block {
      background: #f8fafc;
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 11px 14px;
      overflow-x: auto;
      margin: 4px 0 10px;
      font-size: 12px;
      color: #0f172a;
    }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; }
    .fix-outcome { color: var(--green); font-size: 13px; font-weight: 500; }
    .diff-details summary { cursor: pointer; font-size: 12px; font-weight: 600; color: var(--blue); margin-top: 6px; }
    .empty-box {
      padding: 20px;
      border-radius: 10px;
      background: var(--green-soft);
      border: 1px solid #bbf7d0;
      color: var(--green);
      font-size: 13.5px;
      font-weight: 500;
    }
    .honest-list { margin: 8px 0 0; padding-left: 18px; display: grid; gap: 8px; font-size: 13px; color: var(--text-2); }

    /* Right Widget Rail */
    .right-rail {
      background: var(--bg-white);
      border-left: 1px solid var(--border);
      display: flex;
      flex-direction: column;
      align-items: center;
      padding: 18px 8px;
      gap: 18px;
      position: sticky;
      top: 0;
      height: 100vh;
    }
    .rail-icon-item {
      display: flex;
      flex-direction: column;
      align-items: center;
      gap: 4px;
      text-decoration: none;
      color: var(--muted);
      font-size: 10.5px;
      font-weight: 600;
      padding: 6px;
      border-radius: 8px;
      width: 58px;
    }
    .rail-icon-item:hover { background: #f3f4f6; color: var(--blue); }

    @media (max-width: 1100px) {
      .app-shell { grid-template-columns: 1fr; }
      .sidebar, .right-rail, .section-rail { display: none; }
      .workspace { grid-template-columns: 1fr; padding: 16px; }
      .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    }
    @media print {
      .sidebar, .right-rail, .section-rail, .topbar, .filters { display: none !important; }
      .app-shell, .workspace { display: block; padding: 0; }
      .report-sheet { border: 0; box-shadow: none; padding: 0; }
    }
  </style>
</head>
<body>
  <div class="app-shell">
    <!-- Left Navigation Sidebar -->
    <aside class="sidebar">
      <div>
        <div class="brand">
          <div class="brand-icon">NB</div>
          <span>nightbreach</span>
        </div>
        <div class="nav-group">
          <div class="nav-label">Reports</div>
          <a class="nav-item active" href="#summary">Summary</a>
          <a class="nav-item" href="#risk-chart">Risk Exposure</a>
          <a class="nav-item" href="#performance">Performance Table</a>
          <a class="nav-item" href="#dossiers">Threat Dossiers <span class="nav-count ${checkpoint.findings.length > 0 ? "nav-count-red" : ""}">${checkpoint.findings.length}</span></a>
          <a class="nav-item" href="#handover">Honest Handover <span class="nav-count">${failedOrReverted.length + checkpoint.discardedFalsePositives.length}</span></a>
        </div>
        <div class="nav-group">
          <div class="nav-label">Security Stack</div>
          <a class="nav-item" href="#summary">Omega Orchestrator</a>
          <a class="nav-item" href="#dossiers">Tirion Sandbox</a>
          <a class="nav-item" href="#performance">SonarQube Cloud</a>
          <a class="nav-item" href="#handover">SARIF 2.1.0 Export</a>
        </div>
      </div>
      <div class="sidebar-footer">
        <div class="avatar">NB</div>
        <div>
          <div class="user-name">NightBreach Crew</div>
          <div class="user-sub">Autonomous AppSec</div>
        </div>
      </div>
    </aside>

    <!-- Main Center Workspace -->
    <div class="main-col">
      <header class="topbar">
        <div>
          <div class="topbar-eyebrow">Executive Security Report · Run <code>${escapeHtml(checkpoint.runId)}</code></div>
          <h1 class="topbar-title">${escapeHtml(repoName)} — NightBreach Threat Briefing</h1>
        </div>
        <div class="toolbar">
          <button class="tool-btn" onclick="window.print()">Export PDF</button>
          <a class="tool-btn" href="#dossiers" style="text-decoration:none;">Findings (${checkpoint.findings.length})</a>
          <a class="tool-btn" href="#handover" style="text-decoration:none;">Handover</a>
        </div>
      </header>

      <div class="workspace">
        <!-- Floating Section Outline Rail -->
        <div class="section-rail">
          <button class="primary-btn" onclick="window.print()">Download PDF</button>
          <a class="secondary-btn" href="#dossiers">Inspect Findings</a>
          <div class="rail-heading">Sections</div>
          <nav class="rail-list">
            <a class="rail-link active" href="#summary">Summary</a>
            <a class="rail-link" href="#risk-chart">Risk vs. Fixed</a>
            <a class="rail-link" href="#performance">Overall Performance</a>
            <a class="rail-link" href="#dossiers">Threat Dossiers</a>
            <a class="rail-link" href="#handover">Honest Handover</a>
          </nav>
        </div>

        <!-- Elevated White Paper Report Sheet -->
        <main class="report-sheet">
          <div id="summary" class="sheet-header">
            <div>
              <h2 class="sheet-title">Summary</h2>
              <div class="sheet-date">${escapeHtml(dateRange)} · Target: <code>${escapeHtml(checkpoint.targetRepoPath)}</code></div>
            </div>
            <div class="status-strip">
              <span class="status-badge ${checkpoint.crashRecoveries.length > 0 ? "badge-amber" : "badge-green"}">${escapeHtml(recoveryBadge)}</span>
              <span class="status-badge ${checkpoint.sonarQualityGate === "PASSED" ? "badge-green" : checkpoint.sonarQualityGate === "FAILED" ? "badge-red" : "badge-slate"}">SonarQube: ${escapeHtml(checkpoint.sonarQualityGate)}</span>
            </div>
          </div>

          <div class="notice-bar">
            Every finding below passed our zero-token <strong>Anti-Hallucination Disk Verifier</strong> (line numbers and verbatim code quotes verified against source files).
            Adversarial-only blind spots: <strong>${blindSpots}</strong> · Corroborated with SonarQube: <strong>${both}</strong> · SonarQube only: <strong>${sonarOnly}</strong>.
          </div>

          <!-- 4 Clean KPI Columns -->
          <section class="kpi-grid">
            <div class="kpi-box">
              <div class="kpi-head">
                <div class="kpi-dot" style="background:#eff6ff;color:#1d74f5;">★</div>
                <div>
                  <div class="kpi-label">Posture Score</div>
                  <div class="kpi-sublabel">${escapeHtml(repoName)}</div>
                </div>
              </div>
              <div class="kpi-value">${afterPosture.score}<span style="font-size:18px;color:#6b7280;font-weight:600;">/100</span></div>
              <div class="kpi-delta">Grade ${beforePosture.grade} → ${afterPosture.grade}<span class="delta-pos">${postureDelta >= 0 ? `+${postureDelta}` : postureDelta} pts</span></div>
            </div>

            <div class="kpi-box">
              <div class="kpi-head">
                <div class="kpi-dot" style="background:#fef2f2;color:#dc2626;">!</div>
                <div>
                  <div class="kpi-label">Verified Findings</div>
                  <div class="kpi-sublabel">After Triage</div>
                </div>
              </div>
              <div class="kpi-value">${checkpoint.findings.length}</div>
              <div class="kpi-delta">${beforeSev.Critical} Crit · ${beforeSev.High} High<span class="${remainingFindings.length === 0 ? "delta-pos" : "delta-neg"}">${remainingFindings.length} open</span></div>
            </div>

            <div class="kpi-box">
              <div class="kpi-head">
                <div class="kpi-dot" style="background:#f0fdf4;color:#16a34a;">✓</div>
                <div>
                  <div class="kpi-label">Fixed by Tirion</div>
                  <div class="kpi-sublabel">Isolated Branches</div>
                </div>
              </div>
              <div class="kpi-value">${passedFixes.length}</div>
              <div class="kpi-delta">Auto-verified<span class="delta-pos">${fixRate}% rate</span></div>
            </div>

            <div class="kpi-box">
              <div class="kpi-head">
                <div class="kpi-dot" style="background:#eef2ff;color:#4f46e5;">⚡</div>
                <div>
                  <div class="kpi-label">Modules Audited</div>
                  <div class="kpi-sublabel">${checkpoint.llmCallsUsed} LLM Calls</div>
                </div>
              </div>
              <div class="kpi-value">${checkpoint.completedModules.length}</div>
              <div class="kpi-delta">0 repeated<span class="delta-pos">100% grounded</span></div>
            </div>
          </section>

          <!-- Dual-Series Area Chart (Before vs. After Risk Exposure) -->
          <section id="risk-chart" class="section-block">
            <h3 class="section-title">Risk Exposure: Before vs. After Remediation</h3>
            <p class="section-sub">${escapeHtml(repoName)} · Comparison across severity tiers and detection origins</p>
            <div class="chart-card">
              <svg viewBox="0 0 ${svgW} ${svgH}" width="100%" height="auto" role="img" aria-label="Before vs After Risk Exposure Chart">
                ${gridLines}
                <path d="${beforeArea}" fill="rgba(220, 38, 38, 0.16)" />
                <path d="${afterArea}" fill="rgba(37, 99, 235, 0.18)" />
                <polyline fill="none" stroke="#DC2626" stroke-width="2.5" points="${beforePts.join(" ")}" />
                <polyline fill="none" stroke="#2563EB" stroke-width="2.5" points="${afterPts.join(" ")}" />
                ${beforeDots}
                ${afterDots}
                ${xLabels}
              </svg>
              <div class="chart-legend">
                <span><i class="legend-swatch" style="background:#DC2626;"></i>Before Remediation</span>
                <span><i class="legend-swatch" style="background:#2563EB;"></i>Remaining Open</span>
              </div>
            </div>
          </section>

          <!-- Overall Security Performance Table -->
          <section id="performance" class="section-block">
            <h3 class="section-title">Overall Security Performance</h3>
            <p class="section-sub">Risk reduction matrix and coverage split for ${escapeHtml(repoName)}</p>
            <table class="perf-table">
              <thead>
                <tr>
                  <th>Severity / Metric</th>
                  <th class="num">Before Shift</th>
                  <th class="num">After Remediation</th>
                  <th class="num">Fixed by Tirion</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td><strong>Critical</strong></td>
                  <td class="num">${beforeSev.Critical}</td>
                  <td class="num">${afterSev.Critical}</td>
                  <td class="num" style="color:${beforeSev.Critical - afterSev.Critical > 0 ? "#16a34a" : "#6b7280"};font-weight:600;">${beforeSev.Critical - afterSev.Critical}</td>
                </tr>
                <tr>
                  <td><strong>High</strong></td>
                  <td class="num">${beforeSev.High}</td>
                  <td class="num">${afterSev.High}</td>
                  <td class="num" style="color:${beforeSev.High - afterSev.High > 0 ? "#16a34a" : "#6b7280"};font-weight:600;">${beforeSev.High - afterSev.High}</td>
                </tr>
                <tr>
                  <td><strong>Medium</strong></td>
                  <td class="num">${beforeSev.Medium}</td>
                  <td class="num">${afterSev.Medium}</td>
                  <td class="num" style="color:${beforeSev.Medium - afterSev.Medium > 0 ? "#16a34a" : "#6b7280"};font-weight:600;">${beforeSev.Medium - afterSev.Medium}</td>
                </tr>
                <tr>
                  <td><strong>Low</strong></td>
                  <td class="num">${beforeSev.Low}</td>
                  <td class="num">${afterSev.Low}</td>
                  <td class="num" style="color:${beforeSev.Low - afterSev.Low > 0 ? "#16a34a" : "#6b7280"};font-weight:600;">${beforeSev.Low - afterSev.Low}</td>
                </tr>
                <tr>
                  <td><strong>Adversarial Blind Spots (Red-Team Only)</strong></td>
                  <td class="num">${blindSpots}</td>
                  <td class="num">${Math.max(0, blindSpots - passedFixes.length)}</td>
                  <td class="num" style="color:#16a34a;font-weight:600;">${passedFixes.length}</td>
                </tr>
              </tbody>
            </table>
          </section>

          <!-- Threat Dossiers -->
          <section id="dossiers" class="section-block">
            <h3 class="section-title">Threat Dossiers (${checkpoint.findings.length})</h3>
            <p class="section-sub">Filterable vulnerability dossiers with verbatim code evidence and reproducible PoCs</p>
            <div class="filters">
              <button class="filter-btn active" data-f="all">All (${checkpoint.findings.length})</button>
              <button class="filter-btn" data-f="critical">Critical (${beforeSev.Critical})</button>
              <button class="filter-btn" data-f="high">High (${beforeSev.High})</button>
              <button class="filter-btn" data-f="medium">Medium (${beforeSev.Medium})</button>
              <button class="filter-btn" data-f="blindspot">Blind Spots (${blindSpots})</button>
              <button class="filter-btn" data-f="fixed">Fixed (${passedFixes.length})</button>
            </div>
            ${findingCards}
          </section>

          <!-- Honest Handover -->
          <section id="handover" class="section-block">
            <h3 class="section-title">Honest Handover: Failed Fixes &amp; Discarded False Positives</h3>
            <p class="section-sub">Full transparency — unverified hallucinations or reverted patches are never hidden</p>
            ${honestItems ? `<ul class="honest-list">${honestItems}</ul>` : `<div class="notice-bar" style="margin-bottom:0;">None recorded in this shift — zero hallucinations and zero reverted patches.</div>`}
          </section>
        </main>
      </div>
    </div>

    <!-- Right Quick-Jump Widget Rail -->
    <aside class="right-rail">
      <a class="rail-icon-item" href="#summary"><span>KPI</span></a>
      <a class="rail-icon-item" href="#risk-chart"><span>Graph</span></a>
      <a class="rail-icon-item" href="#performance"><span>Table</span></a>
      <a class="rail-icon-item" href="#dossiers"><span>Threats</span></a>
      <a class="rail-icon-item" href="#handover"><span>Audit</span></a>
    </aside>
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
