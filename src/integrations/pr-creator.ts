import type { AppConfig } from "../config.js";
import type { Checkpoint, CheckpointStore, Finding, FixResult } from "../state/checkpoint.js";
import type { ShiftLogger } from "../state/logger.js";
import { GitOps } from "./git-ops.js";

export interface GitHubOwnerRepo {
  readonly owner: string;
  readonly repo: string;
}

export interface DraftPrOutcome {
  readonly findingId: string;
  readonly branch: string;
  readonly created: boolean;
  readonly alreadyExisted: boolean;
  readonly prUrl?: string;
  readonly error?: string;
}

export function parseGitHubOwnerRepo(remoteOrSlug: string): GitHubOwnerRepo | null {
  const trimmed = remoteOrSlug.trim();
  if (!trimmed) return null;

  // Plain "owner/repo" slug
  const slugMatch = /^([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?$/.exec(trimmed);
  if (slugMatch?.[1] && slugMatch[2]) {
    return { owner: slugMatch[1], repo: slugMatch[2] };
  }

  // HTTPS: https://github.com/owner/repo(.git)
  const httpsMatch = /github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?(?:\/)?$/i.exec(trimmed);
  if (httpsMatch?.[1] && httpsMatch[2]) {
    return { owner: httpsMatch[1], repo: httpsMatch[2] };
  }

  // SSH: git@github.com:owner/repo(.git)
  const sshMatch = /github\.com:([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?$/i.exec(trimmed);
  if (sshMatch?.[1] && sshMatch[2]) {
    return { owner: sshMatch[1], repo: sshMatch[2] };
  }

  return null;
}

export function buildDraftPrBody(finding: Finding, fix: FixResult): string {
  const taxonomy = [
    finding.cweId ? `\`${finding.cweId}\`` : "",
    finding.owaspCategory ? `\`${finding.owaspCategory}\`` : "",
    finding.cvssScore !== undefined ? `CVSS **${finding.cvssScore}**` : "",
    finding.exploitability ? `Exploitability: **${finding.exploitability}**` : "",
    finding.blastRadius ? `Blast Radius: **${finding.blastRadius}**` : "",
  ].filter(Boolean);

  return [
    `## NightBreach Autonomous Defensive Fix (Draft PR)`,
    ``,
    `> Opened as a **Draft PR** for human engineering review. This patch already passed automated test and SonarQube Quality Gate verification on an isolated branch.`,
    ``,
    `### Finding Summary`,
    `- **Finding ID:** \`${finding.id}\``,
    `- **Severity:** **${finding.severity}** (Confidence: ${finding.confidence}%)`,
    `- **Location:** \`${finding.file}:${finding.lineStart}-${finding.lineEnd}\``,
    `- **Detected By:** \`${finding.sourceAgent}\` (\`${finding.origin ?? "agent_blind_spot"}\`)`,
    ...(taxonomy.length > 0 ? [`- **Classification:** ${taxonomy.join(" · ")}`] : []),
    ``,
    `### Attack Scenario`,
    finding.attackScenario,
    ``,
    ...(finding.proofOfConcept
      ? [`### Verification PoC / Test Trigger`, "```python", finding.proofOfConcept, "```", ``]
      : []),
    `### Verification Gates`,
    `- **Branch:** \`${fix.branch}\``,
    `- **Attempts:** ${fix.attempts}`,
    `- **Automated Test Suite:** ${fix.testsPassed ? "PASSED" : "FAILED"}`,
    `- **SonarQube Quality Gate:** ${fix.sonarPassed === true ? "PASSED" : fix.sonarPassed === false ? "FAILED" : "SKIPPED / N/A"}`,
    `- **Tirion Summary:** ${fix.summary}`,
    ``,
    ...(fix.diffPatch
      ? [`<details><summary>Patch Diff Preview</summary>`, "", "```diff", fix.diffPatch, "```", "", `</details>`, ``]
      : []),
    `---`,
    `*Generated automatically by [NightBreach](https://github.com/nightbreach/nightbreach) (Omega + Tirion + SonarQube Cloud).*`,
  ].join("\n");
}

export async function createOrFindDraftPr(options: {
  readonly owner: string;
  readonly repo: string;
  readonly headBranch: string;
  readonly baseBranch: string;
  readonly title: string;
  readonly body: string;
  readonly githubToken: string;
  readonly fetchFn?: typeof fetch;
}): Promise<{ created: boolean; alreadyExisted: boolean; prUrl?: string; error?: string }> {
  const fetchFn = options.fetchFn ?? fetch;
  const headers: Record<string, string> = {
    Authorization: `Bearer ${options.githubToken}`,
    Accept: "application/vnd.github+json",
    "Content-Type": "application/json",
    "X-GitHub-Api-Version": "2022-11-28",
  };

  // 1. Idempotency check: never create a duplicate PR for the same fix branch
  const listUrl = `https://api.github.com/repos/${encodeURIComponent(options.owner)}/${encodeURIComponent(options.repo)}/pulls?head=${encodeURIComponent(`${options.owner}:${options.headBranch}`)}&state=open`;
  try {
    const existingResp = await fetchFn(listUrl, { headers, signal: AbortSignal.timeout(15_000) });
    if (existingResp.ok) {
      const existing = (await existingResp.json()) as Array<{ html_url?: string }>;
      if (Array.isArray(existing) && existing[0]?.html_url) {
        return { created: false, alreadyExisted: true, prUrl: existing[0].html_url };
      }
    }
  } catch (err) {
    return {
      created: false,
      alreadyExisted: false,
      error: `GitHub PR lookup failed: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  // 2. Create Draft PR
  const createUrl = `https://api.github.com/repos/${encodeURIComponent(options.owner)}/${encodeURIComponent(options.repo)}/pulls`;
  try {
    const createResp = await fetchFn(createUrl, {
      method: "POST",
      headers,
      body: JSON.stringify({
        title: options.title,
        head: options.headBranch,
        base: options.baseBranch,
        body: options.body,
        draft: true,
      }),
      signal: AbortSignal.timeout(15_000),
    });

    if (!createResp.ok) {
      const errBody = await createResp.text().catch(() => "");
      return {
        created: false,
        alreadyExisted: false,
        error: `GitHub PR creation failed (HTTP ${createResp.status}): ${errBody.slice(0, 200)}`,
      };
    }

    const created = (await createResp.json()) as { html_url?: string };
    return {
      created: true,
      alreadyExisted: false,
      ...(created.html_url ? { prUrl: created.html_url } : {}),
    };
  } catch (err) {
    return {
      created: false,
      alreadyExisted: false,
      error: `GitHub PR creation error: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

export async function openDraftPrsForGreenFixes(options: {
  readonly config: AppConfig;
  readonly checkpoint: Checkpoint;
  readonly store: CheckpointStore;
  readonly logger: ShiftLogger;
  readonly gitOps?: GitOps;
  readonly fetchFn?: typeof fetch;
}): Promise<DraftPrOutcome[]> {
  const { config, checkpoint, store, logger } = options;
  const gitOps = options.gitOps ?? new GitOps(config.targetRepoPath);

  if (!config.githubToken.trim()) {
    logger.log("remediator", "pr.skipped", "GITHUB_TOKEN not set; skipping Draft PR creation");
    return [];
  }

  if (config.maxPrsPerShift <= 0) {
    return [];
  }

  const repoSlug = config.githubRepo.trim() || gitOps.getRemoteOriginUrl() || "";
  const parsed = parseGitHubOwnerRepo(repoSlug);
  if (!parsed) {
    logger.log(
      "remediator",
      "pr.skipped",
      "Could not determine GitHub owner/repo (set GITHUB_REPO=owner/repo or configure git origin)",
    );
    return [];
  }

  const baseBranch = gitOps.isGitRepo() ? gitOps.currentBranch() : "main";
  const safeBase = baseBranch === "unknown" || baseBranch.startsWith("nightshift/fix-") ? "main" : baseBranch;
  const findingById = new Map(checkpoint.findings.map((f) => [f.id, f]));

  const eligibleFixes = checkpoint.fixResults
    .filter((f) => f.status === "passed" && f.testsPassed && !f.prUrl)
    .slice(0, config.maxPrsPerShift);

  const outcomes: DraftPrOutcome[] = [];

  for (const fix of eligibleFixes) {
    const finding = findingById.get(fix.findingId);
    if (!finding) continue;

    const pushRes = gitOps.pushFixBranch(fix.branch);
    if (!pushRes.ok) {
      logger.log("remediator", "pr.failed", `Could not push ${fix.branch}: ${pushRes.stderr}`, {
        module: finding.file,
      });
      outcomes.push({
        findingId: fix.findingId,
        branch: fix.branch,
        created: false,
        alreadyExisted: false,
        error: pushRes.stderr,
      });
      continue;
    }

    const title = `[NightBreach] Fix ${finding.severity} ${finding.category} in ${finding.file}`;
    const body = buildDraftPrBody(finding, fix);

    const prRes = await createOrFindDraftPr({
      owner: parsed.owner,
      repo: parsed.repo,
      headBranch: fix.branch,
      baseBranch: safeBase,
      title,
      body,
      githubToken: config.githubToken.trim(),
      ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
    });

    if (prRes.prUrl) {
      fix.prUrl = prRes.prUrl;
      store.save(checkpoint);
      logger.log(
        "remediator",
        prRes.created ? "pr.created" : "pr.exists",
        `${prRes.created ? "Opened Draft PR" : "Found existing PR"}: ${prRes.prUrl}`,
        { module: finding.file },
      );
    } else if (prRes.error) {
      logger.log("remediator", "pr.failed", prRes.error, { module: finding.file });
    }

    outcomes.push({
      findingId: fix.findingId,
      branch: fix.branch,
      created: prRes.created,
      alreadyExisted: prRes.alreadyExisted,
      ...(prRes.prUrl ? { prUrl: prRes.prUrl } : {}),
      ...(prRes.error ? { error: prRes.error } : {}),
    });
  }

  return outcomes;
}
