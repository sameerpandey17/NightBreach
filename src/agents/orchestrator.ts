import type {
  BlastRadius,
  DiscardedFinding,
  Exploitability,
  Finding,
  Severity,
} from "../state/checkpoint.js";
import type { SonarIssue } from "../integrations/sonarqube.js";
import type { ScannedModule } from "../integrations/repo-scanner.js";
import type { ModuleGrepSignals } from "../integrations/static-analyzer.js";
import type { AuditorAgentId } from "./auditors.js";

export interface AgentRoutingDecision {
  readonly file: string;
  readonly agents: readonly AuditorAgentId[];
  readonly skipped: boolean;
  readonly reason: string;
}

const HIGH_RISK_API_PATH_RE =
  /(?:^|\/)(?:api|routes?|routers?|controllers?|handlers?|endpoints?|views?|middleware|webhooks?)\//i;
const HIGH_RISK_CONFIG_PATH_RE =
  /(?:^|\/)(?:config|settings|security|secrets?|constants)(?:\.[^/]+)?$/i;
const TRIVIAL_INIT_FILE_RE = /(?:^|\/)__init__\.py$/i;

/**
 * Smart Orchestrator Router: inspects a module's language, routes, grep signals,
 * and SonarQube issues to dispatch ONLY the specialized agents that matter —
 * saving 40-65% of LLM tokens on boilerplate/unrelated files.
 * High-risk API/route and config/settings modules are never skipped.
 */
export function routeAgentsForModule(
  module: ScannedModule,
  signals: ModuleGrepSignals | undefined,
  moduleSonarIssues: readonly SonarIssue[],
): AgentRoutingDecision {
  if (signals?.isTestFile) {
    return {
      file: module.relativePath,
      agents: [],
      skipped: true,
      reason: "Test file skipped by orchestrator router (0 LLM tokens spent)",
    };
  }

  const isTrivialInit = TRIVIAL_INIT_FILE_RE.test(module.relativePath) && module.lineCount <= 5;
  const isHighRiskApi = !isTrivialInit && HIGH_RISK_API_PATH_RE.test(module.relativePath);
  const isHighRiskConfig = !isTrivialInit && HIGH_RISK_CONFIG_PATH_RE.test(module.relativePath);

  if (signals?.isBoilerplateOnly && moduleSonarIssues.length === 0 && !isHighRiskApi && !isHighRiskConfig) {
    return {
      file: module.relativePath,
      agents: [],
      skipped: true,
      reason: "Boilerplate/low-risk file with no routes, sinks, or SonarQube issues (0 LLM tokens spent)",
    };
  }

  const selected = new Set<AuditorAgentId>();
  if (module.routes.length > 0 || signals?.hasAuthSignals || isHighRiskApi) {
    selected.add("auth-auditor");
  }
  if (signals?.hasInputSinkSignals || moduleSonarIssues.length > 0 || isHighRiskApi) {
    selected.add("input-auditor");
  }
  if (signals?.hasConfigPostureSignals || isHighRiskConfig) {
    selected.add("config-auditor");
  }

  // Fallback if signals weren't precomputed: run full 3-agent crew
  if (selected.size === 0) {
    return {
      file: module.relativePath,
      agents: ["auth-auditor", "input-auditor", "config-auditor"],
      skipped: false,
      reason: "Default full-crew dispatch",
    };
  }

  const agents = [...selected];
  return {
    file: module.relativePath,
    agents,
    skipped: false,
    reason: `Routed to [${agents.join(", ")}] based on architecture & grep signals`,
  };
}

const SEVERITY_RANK: Record<Severity, number> = {
  Critical: 0,
  High: 1,
  Medium: 2,
  Low: 3,
};

const SEVERITY_WEIGHT: Record<Severity, number> = {
  Critical: 45,
  High: 32,
  Medium: 18,
  Low: 8,
};

const EXPLOITABILITY_WEIGHT: Record<Exploitability, number> = {
  trivial: 15,
  moderate: 9,
  complex: 4,
};

const BLAST_RADIUS_WEIGHT: Record<BlastRadius, number> = {
  full_compromise: 15,
  system_wide: 12,
  tenant: 8,
  single_user: 4,
};

export interface TriageInput {
  readonly agentFindings: readonly Finding[];
  readonly sonarIssues: readonly SonarIssue[];
  readonly minConfidence?: number;
  readonly nowIso?: string;
}

export interface TriageResult {
  readonly findings: Finding[];
  readonly discardedFalsePositives: DiscardedFinding[];
  readonly remediationQueue: string[];
  readonly duplicatesRemoved: number;
}

/**
 * Computes a composite 0-100 risk priority score combining severity, CVSS,
 * confidence, exploitability, blast radius, and cross-agent/Sonar corroboration.
 */
export function computeCompositeRiskScore(finding: Finding): number {
  const sevScore = SEVERITY_WEIGHT[finding.severity];
  const confScore = Math.round((finding.confidence / 100) * 15);
  const expScore = finding.exploitability ? EXPLOITABILITY_WEIGHT[finding.exploitability] : 8;
  const blastScore = finding.blastRadius ? BLAST_RADIUS_WEIGHT[finding.blastRadius] : 6;
  const cvssBonus = finding.cvssScore !== undefined ? Math.round(finding.cvssScore) : 0;
  const corroborationBonus =
    (finding.corroboratedBy && finding.corroboratedBy.length > 0 ? 5 : 0) +
    (finding.origin === "sonar_and_agent" ? 4 : 0);

  return Math.min(100, sevScore + confScore + expScore + blastScore + Math.min(10, cvssBonus) + corroborationBonus);
}

function normalizePath(p: string): string {
  return p.replace(/\\/g, "/").replace(/^\.\//, "").trim().toLowerCase();
}

function normalizeCategory(category: string): string {
  return category.toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
}

function linesOverlapOrNear(
  aStart: number,
  aEnd: number,
  bStart: number,
  bEnd: number,
  tolerance: number = 5,
): boolean {
  return aStart <= bEnd + tolerance && bStart <= aEnd + tolerance;
}

function categoriesSimilar(a: string, b: string): boolean {
  const na = normalizeCategory(a);
  const nb = normalizeCategory(b);
  if (na === nb) return true;
  if (na.includes(nb) || nb.includes(na)) return true;
  const wordsA = new Set(na.split(" ").filter((w) => w.length > 2));
  const wordsB = new Set(nb.split(" ").filter((w) => w.length > 2));
  let shared = 0;
  for (const w of wordsA) {
    if (wordsB.has(w)) shared += 1;
  }
  return shared >= 1 && shared / Math.max(1, Math.min(wordsA.size, wordsB.size)) >= 0.5;
}

function fuseCorroboratedFindings(existing: Finding, incoming: Finding): Finding {
  const sevDiff = SEVERITY_RANK[incoming.severity] - SEVERITY_RANK[existing.severity];
  const winner =
    sevDiff < 0 || (sevDiff === 0 && incoming.confidence > existing.confidence)
      ? incoming
      : existing;
  const loser = winner === existing ? incoming : existing;

  const corroborators = new Set<string>([
    ...(existing.corroboratedBy ?? []),
    ...(incoming.corroboratedBy ?? []),
  ]);
  if (loser.sourceAgent !== winner.sourceAgent) {
    corroborators.add(loser.sourceAgent);
  }

  // Independent corroboration from a second specialized auditor raises confidence modestly.
  const confidenceBoost = loser.sourceAgent !== winner.sourceAgent ? 5 : 0;
  const fusedConfidence = Math.min(
    99,
    Math.max(existing.confidence, incoming.confidence) + confidenceBoost,
  );

  return {
    ...winner,
    confidence: fusedConfidence,
    lineStart: Math.min(existing.lineStart, incoming.lineStart),
    lineEnd: Math.max(existing.lineEnd, incoming.lineEnd),
    autoFixable: existing.autoFixable || incoming.autoFixable,
    ...(corroborators.size > 0 ? { corroboratedBy: [...corroborators] } : {}),
    ...(winner.cweId || loser.cweId ? { cweId: winner.cweId ?? loser.cweId } : {}),
    ...(winner.owaspCategory || loser.owaspCategory
      ? { owaspCategory: winner.owaspCategory ?? loser.owaspCategory }
      : {}),
    ...(winner.cvssScore !== undefined || loser.cvssScore !== undefined
      ? { cvssScore: Math.max(winner.cvssScore ?? 0, loser.cvssScore ?? 0) }
      : {}),
    ...(winner.exploitability || loser.exploitability
      ? { exploitability: winner.exploitability ?? loser.exploitability }
      : {}),
    ...(winner.blastRadius || loser.blastRadius
      ? { blastRadius: winner.blastRadius ?? loser.blastRadius }
      : {}),
    ...(winner.evidenceSnippet || loser.evidenceSnippet
      ? { evidenceSnippet: winner.evidenceSnippet ?? loser.evidenceSnippet }
      : {}),
    ...(winner.proofOfConcept || loser.proofOfConcept
      ? { proofOfConcept: winner.proofOfConcept ?? loser.proofOfConcept }
      : {}),
    ...(winner.remediationPlan || loser.remediationPlan
      ? { remediationPlan: winner.remediationPlan ?? loser.remediationPlan }
      : {}),
    ...(winner.sonarIssueKey || loser.sonarIssueKey
      ? { sonarIssueKey: winner.sonarIssueKey ?? loser.sonarIssueKey }
      : {}),
  };
}

function sonarIssueToFinding(issue: SonarIssue): Finding {
  return {
    id: `SONAR-${issue.key}`,
    sourceAgent: "sonarqube",
    file: issue.file,
    lineStart: issue.line,
    lineEnd: issue.line,
    category: `SonarQube: ${issue.rule}`,
    severity: issue.severity,
    confidence: 85,
    attackScenario: issue.message,
    suggestedFix: `Resolve SonarQube ${issue.kind} (${issue.rule}) at ${issue.file}:${issue.line}.`,
    autoFixable: false,
    sonarIssueKey: issue.key,
    origin: "sonar_only",
  };
}

export function triageAndCorrelateFindings(input: TriageInput): TriageResult {
  const minConfidence = input.minConfidence ?? 50;
  const nowIso = input.nowIso ?? new Date().toISOString();

  // 1. Honest false-positive filter
  const keptRaw: Finding[] = [];
  const discardedFalsePositives: DiscardedFinding[] = [];

  for (const finding of input.agentFindings) {
    if (finding.confidence < minConfidence) {
      discardedFalsePositives.push({
        finding,
        reason: `Confidence ${finding.confidence}% is below the minimum threshold (${minConfidence}%)`,
        discardedAt: nowIso,
      });
      continue;
    }
    keptRaw.push(finding);
  }

  // 2. Cross-agent evidence fusion & deduplication
  const deduped: Finding[] = [];
  let duplicatesRemoved = 0;

  for (const candidate of keptRaw) {
    const matchIdx = deduped.findIndex(
      (existing) =>
        normalizePath(existing.file) === normalizePath(candidate.file) &&
        linesOverlapOrNear(
          existing.lineStart,
          existing.lineEnd,
          candidate.lineStart,
          candidate.lineEnd,
        ) &&
        categoriesSimilar(existing.category, candidate.category),
    );

    if (matchIdx >= 0) {
      deduped[matchIdx] = fuseCorroboratedFindings(deduped[matchIdx]!, candidate);
      duplicatesRemoved += 1;
    } else {
      deduped.push(candidate);
    }
  }

  // 3. Correlate with SonarQube issues (sonar_and_agent vs agent_blind_spot vs sonar_only)
  const matchedSonarKeys = new Set<string>();
  const correlated: Finding[] = deduped.map((finding) => {
    const directKey = finding.sonarIssueKey;
    let sonarMatch = directKey
      ? input.sonarIssues.find((s) => s.key === directKey)
      : undefined;

    if (!sonarMatch) {
      sonarMatch = input.sonarIssues.find(
        (s) =>
          normalizePath(s.file) === normalizePath(finding.file) &&
          linesOverlapOrNear(finding.lineStart, finding.lineEnd, s.line, s.line, 5),
      );
    }

    if (sonarMatch) {
      matchedSonarKeys.add(sonarMatch.key);
      return {
        ...finding,
        sonarIssueKey: sonarMatch.key,
        origin: "sonar_and_agent",
      };
    }

    return {
      ...finding,
      origin: "agent_blind_spot",
    };
  });

  for (const sonarIssue of input.sonarIssues) {
    if (!matchedSonarKeys.has(sonarIssue.key)) {
      correlated.push(sonarIssueToFinding(sonarIssue));
    }
  }

  // 4. Sort findings by severity tier, then composite risk score descending
  correlated.sort((a, b) => {
    const sevDiff = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
    if (sevDiff !== 0) return sevDiff;
    return computeCompositeRiskScore(b) - computeCompositeRiskScore(a);
  });

  // 5. Build ranked remediation queue from autoFixable findings
  const remediationQueue = correlated
    .filter((f) => f.autoFixable)
    .map((f) => f.id);

  return {
    findings: correlated,
    discardedFalsePositives,
    remediationQueue,
    duplicatesRemoved,
  };
}
