import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";
import type { LlmClient } from "../llm/client.js";
import type { DiscardedFinding, Finding } from "../state/checkpoint.js";
import type { ShiftLogger } from "../state/logger.js";
import type { RetrievedRagContext } from "../integrations/code-rag.js";

const LawyerBriefSchema = z.object({
  thesis: z.string().min(1),
  keyPoints: z.array(z.string()).default([]),
  strongestEvidence: z.string().default(""),
});

const JudgeVoteSchema = z.object({
  vote: z.enum(["KEEP", "DROP"]),
  confidence: z.coerce.number().min(0).max(100),
  reason: z.string().min(1),
});

export interface JudgeVerdict {
  readonly judge: string;
  readonly vote: "KEEP" | "DROP";
  readonly confidence: number;
  readonly reason: string;
}

export interface CouncilTrialResult {
  readonly findingId: string;
  readonly decision: "KEEP" | "DROP";
  readonly keepVotes: number;
  readonly dropVotes: number;
  readonly prosecutorThesis: string;
  readonly defenseThesis: string;
  readonly votes: readonly JudgeVerdict[];
  readonly averageConfidence: number;
}

export interface CouncilVerificationResult {
  readonly kept: Finding[];
  readonly dropped: DiscardedFinding[];
  readonly trials: readonly CouncilTrialResult[];
}

const PROSECUTOR_PROMPT = `
You are the PROSECUTOR in an Adversarial AppSec Courtroom Council.
Your job is to build the strongest honest, evidence-backed case that the candidate finding IS a real, exploitable vulnerability in this codebase.

Cite exact lines from the surrounding source code on disk. Never invent code or claim an exploit that isn't supported by the snippet and context.

Return ONLY valid JSON (no markdown fences, single-line strings):
{
  "thesis": "1-2 sentence prosecution claim",
  "keyPoints": ["point 1", "point 2"],
  "strongestEvidence": "brief verbatim quote or line citation"
}
`.trim();

const DEFENSE_PROMPT = `
You are the DEFENSE ATTORNEY in an Adversarial AppSec Courtroom Council.
Your job is to build the strongest honest counter-argument that the candidate finding is a false positive, unreachable (e.g., CLI-only, test fixture, dead code), already mitigated by surrounding code or cross-file Code-RAG helpers (RLS, global auth middleware, AEAD AAD, HostGuard, parameterized queries), or lacks real security impact.

Read the Prosecutor's brief and dismantle any weak or exaggerated claims using the actual disk code.

Return ONLY valid JSON (no markdown fences, single-line strings):
{
  "thesis": "1-2 sentence defense claim",
  "keyPoints": ["rebuttal 1", "rebuttal 2"],
  "strongestEvidence": "brief quote or context citation"
}
`.trim();

const JUDGE_ROLES: ReadonlyArray<{ readonly id: string; readonly lens: string }> = [
  {
    id: "judge-exploitability",
    lens: "You are Judge 1 (Exploitability Specialist). Weigh both briefs against the actual code and vote KEEP only if a realistic attacker can trigger concrete security impact (auth bypass, injection, RCE, SSRF, data leak, DoS). Otherwise vote DROP.",
  },
  {
    id: "judge-architecture",
    lens: "You are Judge 2 (Architecture & Defense Specialist). Weigh both briefs against the actual code and cross-file Code-RAG context. If global middleware, RLS, AEAD AAD, parameterized queries, or CLI-only scope already neutralize the issue, vote DROP; otherwise vote KEEP.",
  },
  {
    id: "judge-skeptic",
    lens: "You are Judge 3 (Evidence & Skepticism Specialist). Vote DROP on speculative claims, wrong line attribution, stylistic preferences, or benign helpers. Vote KEEP only when the quoted code clearly proves the claimed flaw beyond reasonable doubt.",
  },
];

function readSurroundingCode(
  repoRoot: string,
  relativePath: string,
  lineStart: number,
  lineEnd: number,
  radius: number = 22,
): string {
  const fullPath = join(repoRoot, relativePath);
  if (!existsSync(fullPath)) return "";
  try {
    const lines = readFileSync(fullPath, "utf-8").split(/\r?\n/);
    const startIdx = Math.max(0, lineStart - 1 - radius);
    const endIdx = Math.min(lines.length, lineEnd + radius);
    return lines
      .slice(startIdx, endIdx)
      .map((line, i) => `${startIdx + i + 1}: ${line}`)
      .join("\n");
  } catch {
    return "";
  }
}

/**
 * Runs an Adversarial Security Council (Prosecutor + Defense Attorney + 3 independent blind Judges)
 * on every candidate finding. A finding survives into the report only with majority KEEP (>= 2/3).
 * Dropped findings are recorded transparently in Honest Handover with the exact vote tally.
 */
export async function runSecurityCouncil(options: {
  readonly repoRoot: string;
  readonly findings: readonly Finding[];
  readonly llmClient: LlmClient;
  readonly ragContextByFile?: ReadonlyMap<string, RetrievedRagContext>;
  readonly logger?: ShiftLogger;
  readonly maxTrials?: number;
}): Promise<CouncilVerificationResult> {
  const maxTrials = options.maxTrials ?? 30;
  const kept: Finding[] = [];
  const dropped: DiscardedFinding[] = [];
  const trials: CouncilTrialResult[] = [];
  let trialsRun = 0;

  for (const finding of options.findings) {
    // Deterministic SonarQube issues or budget-capped leftovers bypass the courtroom
    if (finding.sourceAgent === "sonarqube" || trialsRun >= maxTrials) {
      kept.push(finding);
      continue;
    }

    const surrounding = readSurroundingCode(
      options.repoRoot,
      finding.file,
      finding.lineStart,
      finding.lineEnd,
    );
    const rag = options.ragContextByFile?.get(finding.file);
    const caseFile = [
      `Finding Under Trial:`,
      `- ID: ${finding.id} | File: ${finding.file}:${finding.lineStart}-${finding.lineEnd}`,
      `- Category: ${finding.category} (${finding.cweId ?? "no CWE"})`,
      `- Severity: ${finding.severity} | Prior Confidence: ${finding.confidence}%`,
      `- Claimed Attack Scenario: ${finding.attackScenario}`,
      finding.evidenceSnippet ? `- Quoted Snippet:\n${finding.evidenceSnippet}` : "",
      ``,
      rag ? rag.formattedPromptBlock : "Cross-File Code-RAG Context: Not available",
      ``,
      `Actual Surrounding Source Code on Disk:`,
      surrounding || "(unavailable)",
    ]
      .filter(Boolean)
      .join("\n");

    trialsRun += 1;
    try {
      // 1. Prosecutor builds the case for KEEP
      const prosRes = await options.llmClient.completeJson(
        {
          agentName: "council-prosecutor",
          systemPrompt: PROSECUTOR_PROMPT,
          userPrompt: caseFile,
          module: finding.file,
        },
        LawyerBriefSchema,
      );
      const pros = prosRes.data;

      // 2. Defense reads the Prosecutor's brief and builds the rebuttal for DROP
      const defRes = await options.llmClient.completeJson(
        {
          agentName: "council-defense",
          systemPrompt: DEFENSE_PROMPT,
          userPrompt: [
            caseFile,
            ``,
            `PROSECUTOR BRIEF:`,
            `- Thesis: ${pros.thesis}`,
            pros.keyPoints.length ? `- Key Points: ${pros.keyPoints.join(" | ")}` : "",
            pros.strongestEvidence ? `- Evidence: ${pros.strongestEvidence}` : "",
          ]
            .filter(Boolean)
            .join("\n"),
          module: finding.file,
        },
        LawyerBriefSchema,
      );
      const def = defRes.data;

      // 3. Three independent blind Judges read the full record & vote without seeing each other
      const courtRecord = [
        caseFile,
        ``,
        `PROSECUTOR BRIEF (argues KEEP):`,
        `- Thesis: ${pros.thesis}`,
        pros.keyPoints.length ? `- Key Points: ${pros.keyPoints.join(" | ")}` : "",
        ``,
        `DEFENSE BRIEF (argues DROP):`,
        `- Thesis: ${def.thesis}`,
        def.keyPoints.length ? `- Key Points: ${def.keyPoints.join(" | ")}` : "",
        ``,
        `Vote INDEPENDENTLY. Return ONLY valid JSON (no markdown fences, single-line strings):`,
        `{"vote":"KEEP"|"DROP","confidence":85,"reason":"concise 1-sentence reason"}`,
      ]
        .filter(Boolean)
        .join("\n");

      const votes: JudgeVerdict[] = [];
      for (const judge of JUDGE_ROLES) {
        const voteRes = await options.llmClient.completeJson(
          {
            agentName: judge.id,
            systemPrompt: judge.lens,
            userPrompt: courtRecord,
            module: finding.file,
          },
          JudgeVoteSchema,
        );
        votes.push({
          judge: judge.id,
          vote: voteRes.data.vote,
          confidence: voteRes.data.confidence,
          reason: voteRes.data.reason,
        });
      }

      const keepVotes = votes.filter((v) => v.vote === "KEEP").length;
      const dropVotes = votes.length - keepVotes;
      const decision: "KEEP" | "DROP" = keepVotes >= 2 ? "KEEP" : "DROP";
      const averageConfidence = Math.round(
        votes.reduce((sum, v) => sum + v.confidence, 0) / Math.max(1, votes.length),
      );

      trials.push({
        findingId: finding.id,
        decision,
        keepVotes,
        dropVotes,
        prosecutorThesis: pros.thesis,
        defenseThesis: def.thesis,
        votes,
        averageConfidence,
      });

      const voteSummary = votes.map((v) => `${v.judge}=${v.vote}(${v.confidence}%)`).join(", ");
      if (decision === "KEEP") {
        kept.push({
          ...finding,
          confidence: Math.round((finding.confidence + averageConfidence) / 2),
        });
        options.logger?.log(
          "orchestrator",
          "council.kept",
          `Council KEEP (${keepVotes}-${dropVotes}) ${finding.category} at ${finding.file}:${finding.lineStart} — ${voteSummary}`,
          { module: finding.file, meta: { keepVotes, dropVotes, averageConfidence } },
        );
      } else {
        const topDropReason = votes.find((v) => v.vote === "DROP")?.reason ?? def.thesis;
        dropped.push({
          finding,
          reason: `Security Council DROP (${keepVotes}-${dropVotes}): ${topDropReason}`,
          discardedAt: new Date().toISOString(),
        });
        options.logger?.log(
          "orchestrator",
          "council.dropped",
          `Council DROP (${keepVotes}-${dropVotes}) ${finding.category} at ${finding.file}:${finding.lineStart} — ${voteSummary}`,
          { module: finding.file, meta: { keepVotes, dropVotes, averageConfidence } },
        );
      }
    } catch (err) {
      options.logger?.log(
        "orchestrator",
        "council.skipped",
        `Skipped Council trial for ${finding.file}:${finding.lineStart}: ${err instanceof Error ? err.message : String(err)}`,
        { module: finding.file },
      );
      kept.push(finding);
    }
  }

  return { kept, dropped, trials };
}
