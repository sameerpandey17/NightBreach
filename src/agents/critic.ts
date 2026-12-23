import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";
import type { LlmClient } from "../llm/client.js";
import type { DiscardedFinding, Finding } from "../state/checkpoint.js";
import type { ShiftLogger } from "../state/logger.js";
import type { RetrievedRagContext } from "../integrations/code-rag.js";

const CriticVerdictSchema = z.object({
  verdict: z.enum(["KEEP", "REJECT"]),
  verifiedConfidence: z.coerce.number().min(0).max(100),
  reachabilityCheck: z.string().default(""),
  defenseCheck: z.string().default(""),
  reasoning: z.string().min(1),
});

export type CriticVerdict = z.infer<typeof CriticVerdictSchema>;

const CRITIC_SYSTEM_PROMPT = `
You are a skeptical Principal AppSec Reviewer executing Chain-of-Verification (CoVe, Dhuliawala et al. 2023) to eliminate false positives before any finding reaches an engineering team.

Your job is to TRY TO DISPROVE the candidate vulnerability using the actual surrounding source code and cross-file Code-RAG context.

Execute these 4 independent verification checks:
1. REACHABILITY: Can an untrusted attacker actually invoke this code path? If the file is CLI_ONLY (local operator Typer/Click command), a test fixture, or dead code, REJECT.
2. EXISTING DEFENSES: Does the surrounding code or cross-file Code-RAG context already neutralize the risk? Examples that MUST be REJECTED:
   - Session-level Row-Level Security (tenant_scope / system_scope) or global auth middleware already enforces tenant isolation.
   - AEAD encryption with tenant/object AAD (aad=...) already cryptographically binds secrets to the tenant.
   - Connect-time HostGuard / DNS-pinning transport already blocks SSRF/private IPs.
   - Parameterized SQL / ORM bindings prevent SQL injection.
   - Intentional type-only exception logging redacting request details is safe, NOT an error leak.
3. REAL EXPLOIT IMPACT: Is there a concrete security impact (auth bypass, data leak, RCE, injection, SSRF, DoS)? Benign sha256 cache/dedup keys or stylistic preferences MUST be REJECTED.
4. EXACT ATTRIBUTION: Does the quoted code at the claimed line numbers actually contain the vulnerable sink?

Default to REJECT unless all 4 checks hold with clear evidence.

Return ONLY valid JSON (no markdown fences, single-line strings):
{
  "verdict": "KEEP" | "REJECT",
  "verifiedConfidence": 95,
  "reachabilityCheck": "1-sentence verification",
  "defenseCheck": "1-sentence verification",
  "reasoning": "concise 1-2 sentence final justification"
}
`.trim();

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

export interface CriticVerificationResult {
  readonly verified: Finding[];
  readonly rejected: DiscardedFinding[];
}

/**
 * Runs Chain-of-Verification (CoVe) adversarial critique on triaged candidate findings.
 * Skips deterministic static-scanner findings (already regex-verified at 0 tokens) and
 * rejects any LLM finding whose verdict is REJECT or verifiedConfidence < minConfidence.
 */
export async function verifyFindingsWithCritic(options: {
  readonly repoRoot: string;
  readonly findings: readonly Finding[];
  readonly llmClient: LlmClient;
  readonly ragContextByFile?: ReadonlyMap<string, RetrievedRagContext>;
  readonly logger?: ShiftLogger;
  readonly minVerifiedConfidence?: number;
  readonly maxCriticChecks?: number;
}): Promise<CriticVerificationResult> {
  const minConf = options.minVerifiedConfidence ?? 70;
  const maxChecks = options.maxCriticChecks ?? 15;
  const verified: Finding[] = [];
  const rejected: DiscardedFinding[] = [];
  let checksRun = 0;

  for (const finding of options.findings) {
    // Deterministic SonarQube or budget-capped findings don't need LLM CoVe critique
    if (finding.sourceAgent === "sonarqube" || checksRun >= maxChecks) {
      verified.push(finding);
      continue;
    }

    const surrounding = readSurroundingCode(
      options.repoRoot,
      finding.file,
      finding.lineStart,
      finding.lineEnd,
    );
    const rag = options.ragContextByFile?.get(finding.file);

    const userPrompt = [
      `Candidate Finding to Cross-Examine:`,
      `- File & Lines: ${finding.file}:${finding.lineStart}-${finding.lineEnd}`,
      `- Category: ${finding.category} (${finding.cweId ?? "no CWE"})`,
      `- Severity: ${finding.severity} | Initial Confidence: ${finding.confidence}%`,
      `- Claimed Attack Scenario: ${finding.attackScenario}`,
      finding.evidenceSnippet ? `- Claimed Evidence Snippet:\n${finding.evidenceSnippet}` : "",
      ``,
      rag ? rag.formattedPromptBlock : "Cross-File Code-RAG Context: Not available",
      ``,
      `Actual Surrounding Source Code on Disk:`,
      surrounding || "(unavailable)",
    ]
      .filter(Boolean)
      .join("\n");

    checksRun += 1;
    try {
      const res = await options.llmClient.completeJson(
        {
          agentName: "critic-verifier",
          systemPrompt: CRITIC_SYSTEM_PROMPT,
          userPrompt,
          module: finding.file,
        },
        CriticVerdictSchema,
      );

      const v = res.data;
      if (v.verdict === "REJECT" || v.verifiedConfidence < minConf) {
        rejected.push({
          finding,
          reason: `CoVe Critic rejected (${v.verifiedConfidence}%): ${v.reasoning}`,
          discardedAt: new Date().toISOString(),
        });
        options.logger?.log(
          "orchestrator",
          "critic.rejected",
          `CoVe Critic rejected ${finding.category} at ${finding.file}:${finding.lineStart} (${v.verifiedConfidence}%): ${v.reasoning}`,
          { module: finding.file },
        );
      } else {
        verified.push({
          ...finding,
          confidence: Math.round((finding.confidence + v.verifiedConfidence) / 2),
        });
        options.logger?.log(
          "orchestrator",
          "critic.verified",
          `CoVe Critic confirmed ${finding.category} at ${finding.file}:${finding.lineStart} (${v.verifiedConfidence}%)`,
          { module: finding.file },
        );
      }
    } catch (err) {
      // Never lose findings if critic hits budget cap or transient failure — keep finding cleanly
      options.logger?.log(
        "orchestrator",
        "critic.skipped",
        `Skipped CoVe critique for ${finding.file}:${finding.lineStart}: ${err instanceof Error ? err.message : String(err)}`,
        { module: finding.file },
      );
      verified.push(finding);
    }
  }

  return { verified, rejected };
}
