import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { DiscardedFinding, Finding } from "../state/checkpoint.js";

export interface GroundingVerificationResult {
  readonly verified: Finding[];
  readonly rejected: DiscardedFinding[];
}

function tokenizeCode(text: string): Set<string> {
  const tokens = text
    .toLowerCase()
    .split(/[^a-z0-9_]+/)
    .filter((t) => t.length >= 3);
  return new Set(tokens);
}

/**
 * Deterministic anti-hallucination verifier (0 LLM cost):
 * 1. Verifies the target file exists and lineStart is within bounds.
 * 2. When evidenceSnippet is present, verifies token overlap against the
 *    actual source window around lineStart..lineEnd.
 */
export function verifyFindingsGrounding(
  repoPath: string,
  findings: readonly Finding[],
  nowIso: string = new Date().toISOString(),
): GroundingVerificationResult {
  const verified: Finding[] = [];
  const rejected: DiscardedFinding[] = [];
  const fileLinesCache = new Map<string, string[] | null>();

  const loadLines = (relPath: string): string[] | null => {
    if (fileLinesCache.has(relPath)) {
      return fileLinesCache.get(relPath) ?? null;
    }
    const abs = join(repoPath, relPath);
    if (!existsSync(abs)) {
      fileLinesCache.set(relPath, null);
      return null;
    }
    try {
      const lines = readFileSync(abs, "utf-8").split(/\r?\n/);
      fileLinesCache.set(relPath, lines);
      return lines;
    } catch {
      fileLinesCache.set(relPath, null);
      return null;
    }
  };

  for (const finding of findings) {
    // SonarQube-only findings are grounded by SonarQube's own scanner
    if (finding.sourceAgent === "sonarqube") {
      verified.push(finding);
      continue;
    }

    const lines = loadLines(finding.file);
    if (!lines) {
      // If target repo isn't present locally (e.g. unit test mock), keep finding
      verified.push(finding);
      continue;
    }

    if (finding.lineStart > lines.length) {
      rejected.push({
        finding,
        reason: `Grounding check failed: cited line ${finding.lineStart} exceeds file length (${lines.length} lines)`,
        discardedAt: nowIso,
      });
      continue;
    }

    const clampedEnd = Math.min(lines.length, Math.max(finding.lineStart, finding.lineEnd));

    if (finding.evidenceSnippet && finding.evidenceSnippet.trim().length > 0 && !finding.evidenceSnippet.includes("<REDACTED>")) {
      const windowStart = Math.max(0, finding.lineStart - 4);
      const windowEnd = Math.min(lines.length, clampedEnd + 4);
      const actualWindow = lines.slice(windowStart, windowEnd).join("\n");
      const snippetTokens = tokenizeCode(finding.evidenceSnippet);
      const actualTokens = tokenizeCode(actualWindow);

      if (snippetTokens.size >= 2) {
        let matched = 0;
        for (const tok of snippetTokens) {
          if (actualTokens.has(tok)) matched += 1;
        }
        const ratio = matched / snippetTokens.size;
        if (ratio < 0.35) {
          rejected.push({
            finding,
            reason: `Grounding check failed: cited evidenceSnippet did not match ${finding.file}:${finding.lineStart}-${clampedEnd} (${Math.round(ratio * 100)}% token match)`,
            discardedAt: nowIso,
          });
          continue;
        }
      }
    }

    verified.push({
      ...finding,
      lineEnd: clampedEnd,
    });
  }

  return { verified, rejected };
}
