import type { Checkpoint, Finding, Severity } from "../state/checkpoint.js";

function toSarifLevel(severity: Severity): "error" | "warning" | "note" {
  if (severity === "Critical" || severity === "High") return "error";
  if (severity === "Medium") return "warning";
  return "note";
}

function toRuleId(finding: Finding): string {
  if (finding.cweId) return finding.cweId;
  const slug = finding.category
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "");
  return `NIGHTBREACH/${slug || "finding"}`;
}

export interface SarifLog {
  readonly $schema: string;
  readonly version: "2.1.0";
  readonly runs: readonly [
    {
      readonly tool: {
        readonly driver: {
          readonly name: string;
          readonly version: string;
          readonly informationUri: string;
          readonly rules: readonly Record<string, unknown>[];
        };
      };
      readonly results: readonly Record<string, unknown>[];
    },
  ];
}

export function buildSarifReport(checkpoint: Checkpoint): SarifLog {
  const rulesById = new Map<string, Record<string, unknown>>();
  const results: Record<string, unknown>[] = [];

  for (const finding of checkpoint.findings) {
    const ruleId = toRuleId(finding);
    if (!rulesById.has(ruleId)) {
      rulesById.set(ruleId, {
        id: ruleId,
        name: finding.category,
        shortDescription: { text: finding.category },
        fullDescription: { text: finding.attackScenario },
        help: {
          text: finding.remediationPlan
            ? `${finding.suggestedFix}\n\nRemediation Plan:\n${finding.remediationPlan}`
            : finding.suggestedFix,
        },
        properties: {
          tags: [
            "security",
            finding.severity.toLowerCase(),
            ...(finding.cweId ? [finding.cweId] : []),
            ...(finding.owaspCategory ? [finding.owaspCategory] : []),
            ...(finding.origin ? [finding.origin] : []),
          ],
          ...(finding.cvssScore !== undefined ? { "security-severity": String(finding.cvssScore) } : {}),
        },
      });
    }

    results.push({
      ruleId,
      level: toSarifLevel(finding.severity),
      message: {
        text: `${finding.category}: ${finding.attackScenario} (Agent: ${finding.sourceAgent}, Confidence: ${finding.confidence}%)`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: finding.file },
            region: {
              startLine: finding.lineStart,
              endLine: finding.lineEnd,
              ...(finding.evidenceSnippet ? { snippet: { text: finding.evidenceSnippet } } : {}),
            },
          },
        },
      ],
      partialFingerprints: {
        nightbreachFindingId: finding.id,
      },
      properties: {
        confidence: finding.confidence,
        sourceAgent: finding.sourceAgent,
        origin: finding.origin ?? "agent_blind_spot",
        autoFixable: finding.autoFixable,
        ...(finding.sonarIssueKey ? { sonarIssueKey: finding.sonarIssueKey } : {}),
      },
    });
  }

  return {
    $schema:
      "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "NightBreach",
            version: "0.2.0",
            informationUri: "https://github.com/nightbreach/nightbreach",
            rules: [...rulesById.values()],
          },
        },
        results,
      },
    ],
  };
}
