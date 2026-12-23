import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadConfig } from "../src/config.js";
import { LlmClient } from "../src/llm/client.js";
import { verifyFindingsWithCritic } from "../src/agents/critic.js";
import type { Finding } from "../src/state/checkpoint.js";

describe("CoVe Adversarial Critic Agent", () => {
  it("keeps real vulnerabilities and rejects false positives with explicit falsification reasons", async () => {
    const dir = mkdtempSync(join(tmpdir(), "nightbreach-critic-"));
    try {
      mkdirSync(join(dir, "app"), { recursive: true });
      writeFileSync(
        join(dir, "app", "auth.py"),
        [
          "def get_current_user(token: str):",
          "    if not jwt_secret:",
          "        return AuthenticatedUser(user_id='dev-user')",
          "    return decode(token)",
        ].join("\n"),
      );
      writeFileSync(
        join(dir, "app", "cli.py"),
        [
          "@admin.command('companies')",
          "def list_companies():",
          "    return db.query_all()",
        ].join("\n"),
      );

      const findings: Finding[] = [
        {
          id: "AUTH-REAL",
          sourceAgent: "auth-auditor",
          file: "app/auth.py",
          lineStart: 2,
          lineEnd: 3,
          category: "Fail-Open Auth Bypass",
          cweId: "CWE-306",
          severity: "Critical",
          confidence: 94,
          evidenceSnippet: "if not jwt_secret:\n    return AuthenticatedUser(user_id='dev-user')",
          attackScenario: "Empty JWT secret falls back to dev-user",
          suggestedFix: "Raise 500/401 when jwt_secret is missing",
          autoFixable: true,
        },
        {
          id: "AUTH-FP",
          sourceAgent: "auth-auditor",
          file: "app/cli.py",
          lineStart: 1,
          lineEnd: 3,
          category: "Missing AuthN",
          cweId: "CWE-306",
          severity: "High",
          confidence: 85,
          evidenceSnippet: "@admin.command('companies')\ndef list_companies():",
          attackScenario: "No auth decorator on admin command",
          suggestedFix: "Add HTTP auth",
          autoFixable: false,
        },
      ];

      const config = loadConfig({ MAX_LLM_CALLS: "10" }, dir);
      const llmClient = new LlmClient({
        config,
        sleep: async () => {},
        invokeModel: async (req) => {
          if (req.userPrompt.includes("app/cli.py")) {
            return JSON.stringify({
              verdict: "REJECT",
              verifiedConfidence: 15,
              reachabilityCheck: "Local CLI command, not HTTP exposed.",
              defenseCheck: "Operator-only Typer command.",
              reasoning: "CLI_ONLY command cannot be exploited remotely over HTTP.",
            });
          }
          return JSON.stringify({
            verdict: "KEEP",
            verifiedConfidence: 98,
            reachabilityCheck: "Reachable on every protected HTTP route.",
            defenseCheck: "No fallback guard prevents dev-user login.",
            reasoning: "Confirmed fail-open authentication bypass when JWT secret is empty.",
          });
        },
      });

      const res = await verifyFindingsWithCritic({
        repoRoot: dir,
        findings,
        llmClient,
      });

      assert.equal(res.verified.length, 1);
      assert.equal(res.verified[0]?.id, "AUTH-REAL");
      assert.equal(res.verified[0]?.confidence, 96);
      assert.equal(res.rejected.length, 1);
      assert.equal(res.rejected[0]?.finding.id, "AUTH-FP");
      assert.match(res.rejected[0]!.reason, /CoVe Critic rejected/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
