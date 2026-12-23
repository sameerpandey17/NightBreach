import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadConfig } from "../src/config.js";
import { LlmClient } from "../src/llm/client.js";
import { runSecurityCouncil } from "../src/agents/council.js";
import type { Finding } from "../src/state/checkpoint.js";

function makeFinding(id: string, file: string, line: number, category: string): Finding {
  return {
    id,
    sourceAgent: "input-auditor",
    file,
    lineStart: line,
    lineEnd: line,
    category,
    severity: "High",
    confidence: 80,
    attackScenario: `Test scenario for ${category}`,
    suggestedFix: "Fix it safely",
    autoFixable: true,
    origin: "agent_blind_spot",
  };
}

describe("Adversarial Security Council (2 Lawyers + 3 Blind Judges)", () => {
  it("keeps findings with >=2/3 KEEP votes and drops findings with majority DROP votes", async () => {
    const dir = mkdtempSync(join(tmpdir(), "nightbreach-council-"));
    try {
      mkdirSync(join(dir, "app"), { recursive: true });
      writeFileSync(join(dir, "app", "vuln.py"), "cursor.execute('SELECT * FROM users WHERE id=' + uid)\n");
      writeFileSync(join(dir, "app", "safe.py"), "def cli_hash(x): return hashlib.sha256(x).hexdigest()\n");

      const config = loadConfig({}, dir);
      const calls: string[] = [];
      const llmClient = new LlmClient({
        config,
        invokeModel: async ({ agentName, userPrompt }) => {
          calls.push(agentName);
          const isSafe = userPrompt.includes("app/safe.py");
          if (agentName === "council-prosecutor") {
            return JSON.stringify({
              thesis: isSafe ? "Uses hash function" : "Direct SQL concatenation",
              keyPoints: ["Quoted sink exists"],
              strongestEvidence: "line 1",
            });
          }
          if (agentName === "council-defense") {
            return JSON.stringify({
              thesis: isSafe ? "Benign sha256 helper" : "Maybe uid is validated upstream",
              keyPoints: ["No exploit proven"],
              strongestEvidence: "line 1",
            });
          }
          if (agentName === "judge-exploitability") {
            return JSON.stringify({
              vote: isSafe ? "DROP" : "KEEP",
              confidence: isSafe ? 90 : 95,
              reason: isSafe ? "No attack impact" : "Clear SQLi sink",
            });
          }
          if (agentName === "judge-architecture") {
            return JSON.stringify({
              vote: isSafe ? "DROP" : "KEEP",
              confidence: 88,
              reason: isSafe ? "Safe helper" : "No parameterization visible",
            });
          }
          return JSON.stringify({
            vote: "DROP",
            confidence: 70,
            reason: "Skeptic vote",
          });
        },
      });

      const res = await runSecurityCouncil({
        repoRoot: dir,
        findings: [
          makeFinding("F-SQLI", "app/vuln.py", 1, "SQL Injection"),
          makeFinding("F-HASH", "app/safe.py", 1, "Weak Crypto"),
        ],
        llmClient,
      });

      assert.equal(calls.length, 10); // 2 findings × (2 lawyers + 3 judges)
      assert.equal(res.kept.length, 1);
      assert.equal(res.kept[0]?.id, "F-SQLI");
      assert.equal(res.dropped.length, 1);
      assert.equal(res.dropped[0]?.finding.id, "F-HASH");
      assert.match(res.dropped[0]?.reason ?? "", /Security Council DROP \(0-3\)/);
      assert.equal(res.trials[0]?.keepVotes, 2);
      assert.equal(res.trials[0]?.dropVotes, 1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
