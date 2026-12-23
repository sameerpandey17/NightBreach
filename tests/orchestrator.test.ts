import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadConfig } from "../src/config.js";
import {
  CheckpointStore,
  createInitialCheckpoint,
  type Finding,
} from "../src/state/checkpoint.js";
import { LlmClient } from "../src/llm/client.js";
import { triageAndCorrelateFindings } from "../src/agents/orchestrator.js";
import { runNightshiftWorkflow } from "../src/workflow/nightshift.js";

async function withTempDir<T>(fn: (dir: string) => Promise<T> | T): Promise<T> {
  const dir = mkdtempSync(join(tmpdir(), "nightbreach-orch-"));
  try {
    return await fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function makeFinding(overrides: Partial<Finding>): Finding {
  return {
    id: overrides.id ?? "F-1",
    sourceAgent: overrides.sourceAgent ?? "auth-auditor",
    file: overrides.file ?? "app/auth.py",
    lineStart: overrides.lineStart ?? 10,
    lineEnd: overrides.lineEnd ?? 14,
    category: overrides.category ?? "SQL Injection",
    severity: overrides.severity ?? "High",
    confidence: overrides.confidence ?? 85,
    attackScenario: overrides.attackScenario ?? "Attacker exploits endpoint.",
    suggestedFix: overrides.suggestedFix ?? "Apply defensive check.",
    autoFixable: overrides.autoFixable ?? true,
    ...(overrides.sonarIssueKey ? { sonarIssueKey: overrides.sonarIssueKey } : {}),
  };
}

describe("orchestrator triage", () => {
  it("deduplicates overlapping findings, tags blind spots vs SonarQube, drops <50 confidence, and ranks queue", () => {
    const result = triageAndCorrelateFindings({
      agentFindings: [
        // Two overlapping SQLi findings from different auditors -> should merge
        makeFinding({
          id: "INP-1",
          sourceAgent: "input-auditor",
          file: "app/db.py",
          lineStart: 40,
          lineEnd: 45,
          category: "SQL Injection",
          severity: "Critical",
          confidence: 94,
          autoFixable: true,
        }),
        makeFinding({
          id: "CFG-2",
          sourceAgent: "config-auditor",
          file: "app/db.py",
          lineStart: 42,
          lineEnd: 46,
          category: "SQL Injection Risk",
          severity: "High",
          confidence: 78,
          autoFixable: false,
        }),
        // Adversarial blind spot not in SonarQube
        makeFinding({
          id: "AUTH-3",
          sourceAgent: "auth-auditor",
          file: "app/orders.py",
          lineStart: 80,
          lineEnd: 95,
          category: "IDOR",
          severity: "High",
          confidence: 90,
          autoFixable: true,
        }),
        // Low-confidence false positive -> should be discarded
        makeFinding({
          id: "FP-4",
          sourceAgent: "config-auditor",
          file: "app/settings.py",
          lineStart: 3,
          lineEnd: 4,
          category: "Hardcoded Secret",
          severity: "Low",
          confidence: 35,
          autoFixable: false,
        }),
      ],
      sonarIssues: [
        {
          key: "SQ-100",
          rule: "python:S3649",
          file: "app/db.py",
          line: 42,
          message: "Parameterized query required",
          severity: "Critical",
          kind: "issue",
        },
        {
          key: "SQ-200",
          rule: "python:S4502",
          file: "app/cors.py",
          line: 12,
          message: "CSRF disabled",
          severity: "Medium",
          kind: "hotspot",
        },
      ],
      minConfidence: 50,
    });

    assert.equal(result.duplicatesRemoved, 1);
    assert.equal(result.discardedFalsePositives.length, 1);
    assert.equal(result.discardedFalsePositives[0]?.finding.id, "FP-4");
    assert.match(result.discardedFalsePositives[0]?.reason ?? "", /below the minimum threshold/);

    // 3 kept findings: merged SQLi (sonar_and_agent), IDOR (agent_blind_spot), SQ-200 (sonar_only)
    assert.equal(result.findings.length, 3);
    const sqli = result.findings.find((f) => f.id === "INP-1");
    const idor = result.findings.find((f) => f.id === "AUTH-3");
    const sonarOnly = result.findings.find((f) => f.id === "SONAR-SQ-200");

    assert.equal(sqli?.origin, "sonar_and_agent");
    assert.equal(sqli?.sonarIssueKey, "SQ-100");
    assert.equal(idor?.origin, "agent_blind_spot");
    assert.equal(sonarOnly?.origin, "sonar_only");

    // Remediation queue ranked Critical first, then High
    assert.deepEqual(result.remediationQueue, ["INP-1", "AUTH-3"]);
  });

  it("resumes from disk checkpoint and skips already-completed modules without repeating LLM work", async () => {
    await withTempDir(async (dir) => {
      const repoDir = join(dir, "repo");
      mkdirSync(join(repoDir, "app"), { recursive: true });
      writeFileSync(join(repoDir, "app", "a_done.py"), "def ok(): return 1\n", "utf-8");
      writeFileSync(join(repoDir, "app", "b_todo.py"), "def bad(x): return eval(x)\n", "utf-8");

      const config = {
        ...loadConfig({}, dir),
        targetRepoPath: repoDir,
        stateDir: join(dir, "state"),
        runsDir: join(dir, "runs"),
        pacingIntervalMs: 0,
        maxAutoFixes: 0,
      };

      const store = new CheckpointStore(config.stateDir);
      const cp = createInitialCheckpoint(repoDir, "run-crash-resume");
      cp.phase = "audit";
      cp.completedModules.push("app/a_done.py");
      cp.pendingModules.push("app/b_todo.py");
      store.save(cp);

      const auditedPrompts: string[] = [];
      const llmClient = new LlmClient({
        config,
        invokeModel: async ({ agentName, userPrompt }) => {
          auditedPrompts.push(`${agentName}:${userPrompt}`);
          if (agentName === "critic-verifier") {
            return JSON.stringify({
              verdict: "KEEP",
              verifiedConfidence: 96,
              reachabilityCheck: "Direct eval sink",
              defenseCheck: "No sanitizer",
              reasoning: "Confirmed unsafe eval.",
            });
          }
          if (agentName === "input-auditor") {
            return JSON.stringify({
              findings: [
                {
                  lineStart: 1,
                  lineEnd: 1,
                  category: "Unsafe eval",
                  severity: "Critical",
                  confidence: 96,
                  attackScenario: "Arbitrary code execution via eval(x)",
                  suggestedFix: "Replace eval with ast.literal_eval",
                  autoFixable: true,
                },
              ],
            });
          }
          return JSON.stringify({ findings: [] });
        },
      });

      const res = await runNightshiftWorkflow({
        config,
        checkpointStore: store,
        llmClient,
        sleep: async () => {},
      });

      assert.equal(res.resumed, true);
      assert.equal(res.checkpoint.phase, "completed");
      // Smart orchestrator dispatches ONLY input-auditor for b_todo.py + 1 CoVe critic verification (0 for a_done.py)
      assert.equal(auditedPrompts.length, 2);
      assert.equal(auditedPrompts.some((p) => p.includes("app/a_done.py")), false);
      assert.equal(auditedPrompts.every((p) => p.includes("app/b_todo.py")), true);
      assert.deepEqual(res.checkpoint.completedModules, ["app/a_done.py", "app/b_todo.py"]);
      assert.equal(res.checkpoint.findings.length, 1);
      assert.equal(res.checkpoint.findings[0]?.origin, "agent_blind_spot");
    });
  });
});
