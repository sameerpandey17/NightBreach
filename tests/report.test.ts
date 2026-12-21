import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadConfig } from "../src/config.js";
import { createInitialCheckpoint } from "../src/state/checkpoint.js";
import { ShiftLogger } from "../src/state/logger.js";
import { generateMorningReport } from "../src/report/generator.js";

describe("Morning report generator", () => {
  it("writes HTML and Markdown reports with honest handover and crash recovery badge", async () => {
    const dir = mkdtempSync(join(tmpdir(), "nightbreach-rep-"));
    try {
      const config = loadConfig({ RUNS_DIR: dir, DISCORD_WEBHOOK_URL: "" }, dir);
      const cp = createInitialCheckpoint("./sample-target", "shift-test");
      cp.completedModules = ["app/main.py", "app/auth.py"];
      cp.sonarQualityGate = "PASSED";
      cp.crashRecoveries.push({
        resumedAt: new Date().toISOString(),
        fromPhase: "audit",
        completedCount: 1,
        pendingCount: 1,
      });
      cp.findings.push({
        id: "auth-1",
        sourceAgent: "auth-auditor",
        file: "app/auth.py",
        lineStart: 10,
        lineEnd: 20,
        category: "auth",
        severity: "Critical",
        confidence: 92,
        attackScenario: "Unauthenticated access to <script>admin</script>",
        suggestedFix: "Require bearer token",
        autoFixable: true,
        origin: "agent_blind_spot",
      });
      cp.discardedFalsePositives.push({
        finding: cp.findings[0]!,
        reason: "Simulated false positive note",
        discardedAt: new Date().toISOString(),
      });

      const logger = new ShiftLogger(dir, cp.runId);
      const out = await generateMorningReport({ config, checkpoint: cp, logger });
      const html = readFileSync(out.htmlPath, "utf-8");
      const md = readFileSync(out.mdPath, "utf-8");

      assert.match(html, /Crash Recoveries: 1/);
      assert.match(html, /SonarQube: PASSED/);
      assert.match(html, /&lt;script&gt;admin&lt;\/script&gt;/);
      assert.match(md, /Simulated false positive note/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
