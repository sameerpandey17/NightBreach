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

  it("posts formatted payloads to both Discord ({content}) and Slack ({text}) webhooks", async () => {
    const dir = mkdtempSync(join(tmpdir(), "nightbreach-wh-"));
    try {
      const config = loadConfig(
        {
          RUNS_DIR: dir,
          DISCORD_WEBHOOK_URL: "https://discord.com/api/webhooks/123/abc",
          SLACK_WEBHOOK_URL: "https://hooks.slack.com/services/T00/B00/XYZ",
        },
        dir,
      );
      const cp = createInitialCheckpoint("./sample-target", "shift-wh");
      const logger = new ShiftLogger(dir, cp.runId);
      const sent: Array<{ url: string; body: Record<string, unknown> }> = [];

      const mockFetch = (async (input: string | URL | Request, init?: RequestInit) => {
        sent.push({
          url: String(input),
          body: JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>,
        });
        return new Response(null, { status: 204 });
      }) as typeof fetch;

      await generateMorningReport({ config, checkpoint: cp, logger, fetchFn: mockFetch });
      assert.equal(sent.length, 2);
      assert.ok(Array.isArray(sent[0]?.body["embeds"]));
      assert.ok(typeof sent[1]?.body["text"] === "string");
      assert.ok(Array.isArray(sent[1]?.body["blocks"]));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
