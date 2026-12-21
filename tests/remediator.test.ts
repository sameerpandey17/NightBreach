import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadConfig } from "../src/config.js";
import { CheckpointStore, createInitialCheckpoint } from "../src/state/checkpoint.js";
import { ShiftLogger } from "../src/state/logger.js";
import { runRemediationQueue } from "../src/agents/remediator.js";
import type { GitOps } from "../src/integrations/git-ops.js";

describe("runRemediationQueue", () => {
  it("skips already-completed fixes on resume and reverts failed retries", async () => {
    const dir = mkdtempSync(join(tmpdir(), "nightbreach-rem-"));
    try {
      const config = loadConfig({ MAX_FIX_RETRIES: "1", TARGET_REPO_PATH: dir }, dir);
      const store = new CheckpointStore(dir);
      const logger = new ShiftLogger(dir, "run-rem");
      const cp = createInitialCheckpoint(dir, "run-rem");
      cp.findings.push(
        {
          id: "f-done",
          sourceAgent: "auth-auditor",
          file: "a.py",
          lineStart: 1,
          lineEnd: 2,
          category: "auth",
          severity: "High",
          confidence: 90,
          attackScenario: "already fixed",
          suggestedFix: "done",
          autoFixable: true,
        },
        {
          id: "f-fail",
          sourceAgent: "input-auditor",
          file: "b.py",
          lineStart: 5,
          lineEnd: 8,
          category: "injection",
          severity: "High",
          confidence: 90,
          attackScenario: "unsafe query",
          suggestedFix: "parameterize",
          autoFixable: true,
        },
      );
      cp.remediationQueue = ["f-done", "f-fail"];
      cp.fixResults.push({
        findingId: "f-done",
        branch: "nightshift/fix-f-done",
        status: "passed",
        attempts: 1,
        summary: "already landed",
        testsPassed: true,
        sonarPassed: true,
        completedAt: new Date().toISOString(),
      });

      let reverted = false;
      const fakeGit = {
        isGitRepo: () => true,
        currentBranch: () => "main",
        isClean: () => true,
        createFixBranch: () => ({ ok: true, stdout: "", stderr: "" }),
        hasChanges: () => true,
        commitAll: () => ({ ok: true, stdout: "", stderr: "" }),
        discardAndReturn: () => {
          reverted = true;
        },
        runPytest: () => ({ ok: false, stdout: "", stderr: "1 failed" }),
      } as unknown as GitOps;

      let calls = 0;
      const results = await runRemediationQueue({
        config,
        checkpoint: cp,
        store,
        logger,
        deps: {
          gitOps: fakeGit,
          invokeTirion: async () => {
            calls += 1;
            return { ok: true, exitCode: 0, status: "succeeded", summary: "edited file" };
          },
        },
      });

      assert.equal(calls, 2); // 1 initial + 1 retry for f-fail only (f-done skipped)
      assert.equal(reverted, true);
      assert.equal(results.length, 2);
      assert.equal(results[1]?.status, "reverted");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("blocks and reverts a fix branch when SonarQube Quality Gate fails even if pytest passes", async () => {
    const dir = mkdtempSync(join(tmpdir(), "nightbreach-rem-sonar-"));
    try {
      const config = loadConfig({ MAX_FIX_RETRIES: "0", TARGET_REPO_PATH: dir }, dir);
      const store = new CheckpointStore(dir);
      const logger = new ShiftLogger(dir, "run-sonar-gate");
      const cp = createInitialCheckpoint(dir, "run-sonar-gate");
      cp.findings.push({
        id: "f-sonar",
        sourceAgent: "input-auditor",
        file: "db.py",
        lineStart: 10,
        lineEnd: 12,
        category: "SQL Injection",
        severity: "Critical",
        confidence: 95,
        attackScenario: "raw SQL",
        suggestedFix: "parameterize",
        autoFixable: true,
      });
      cp.remediationQueue = ["f-sonar"];

      let committed = false;
      let reverted = false;
      const fakeGit = {
        isGitRepo: () => true,
        currentBranch: () => "main",
        isClean: () => true,
        createFixBranch: () => ({ ok: true, stdout: "", stderr: "" }),
        hasChanges: () => true,
        commitAll: () => {
          committed = true;
          return { ok: true, stdout: "", stderr: "" };
        },
        discardAndReturn: () => {
          reverted = true;
        },
        runPytest: () => ({ ok: true, stdout: "1 passed", stderr: "" }),
      } as unknown as GitOps;

      const results = await runRemediationQueue({
        config,
        checkpoint: cp,
        store,
        logger,
        deps: {
          gitOps: fakeGit,
          invokeTirion: async () => ({
            ok: true,
            exitCode: 0,
            status: "succeeded",
            summary: "edited db.py",
          }),
          checkSonarGate: async () => "FAILED",
        },
      });

      assert.equal(committed, false);
      assert.equal(reverted, true);
      assert.equal(results[0]?.status, "reverted");
      assert.match(results[0]?.summary ?? "", /SonarQube Quality Gate returned FAILED/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
