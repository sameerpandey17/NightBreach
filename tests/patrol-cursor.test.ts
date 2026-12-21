import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadConfig } from "../src/config.js";
import { parseCliArgs } from "../src/index.js";
import { CheckpointStore } from "../src/state/checkpoint.js";
import { PatrolCursorStore } from "../src/state/patrol-cursor.js";
import { LlmClient } from "../src/llm/client.js";
import { runNightshiftWorkflow } from "../src/workflow/nightshift.js";

function git(cwd: string, args: string[]): string {
  return execFileSync("git", args, { cwd, encoding: "utf-8", stdio: ["ignore", "pipe", "pipe"] }).trim();
}

describe("Incremental Patrol Commit Cursor", () => {
  it("parses --full flag cleanly", () => {
    assert.equal(parseCliArgs(["patrol", "--full"]).fullScan, true);
    assert.equal(parseCliArgs(["patrol"]).fullScan, false);
  });

  it("records lastCommitSha, skips unchanged runs at 0 tokens, audits changed + 1-hop importers, and supports --full", async () => {
    const dir = mkdtempSync(join(tmpdir(), "nightbreach-cursor-"));
    try {
      const repoDir = join(dir, "repo");
      const stateDir = join(dir, "state");
      const runsDir = join(dir, "runs");
      mkdirSync(join(repoDir, "app"), { recursive: true });

      git(repoDir, ["init"]);
      git(repoDir, ["config", "user.name", "NightBreach Test"]);
      git(repoDir, ["config", "user.email", "test@example.com"]);

      writeFileSync(join(repoDir, "app", "auth.py"), "def check(x): return eval(x)\n", "utf-8");
      writeFileSync(
        join(repoDir, "app", "routes.py"),
        "from app.auth import check\ndef route(x): return eval(x)\n",
        "utf-8",
      );
      writeFileSync(join(repoDir, "app", "unrelated.py"), "def other(x): return eval(x)\n", "utf-8");

      git(repoDir, ["add", "-A"]);
      git(repoDir, ["commit", "-m", "initial commit"]);
      const firstSha = git(repoDir, ["rev-parse", "HEAD"]);

      const config = {
        ...loadConfig({}, dir),
        targetRepoPath: repoDir,
        stateDir,
        runsDir,
        pacingIntervalMs: 0,
        maxAutoFixes: 0,
      };

      const cursorStore = new PatrolCursorStore(stateDir);
      let calls: string[] = [];
      const makeClient = () =>
        new LlmClient({
          config,
          invokeModel: async ({ userPrompt }) => {
            calls.push(userPrompt);
            return JSON.stringify({ findings: [] });
          },
        });

      // Night 1: no cursor yet -> audits all 3 modules and saves firstSha
      const run1 = await runNightshiftWorkflow({
        config,
        checkpointStore: new CheckpointStore(stateDir),
        patrolCursorStore: cursorStore,
        llmClient: makeClient(),
        sleep: async () => {},
      });
      assert.equal(run1.checkpoint.completedModules.length, 3);
      assert.equal(cursorStore.get(repoDir)?.lastCommitSha, firstSha);

      // Night 2 (no new commits): 0 modules audited, 0 LLM calls
      calls = [];
      const run2 = await runNightshiftWorkflow({
        config,
        checkpointStore: new CheckpointStore(stateDir),
        patrolCursorStore: cursorStore,
        llmClient: makeClient(),
        sleep: async () => {},
      });
      assert.equal(run2.checkpoint.completedModules.length, 0);
      assert.equal(calls.length, 0);

      // Night 3 (developer modifies only app/auth.py): audits app/auth.py + 1-hop importer app/routes.py, skips app/unrelated.py
      writeFileSync(join(repoDir, "app", "auth.py"), "def check(x): return eval(x + '1')\n", "utf-8");
      git(repoDir, ["add", "-A"]);
      git(repoDir, ["commit", "-m", "update auth"]);
      const secondSha = git(repoDir, ["rev-parse", "HEAD"]);

      calls = [];
      const run3 = await runNightshiftWorkflow({
        config,
        checkpointStore: new CheckpointStore(stateDir),
        patrolCursorStore: cursorStore,
        llmClient: makeClient(),
        sleep: async () => {},
      });
      assert.deepEqual(run3.checkpoint.completedModules.sort(), ["app/auth.py", "app/routes.py"]);
      assert.equal(calls.some((p) => p.includes("app/unrelated.py")), false);
      assert.equal(cursorStore.get(repoDir)?.lastCommitSha, secondSha);

      // --full forces all 3 modules even when HEAD === lastCommitSha
      calls = [];
      const run4 = await runNightshiftWorkflow({
        config,
        checkpointStore: new CheckpointStore(stateDir),
        patrolCursorStore: cursorStore,
        llmClient: makeClient(),
        fullScan: true,
        sleep: async () => {},
      });
      assert.equal(run4.checkpoint.completedModules.length, 3);

      // Force-push / missing commit SHA falls back cleanly to full scan
      cursorStore.set(repoDir, "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef", "old-run");
      calls = [];
      const run5 = await runNightshiftWorkflow({
        config,
        checkpointStore: new CheckpointStore(stateDir),
        patrolCursorStore: cursorStore,
        llmClient: makeClient(),
        sleep: async () => {},
      });
      assert.equal(run5.checkpoint.completedModules.length, 3);
      assert.equal(cursorStore.get(repoDir)?.lastCommitSha, secondSha);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
