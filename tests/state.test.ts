import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CheckpointStore, createInitialCheckpoint } from "../src/state/checkpoint.js";
import { ShiftLogger } from "../src/state/logger.js";
import { loadConfig, parseDotEnv } from "../src/config.js";

function withTempDir(fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "nightbreach-state-"));
  try {
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe("config", () => {
  it("parses .env lines and strips quotes", () => {
    const vars = parseDotEnv(`
# comment
TARGET_REPO_PATH="./my-app"
PRIMARY_MODEL='groq:llama-3.3-70b-versatile'
MAX_LLM_CALLS=42
`);
    assert.equal(vars["TARGET_REPO_PATH"], "./my-app");
    assert.equal(vars["PRIMARY_MODEL"], "groq:llama-3.3-70b-versatile");
    assert.equal(vars["MAX_LLM_CALLS"], "42");
  });

  it("loads safe defaults when env vars are omitted", () => {
    const cfg = loadConfig({}, tmpdir());
    assert.equal(cfg.maxLlmCalls, 120);
    assert.equal(cfg.pacingIntervalMs, 480_000);
    assert.equal(cfg.minConfidence, 50);
  });
});

describe("CheckpointStore", () => {
  it("saves atomically and resumes incomplete runs without repeating completed modules", () => {
    withTempDir((dir) => {
      const store = new CheckpointStore(dir);
      const first = createInitialCheckpoint("./repo", "run-1");
      first.phase = "audit";
      first.completedModules.push("app/main.py");
      first.pendingModules.push("app/auth.py", "app/db.py");
      store.save(first);

      const { checkpoint, resumed } = store.loadOrCreate("./repo");
      assert.equal(resumed, true);
      assert.equal(checkpoint.runId, "run-1");
      assert.deepEqual(checkpoint.completedModules, ["app/main.py"]);
      assert.deepEqual(checkpoint.pendingModules, ["app/auth.py", "app/db.py"]);
      assert.equal(checkpoint.crashRecoveries.length, 1);
      assert.equal(checkpoint.crashRecoveries[0]?.fromPhase, "audit");
    });
  });

  it("starts a fresh run if previous checkpoint was completed", () => {
    withTempDir((dir) => {
      const store = new CheckpointStore(dir);
      const done = createInitialCheckpoint("./repo", "run-done");
      done.phase = "completed";
      store.save(done);

      const { checkpoint, resumed } = store.loadOrCreate("./repo");
      assert.equal(resumed, false);
      assert.notEqual(checkpoint.runId, "run-done");
    });
  });
});

describe("ShiftLogger", () => {
  it("appends structured JSONL entries and reads them back", () => {
    withTempDir((dir) => {
      const logger = new ShiftLogger(dir, "run-log-1");
      logger.log("system", "process.started", "Shift started");
      logger.log("auth-auditor", "module.audited", "Found 1 issue", {
        module: "app/auth.py",
        meta: { findings: 1 },
      });

      const entries = logger.readAll();
      assert.equal(entries.length, 2);
      assert.equal(entries[0]?.event, "process.started");
      assert.equal(entries[1]?.module, "app/auth.py");
      assert.equal(entries[1]?.meta?.["findings"], 1);
    });
  });
});
