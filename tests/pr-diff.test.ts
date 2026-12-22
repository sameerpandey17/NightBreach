import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadConfig } from "../src/config.js";
import { parseCliArgs } from "../src/index.js";
import {
  buildDraftPrBody,
  createOrFindDraftPr,
  parseGitHubOwnerRepo,
} from "../src/integrations/pr-creator.js";
import { LlmClient } from "../src/llm/client.js";
import { runNightshiftWorkflow } from "../src/workflow/nightshift.js";

describe("Everyday PR & Diff workflows", () => {
  it("parses branded NightBreach subcommands and --diff / --open-prs flags cleanly", () => {
    assert.equal(parseCliArgs(["run"]).fastTest, true);
    assert.equal(parseCliArgs(["night"]).overnight, true);
    assert.equal(parseCliArgs(["diff", "origin/main"]).diffBase, "origin/main");
    assert.equal(parseCliArgs(["report"]).reportOnly, true);
    assert.equal(parseCliArgs(["patrol"]).overnight, true);
    assert.equal(parseCliArgs(["strike"]).fastTest, true);
    assert.equal(parseCliArgs(["guard", "origin/main"]).diffBase, "origin/main");
    assert.equal(parseCliArgs(["debrief"]).reportOnly, true);
    assert.equal(parseCliArgs(["status"]).statusOnly, true);
    assert.equal(parseCliArgs(["--diff"]).diffBase, "main");
    assert.equal(parseCliArgs(["--diff", "origin/main"]).diffBase, "origin/main");
    assert.equal(parseCliArgs(["--diff=HEAD~3", "--open-prs"]).diffBase, "HEAD~3");
    assert.equal(parseCliArgs(["--diff=HEAD~3", "--open-prs"]).openPrs, true);
  });

  it("parses GitHub owner/repo from HTTPS, SSH, and slug formats", () => {
    assert.deepEqual(parseGitHubOwnerRepo("https://github.com/acme/nightbreach.git"), {
      owner: "acme",
      repo: "nightbreach",
    });
    assert.deepEqual(parseGitHubOwnerRepo("git@github.com:acme/nightbreach.git"), {
      owner: "acme",
      repo: "nightbreach",
    });
    assert.deepEqual(parseGitHubOwnerRepo("acme/nightbreach"), {
      owner: "acme",
      repo: "nightbreach",
    });
  });

  it("creates a Draft PR when none exists and deduplicates idempotently when one is already open", async () => {
    const body = buildDraftPrBody(
      {
        id: "SQLI-1",
        sourceAgent: "input-auditor",
        file: "app/db.py",
        lineStart: 4,
        lineEnd: 6,
        category: "SQL Injection",
        cweId: "CWE-89",
        severity: "Critical",
        confidence: 95,
        attackScenario: "Raw f-string SQL query",
        proofOfConcept: "assert get_user(conn, \"' OR 1=1--\") is None",
        suggestedFix: "Use bind parameters",
        autoFixable: true,
        origin: "agent_blind_spot",
      },
      {
        findingId: "SQLI-1",
        branch: "nightshift/fix-SQLI-1",
        status: "passed",
        attempts: 1,
        summary: "Parameterized SQL query and added regression test.",
        testsPassed: true,
        sonarPassed: true,
        completedAt: new Date().toISOString(),
      },
    );
    assert.match(body, /CWE-89/);
    assert.match(body, /Draft PR/);
    assert.match(body, /Automated Test Suite:\*\* PASSED/);

    let postPayloads: Array<Record<string, unknown>> = [];
    const createFetch = (async (input: string | URL | Request, init?: RequestInit) => {
      if (init?.method === "POST") {
        postPayloads.push(JSON.parse(String(init.body)) as Record<string, unknown>);
        return new Response(
          JSON.stringify({ html_url: "https://github.com/acme/app/pull/42" }),
          { status: 201, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response(JSON.stringify([]), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }) as typeof fetch;

    const created = await createOrFindDraftPr({
      owner: "acme",
      repo: "app",
      headBranch: "nightshift/fix-SQLI-1",
      baseBranch: "main",
      title: "[NightBreach] Fix SQL Injection",
      body,
      githubToken: "fake-token",
      fetchFn: createFetch,
    });
    assert.equal(created.created, true);
    assert.equal(created.prUrl, "https://github.com/acme/app/pull/42");
    assert.equal(postPayloads[0]?.["draft"], true);

    // Second call when PR already exists -> must NOT POST a duplicate
    let postCalled = false;
    const existingFetch = (async (_input: string | URL | Request, init?: RequestInit) => {
      if (init?.method === "POST") {
        postCalled = true;
      }
      return new Response(
        JSON.stringify([{ html_url: "https://github.com/acme/app/pull/42" }]),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }) as typeof fetch;

    const deduped = await createOrFindDraftPr({
      owner: "acme",
      repo: "app",
      headBranch: "nightshift/fix-SQLI-1",
      baseBranch: "main",
      title: "[NightBreach] Fix SQL Injection",
      body,
      githubToken: "fake-token",
      fetchFn: existingFetch,
    });
    assert.equal(deduped.created, false);
    assert.equal(deduped.alreadyExisted, true);
    assert.equal(postCalled, false);
  });

  it("audits ONLY changed files in incremental --diff mode to save tokens on daily PR checks", async () => {
    const dir = mkdtempSync(join(tmpdir(), "nightbreach-diff-"));
    try {
      const repoDir = join(dir, "repo");
      mkdirSync(join(repoDir, "app"), { recursive: true });
      writeFileSync(join(repoDir, "app", "unchanged.py"), "def old(x): return eval(x)\n", "utf-8");
      writeFileSync(join(repoDir, "app", "changed.py"), "def fresh(x): return eval(x)\n", "utf-8");

      const config = {
        ...loadConfig({}, dir),
        targetRepoPath: repoDir,
        stateDir: join(dir, "state"),
        runsDir: join(dir, "runs"),
        pacingIntervalMs: 0,
        maxAutoFixes: 0,
      };

      const auditedFiles: string[] = [];
      const llmClient = new LlmClient({
        config,
        invokeModel: async ({ userPrompt }) => {
          auditedFiles.push(userPrompt);
          return JSON.stringify({ findings: [] });
        },
      });

      const res = await runNightshiftWorkflow({
        config,
        llmClient,
        changedFilesOverride: ["app/changed.py"],
        sleep: async () => {},
      });

      assert.equal(res.checkpoint.phase, "completed");
      assert.deepEqual(res.checkpoint.completedModules, ["app/changed.py"]);
      assert.equal(auditedFiles.some((p) => p.includes("app/unchanged.py")), false);
      assert.equal(auditedFiles.some((p) => p.includes("app/changed.py")), true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
