import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { scanRepo } from "../src/integrations/repo-scanner.js";
import { runStaticPreScan } from "../src/integrations/static-analyzer.js";
import { routeAgentsForModule } from "../src/agents/orchestrator.js";
import { verifyFindingsGrounding } from "../src/agents/verifier.js";
import { buildSarifReport } from "../src/report/sarif.js";
import { createInitialCheckpoint } from "../src/state/checkpoint.js";

function withTempDir(fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "nightbreach-v2-"));
  try {
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe("v2 Polyglot & Smart Orchestration", () => {
  it("scans Python, TypeScript, and Go files, detects global auth middleware, and routes only needed agents", () => {
    withTempDir((dir) => {
      mkdirSync(join(dir, "src"), { recursive: true });
      writeFileSync(
        join(dir, "src", "server.ts"),
        [
          'import express from "express";',
          "const app = express();",
          "app.use(authMiddleware);",
          'app.get("/api/orders/:id", (req, res) => res.json({}));',
        ].join("\n"),
        "utf-8",
      );
      writeFileSync(
        join(dir, "src", "math_utils.py"),
        "def add(a: int, b: int) -> int:\n    return a + b\n",
        "utf-8",
      );
      writeFileSync(
        join(dir, "src", "handler.go"),
        'package main\nimport "github.com/gin-gonic/gin"\nfunc reg(r *gin.Engine) { r.POST("/run", run) }\n',
        "utf-8",
      );

      const scan = scanRepo(dir);
      assert.equal(scan.modules.length, 3);
      assert.ok(scan.architecture.languages.includes("typescript"));
      assert.ok(scan.architecture.languages.includes("python"));
      assert.ok(scan.architecture.languages.includes("go"));
      assert.ok(scan.architecture.frameworks.includes("Express"));
      assert.ok(scan.architecture.frameworks.includes("Gin"));
      assert.equal(scan.architecture.globalAuthMiddlewares.length, 1);

      const preScan = runStaticPreScan(dir, scan.modules);
      const mathMod = scan.modules.find((m) => m.relativePath === "src/math_utils.py")!;
      const serverMod = scan.modules.find((m) => m.relativePath === "src/server.ts")!;

      const mathRoute = routeAgentsForModule(mathMod, preScan.signalsByFile.get(mathMod.relativePath), []);
      assert.equal(mathRoute.skipped, true);
      assert.equal(mathRoute.agents.length, 0);

      const serverRoute = routeAgentsForModule(serverMod, preScan.signalsByFile.get(serverMod.relativePath), []);
      assert.equal(serverRoute.skipped, false);
      assert.ok(serverRoute.agents.includes("auth-auditor"));
    });
  });

  it("detects leaked secrets deterministically at 0 LLM cost while ignoring placeholders", () => {
    withTempDir((dir) => {
      mkdirSync(join(dir, "app"), { recursive: true });
      const fakeAwsKey = "AKIA" + "IOSFODNN7REALKEY";
      writeFileSync(
        join(dir, "app", "creds.py"),
        [
          `AWS_ACCESS_KEY_ID = "${fakeAwsKey}"`,
          'DUMMY_KEY = "AKIAEXAMPLE0000000000"',
        ].join("\n"),
        "utf-8",
      );
      writeFileSync(
        join(dir, "requirements.txt"),
        "http://insecure.example.com/pkg.whl\n",
        "utf-8",
      );

      const scan = scanRepo(dir);
      const preScan = runStaticPreScan(dir, scan.modules);
      assert.equal(preScan.findings.length, 2);
      assert.ok(preScan.findings.some((f) => f.cweId === "CWE-798"));
      assert.ok(preScan.findings.some((f) => f.cweId === "CWE-494"));
    });
  });

  it("rejects hallucinated line numbers and ungrounded evidence snippets deterministically", () => {
    withTempDir((dir) => {
      mkdirSync(join(dir, "app"), { recursive: true });
      writeFileSync(join(dir, "app", "real.py"), "def hello():\n    return 'world'\n", "utf-8");

      const res = verifyFindingsGrounding(dir, [
        {
          id: "HALLUC-LINE",
          sourceAgent: "input-auditor",
          file: "app/real.py",
          lineStart: 99,
          lineEnd: 105,
          category: "SQL Injection",
          severity: "Critical",
          confidence: 90,
          attackScenario: "Made up line",
          suggestedFix: "None",
          autoFixable: false,
        },
        {
          id: "HALLUC-SNIPPET",
          sourceAgent: "input-auditor",
          file: "app/real.py",
          lineStart: 1,
          lineEnd: 2,
          category: "Command Injection",
          severity: "High",
          confidence: 88,
          evidenceSnippet: "subprocess.Popen(user_cmd, shell=True)",
          attackScenario: "Hallucinated snippet",
          suggestedFix: "None",
          autoFixable: false,
        },
        {
          id: "GROUNDED-1",
          sourceAgent: "config-auditor",
          file: "app/real.py",
          lineStart: 1,
          lineEnd: 2,
          category: "Example Finding",
          severity: "Low",
          confidence: 70,
          evidenceSnippet: "def hello(): return 'world'",
          attackScenario: "Grounded snippet",
          suggestedFix: "Keep",
          autoFixable: false,
        },
      ]);

      assert.equal(res.verified.length, 1);
      assert.equal(res.verified[0]?.id, "GROUNDED-1");
      assert.equal(res.rejected.length, 2);
    });
  });

  it("generates valid SARIF 2.1.0 output with CWE rules and physical file regions", () => {
    const cp = createInitialCheckpoint("./repo", "shift-sarif");
    cp.findings.push({
      id: "INP-1",
      sourceAgent: "input-auditor",
      file: "app/db.py",
      lineStart: 5,
      lineEnd: 7,
      category: "SQL Injection",
      cweId: "CWE-89",
      owaspCategory: "A03:2021-Injection",
      cvssScore: 9.1,
      severity: "Critical",
      confidence: 95,
      attackScenario: "Unsanitized SQL query",
      suggestedFix: "Use bind parameters",
      autoFixable: true,
      origin: "agent_blind_spot",
    });

    const sarif = buildSarifReport(cp);
    assert.equal(sarif.version, "2.1.0");
    assert.equal(sarif.runs[0].tool.driver.name, "NightBreach");
    assert.equal(sarif.runs[0].tool.driver.rules.length, 1);
    assert.equal(sarif.runs[0].results.length, 1);
    assert.equal(sarif.runs[0].results[0]?.["ruleId"], "CWE-89");
    assert.equal(sarif.runs[0].results[0]?.["level"], "error");
  });

  it("never skips API route or config files even when grep signals are quiet, while still skipping __init__.py", () => {
    withTempDir((dir) => {
      mkdirSync(join(dir, "backend", "app", "api"), { recursive: true });
      writeFileSync(join(dir, "backend", "app", "api", "stream.py"), "def stream():\n    yield b'frame'\n", "utf-8");
      writeFileSync(join(dir, "backend", "app", "api", "__init__.py"), "", "utf-8");
      writeFileSync(join(dir, "backend", "app", "config.py"), "APP_ENV = 'prod'\n", "utf-8");

      const scan = scanRepo(dir);
      const preScan = runStaticPreScan(dir, scan.modules);

      const streamMod = scan.modules.find((m) => m.relativePath === "backend/app/api/stream.py")!;
      const initMod = scan.modules.find((m) => m.relativePath === "backend/app/api/__init__.py")!;
      const cfgMod = scan.modules.find((m) => m.relativePath === "backend/app/config.py")!;

      const streamRoute = routeAgentsForModule(streamMod, preScan.signalsByFile.get(streamMod.relativePath), []);
      assert.equal(streamRoute.skipped, false);
      assert.ok(streamRoute.agents.includes("auth-auditor"));
      assert.ok(streamRoute.agents.includes("input-auditor"));

      const cfgRoute = routeAgentsForModule(cfgMod, preScan.signalsByFile.get(cfgMod.relativePath), []);
      assert.equal(cfgRoute.skipped, false);
      assert.ok(cfgRoute.agents.includes("config-auditor"));

      const initRoute = routeAgentsForModule(initMod, preScan.signalsByFile.get(initMod.relativePath), []);
      assert.equal(initRoute.skipped, true);
    });
  });
});
