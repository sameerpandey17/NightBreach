import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  chunkPythonSource,
  detectRoutesInPython,
  scanPythonRepo,
} from "../src/integrations/repo-scanner.js";
import { SonarQubeClient, type SonarFetchLike } from "../src/integrations/sonarqube.js";

function withTempDir(fn: (dir: string) => Promise<void> | void): Promise<void> | void {
  const dir = mkdtempSync(join(tmpdir(), "nightbreach-scanner-"));
  const cleanup = () => rmSync(dir, { recursive: true, force: true });
  try {
    const res = fn(dir);
    if (res && typeof (res as Promise<void>).finally === "function") {
      return (res as Promise<void>).finally(cleanup);
    }
    cleanup();
    return res;
  } catch (err) {
    cleanup();
    throw err;
  }
}

describe("repo-scanner", () => {
  it("ignores .git, .venv, __pycache__, and node_modules while discovering Python files and routes", () => {
    withTempDir((dir) => {
      mkdirSync(join(dir, ".git"), { recursive: true });
      mkdirSync(join(dir, ".venv", "lib"), { recursive: true });
      mkdirSync(join(dir, "__pycache__"), { recursive: true });
      mkdirSync(join(dir, "node_modules", "pkg"), { recursive: true });
      mkdirSync(join(dir, "app"), { recursive: true });

      writeFileSync(join(dir, ".git", "hook.py"), "print('ignored')\n", "utf-8");
      writeFileSync(join(dir, ".venv", "lib", "dep.py"), "print('ignored')\n", "utf-8");
      writeFileSync(join(dir, "__pycache__", "cached.py"), "print('ignored')\n", "utf-8");
      writeFileSync(join(dir, "node_modules", "pkg", "x.py"), "print('ignored')\n", "utf-8");

      writeFileSync(
        join(dir, "app", "routes.py"),
        [
          "from fastapi import FastAPI, Depends",
          "app = FastAPI()",
          "@app.get('/public/health')",
          "def health():",
          "    return {'ok': True}",
          "@app.delete('/admin/users/{uid}')",
          "def delete_user(uid: int, user=Depends(get_current_user)):",
          "    return {'deleted': uid}",
        ].join("\n"),
        "utf-8",
      );

      const scan = scanPythonRepo(dir);
      assert.equal(scan.modules.length, 1);
      assert.equal(scan.modules[0]?.relativePath, "app/routes.py");
      assert.equal(scan.totalRoutes, 2);
      assert.equal(scan.modules[0]?.routes[0]?.hasAuthDecorator, false);
      assert.equal(scan.modules[0]?.routes[1]?.hasAuthDecorator, true);
    });
  });

  it("chunks large Python files on clean line boundaries", () => {
    const lines = Array.from({ length: 50 }, (_, i) => `x_${i} = "${"a".repeat(25)}"`);
    const chunks = chunkPythonSource("app/big.py", lines.join("\n"), 300);
    assert.ok(chunks.length > 2);
    assert.equal(chunks[0]?.lineStart, 1);
    assert.equal(chunks[chunks.length - 1]?.lineEnd, 50);
    assert.equal(chunks[0]?.totalChunks, chunks.length);
  });

  it("detects Flask and Django route patterns", () => {
    const flaskRoutes = detectRoutesInPython(
      "views.py",
      "@login_required\n@app.route('/profile')\ndef profile():\n    pass\n",
    );
    assert.equal(flaskRoutes.length, 1);
    assert.equal(flaskRoutes[0]?.framework, "flask");
    assert.equal(flaskRoutes[0]?.hasAuthDecorator, true);

    const djangoRoutes = detectRoutesInPython(
      "urls.py",
      "urlpatterns = [path('orders/<int:pk>/', views.order_detail)]\n",
    );
    assert.equal(djangoRoutes.length, 1);
    assert.equal(djangoRoutes[0]?.framework, "django");
  });
});

describe("SonarQubeClient", () => {
  it("gracefully skips with a warning when SONAR_TOKEN or SONAR_PROJECT_KEY are unset", async () => {
    const client = new SonarQubeClient({
      sonarHostUrl: "https://sonarcloud.io",
      sonarToken: "",
      sonarProjectKey: "",
    });

    const snapshot = await client.fetchSnapshot();
    assert.equal(snapshot.configured, false);
    assert.equal(snapshot.issues.length, 0);
    assert.equal(snapshot.qualityGate, "SKIPPED");
    assert.ok(snapshot.warning);
  });

  it("parses open issues, security hotspots, and quality gate from mocked REST responses", async () => {
    const mockFetch: SonarFetchLike = async (input) => {
      const url = String(input);
      if (url.includes("/api/issues/search")) {
        return new Response(
          JSON.stringify({
            issues: [
              {
                key: "ISS-1",
                rule: "python:S3649",
                component: "proj:app/db.py",
                line: 42,
                message: "SQL injection risk",
                severity: "CRITICAL",
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes("/api/hotspots/search")) {
        return new Response(
          JSON.stringify({
            hotspots: [
              {
                key: "HS-2",
                ruleKey: "python:S4790",
                component: "proj:app/auth.py",
                line: 15,
                message: "Weak hash algorithm",
                vulnerabilityProbability: "HIGH",
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response(
        JSON.stringify({ projectStatus: { status: "OK" } }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    };

    const client = new SonarQubeClient(
      {
        sonarHostUrl: "https://sonarcloud.io",
        sonarToken: "fake-token",
        sonarProjectKey: "proj",
      },
      { fetchImpl: mockFetch },
    );

    const snapshot = await client.fetchSnapshot();
    assert.equal(snapshot.configured, true);
    assert.equal(snapshot.qualityGate, "PASSED");
    assert.equal(snapshot.issues.length, 2);
    assert.equal(snapshot.issues[0]?.file, "app/db.py");
    assert.equal(snapshot.issues[0]?.severity, "Critical");
    assert.equal(snapshot.issues[1]?.kind, "hotspot");
    assert.equal(snapshot.issues[1]?.severity, "High");
  });
});
