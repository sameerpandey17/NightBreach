import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { CodebaseRagIndex } from "../src/integrations/code-rag.js";
import { buildAuditorUserPrompt } from "../src/agents/auditors.js";
import type { ScannedModule } from "../src/integrations/repo-scanner.js";

function makeModule(
  overrides: Partial<ScannedModule> & { relativePath: string; content: string },
): ScannedModule {
  const lines = overrides.content.split("\n");
  return {
    relativePath: overrides.relativePath,
    absolutePath: `/repo/${overrides.relativePath}`,
    language: overrides.language ?? "python",
    byteSize: overrides.content.length,
    lineCount: lines.length,
    chunks: [
      {
        file: overrides.relativePath,
        chunkIndex: 0,
        totalChunks: 1,
        lineStart: 1,
        lineEnd: lines.length,
        content: overrides.content,
      },
    ],
    routes: overrides.routes ?? [],
    imports: overrides.imports ?? [],
    frameworks: overrides.frameworks ?? [],
  };
}

describe("CodebaseRagIndex (Hybrid Code-Graph + BM25 RAG)", () => {
  it("classifies CLI-only modules and retrieves cross-file security helpers via BM25 + symbol graph", () => {
    const cliMod = makeModule({
      relativePath: "app/cli.py",
      imports: ["app.admin.report"],
      content: [
        "import typer",
        "from app.admin import report",
        "admin = typer.Typer()",
        "@admin.command('companies')",
        "def admin_companies(slug: str | None = None):",
        "    return report.companies(slug=slug)",
      ].join("\n"),
    });

    const reportMod = makeModule({
      relativePath: "app/admin/report.py",
      imports: ["app.core.scope"],
      content: [
        "from app.core.scope import system_scope",
        "def companies(slug: str | None = None):",
        "    with system_scope('admin report'):",
        "        return []",
      ].join("\n"),
    });

    const scopeMod = makeModule({
      relativePath: "app/core/scope.py",
      content: [
        "def system_scope(reason: str):",
        "    # Enforces PostgreSQL RLS system scope for operator CLI only",
        "    return reason",
        "def tenant_scope(company_id: str):",
        "    # Enforces PostgreSQL RLS row_level isolation per tenant",
        "    return company_id",
      ].join("\n"),
    });

    const credsMod = makeModule({
      relativePath: "app/connectors/credentials.py",
      imports: ["app.core.crypto"],
      content: [
        "def load_secret(key, company_id, source_id, blob):",
        "    return key.decrypt(blob, aad=f'source-secret:{company_id}:{source_id}'.encode())",
      ].join("\n"),
    });

    const index = new CodebaseRagIndex([cliMod, reportMod, scopeMod, credsMod]);
    assert.equal(index.stats.filesIndexed, 4);
    assert.ok(index.stats.cliCommands >= 1);
    assert.ok(index.stats.securityHelpers >= 2);

    const ctx = index.retrieveContextForModule(reportMod);
    assert.equal(ctx.entrypointClass, "CLI_ONLY");
    assert.ok(ctx.callerSummary.some((c) => c.includes("app/cli.py [CLI_COMMAND]")));
    assert.ok(ctx.snippets.some((s) => s.name === "system_scope"));
    assert.ok(ctx.securityPatternsDetected.some((p) => p.includes("tenant_scope")));
    assert.ok(ctx.securityPatternsDetected.some((p) => p.includes("AEAD")));

    const prompt = buildAuditorUserPrompt(reportMod, 0, [], undefined, ctx);
    assert.match(prompt, /Verified Cross-File Code-RAG Context/);
    assert.match(prompt, /CLI_ONLY/);
    assert.match(prompt, /system_scope/);
  });

  it("classifies HTTP-exposed modules accurately when called by a route file", () => {
    const routeMod = makeModule({
      relativePath: "app/api/orders.py",
      imports: ["app.services.order_svc"],
      routes: [
        {
          file: "app/api/orders.py",
          language: "python",
          line: 3,
          framework: "fastapi",
          methodOrPattern: "@router.get('/orders/{id}')",
          hasAuthDecorator: false,
        },
      ],
      content: [
        "from app.services import order_svc",
        "@router.get('/orders/{order_id}')",
        "def get_order(order_id: str):",
        "    return order_svc.fetch_order(order_id)",
      ].join("\n"),
    });

    const svcMod = makeModule({
      relativePath: "app/services/order_svc.py",
      content: [
        "def fetch_order(order_id: str):",
        "    return db.query(order_id)",
      ].join("\n"),
    });

    const index = new CodebaseRagIndex([routeMod, svcMod]);
    const ctx = index.retrieveContextForModule(svcMod);
    assert.equal(ctx.entrypointClass, "HTTP_EXPOSED");
    assert.ok(ctx.callerSummary.some((c) => c.includes("app/api/orders.py [HTTP_ROUTE]")));
  });
});
