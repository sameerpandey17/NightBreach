import type { ScannedModule } from "./repo-scanner.js";

export type SymbolKind =
  | "cli_command"
  | "http_route"
  | "security_helper"
  | "function"
  | "class";

export type EntrypointClass = "CLI_ONLY" | "HTTP_EXPOSED" | "INTERNAL_HELPER";

export interface CodeSymbol {
  readonly id: string;
  readonly file: string;
  readonly name: string;
  readonly kind: SymbolKind;
  readonly line: number;
  readonly snippet: string;
  readonly tokens: readonly string[];
}

export interface RetrievedSymbolSnippet {
  readonly file: string;
  readonly name: string;
  readonly kind: SymbolKind;
  readonly line: number;
  readonly score: number;
  readonly snippet: string;
}

export interface RetrievedRagContext {
  readonly entrypointClass: EntrypointClass;
  readonly callerSummary: readonly string[];
  readonly securityPatternsDetected: readonly string[];
  readonly snippets: readonly RetrievedSymbolSnippet[];
  readonly formattedPromptBlock: string;
}

export interface RagIndexStats {
  readonly filesIndexed: number;
  readonly totalSymbols: number;
  readonly httpRoutes: number;
  readonly cliCommands: number;
  readonly securityHelpers: number;
}

const STOP_WORDS = new Set([
  "def", "async", "class", "return", "import", "from", "self", "none", "true", "false",
  "const", "let", "var", "function", "export", "public", "private", "string", "number",
  "dict", "list", "tuple", "bool", "any", "void", "else", "elif", "with", "pass", "type",
]);

function tokenize(text: string): string[] {
  const raw = text.toLowerCase().split(/[^a-z0-9_]+/);
  const out: string[] = [];
  for (const w of raw) {
    if (w.length >= 3 && !STOP_WORDS.has(w)) {
      out.push(w);
    }
  }
  return out;
}

function isTestFile(relativePath: string): boolean {
  const lower = relativePath.toLowerCase();
  return (
    lower.startsWith("tests/") ||
    lower.startsWith("test/") ||
    lower.includes("/tests/") ||
    lower.includes("/__tests__/") ||
    lower.includes(".test.") ||
    lower.includes(".spec.") ||
    /(?:^|\/)test_[^/]+\.py$/.test(lower)
  );
}

function isCliDecorator(line: string): boolean {
  const lower = line.toLowerCase();
  return (
    lower.includes(".command(") ||
    lower.includes("@click.") ||
    lower.includes("typer.typer") ||
    lower.includes("argparse.argumentparser")
  );
}

function isHttpDecorator(line: string): boolean {
  const lower = line.toLowerCase();
  return (
    /@(?:app|router|bp|blueprint)\.(?:get|post|put|patch|delete|route)\(/.test(lower) ||
    /@(?:get|post|put|delete|patch|request)mapping\b/.test(lower)
  );
}

function isSecurityHelperSymbol(name: string, snippet: string): boolean {
  const combined = `${name} ${snippet}`.toLowerCase();
  return (
    combined.includes("tenant_scope") ||
    combined.includes("system_scope") ||
    combined.includes("hostguard") ||
    combined.includes("guardedbackend") ||
    combined.includes("guarded_transport") ||
    combined.includes("instancekey") ||
    combined.includes("aad=") ||
    combined.includes("verify_token") ||
    combined.includes("get_current_user") ||
    combined.includes("require_admin") ||
    combined.includes("require_auth") ||
    combined.includes("row_level") ||
    combined.includes("rls") ||
    combined.includes("middleware")
  );
}

function extractModuleStem(relativePath: string): string {
  const noExt = relativePath.replace(/\.(?:py|ts|tsx|js|jsx|go|java|rs)$/i, "");
  return noExt.replace(/\/__init__$/, "").replace(/\/index$/, "");
}

function moduleText(mod: ScannedModule): string {
  return mod.chunks.map((c) => c.content).join("\n");
}

function extractSymbolsFromModule(mod: ScannedModule): CodeSymbol[] {
  const lines = moduleText(mod)
    .split(/\r?\n/)
    .map((l) => l.replace(/^\s*\d+\s*[:|]\s?/, ""));
  const symbols: CodeSymbol[] = [];

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i] ?? "";
    const pyMatch = /^\s*(?:async\s+)?(?:def|class)\s+([A-Za-z_][A-Za-z0-9_]*)/.exec(line);
    const tsMatch = /^\s*(?:export\s+)?(?:async\s+)?(?:function|class)\s+([A-Za-z_][A-Za-z0-9_]*)/.exec(line);
    const goMatch = /^\s*func\s+(?:\([^)]+\)\s*)?([A-Za-z_][A-Za-z0-9_]*)/.exec(line);
    const match = pyMatch ?? tsMatch ?? goMatch;
    if (!match?.[1]) continue;

    const name = match[1];
    const isClass = /\bclass\s+/.test(line);
    const prevContext = lines.slice(Math.max(0, i - 3), i).join("\n");
    const snippetLines = lines.slice(i, Math.min(lines.length, i + 8));
    const snippet = snippetLines.join("\n").slice(0, 420);

    let kind: SymbolKind = isClass ? "class" : "function";
    if (isCliDecorator(prevContext)) {
      kind = "cli_command";
    } else if (isHttpDecorator(prevContext)) {
      kind = "http_route";
    } else if (isSecurityHelperSymbol(name, snippet)) {
      kind = "security_helper";
    }

    symbols.push({
      id: `${mod.relativePath}:${i + 1}:${name}`,
      file: mod.relativePath,
      name,
      kind,
      line: i + 1,
      snippet,
      tokens: tokenize(`${mod.relativePath} ${name} ${snippet}`),
    });
  }

  return symbols;
}

/**
 * Hybrid Code-Graph + BM25 RAG Index built at 0 LLM tokens during Intake.
 * Solves single-chunk false positives by retrieving cross-file callers,
 * CLI-vs-HTTP entrypoints, and imported security/RLS helper implementations.
 */
export class CodebaseRagIndex {
  private readonly symbols: CodeSymbol[] = [];
  private readonly df = new Map<string, number>();
  private readonly avgDocLen: number;
  private readonly callersByTargetFile = new Map<string, Set<string>>();
  private readonly fileIsCli = new Set<string>();
  private readonly fileIsHttp = new Set<string>();
  private readonly globalSecurityPatterns = new Set<string>();
  public readonly stats: RagIndexStats;

  constructor(modules: readonly ScannedModule[]) {
    const nonTests = modules.filter((m) => !isTestFile(m.relativePath));
    let httpRoutes = 0;
    let cliCommands = 0;
    let securityHelpers = 0;

    // 1. Extract symbols and file entrypoint classifications
    const stemToFiles = new Map<string, string[]>();
    for (const mod of nonTests) {
      const stem = extractModuleStem(mod.relativePath);
      const dotted = stem.replace(/\//g, ".");
      const base = stem.split("/").pop() ?? stem;
      for (const key of [stem, dotted, base]) {
        if (key.length < 3) continue;
        const list = stemToFiles.get(key) ?? [];
        list.push(mod.relativePath);
        stemToFiles.set(key, list);
      }

      const text = moduleText(mod);
      if (mod.routes.length > 0) {
        this.fileIsHttp.add(mod.relativePath);
      }
      if (
        mod.relativePath.toLowerCase().includes("cli.py") ||
        isCliDecorator(text)
      ) {
        this.fileIsCli.add(mod.relativePath);
      }

      const lowerContent = text.toLowerCase();
      if (lowerContent.includes("tenant_scope") || lowerContent.includes("system_scope")) {
        this.globalSecurityPatterns.add("Session-level tenant_scope / system_scope isolation (RLS)");
      }
      if (
        lowerContent.includes("aad=") &&
        (lowerContent.includes("encrypt") || lowerContent.includes("decrypt"))
      ) {
        this.globalSecurityPatterns.add("AEAD tenant-bound encryption (aad=)");
      }
      if (lowerContent.includes("guardedbackend") || lowerContent.includes("hostguard")) {
        this.globalSecurityPatterns.add("Connect-time DNS/SSRF HostGuard transport");
      }

      const extracted = extractSymbolsFromModule(mod);
      for (const sym of extracted) {
        this.symbols.push(sym);
        if (sym.kind === "http_route") httpRoutes += 1;
        else if (sym.kind === "cli_command") cliCommands += 1;
        else if (sym.kind === "security_helper") securityHelpers += 1;

        const seen = new Set(sym.tokens);
        for (const tok of seen) {
          this.df.set(tok, (this.df.get(tok) ?? 0) + 1);
        }
      }
    }

    // 2. Build cross-file caller graph from module imports
    for (const caller of nonTests) {
      for (const imp of caller.imports) {
        const clean = imp.replace(/^\.+/, "").replace(/\//g, ".");
        const candidates = [clean, clean.split(".").pop() ?? clean];
        for (const cand of candidates) {
          const targets = stemToFiles.get(cand);
          if (!targets) continue;
          for (const targetFile of targets) {
            if (targetFile === caller.relativePath) continue;
            const set = this.callersByTargetFile.get(targetFile) ?? new Set<string>();
            set.add(caller.relativePath);
            this.callersByTargetFile.set(targetFile, set);
          }
        }
      }
    }

    const totalLen = this.symbols.reduce((acc, s) => acc + s.tokens.length, 0);
    this.avgDocLen = this.symbols.length > 0 ? totalLen / this.symbols.length : 1;

    this.stats = {
      filesIndexed: nonTests.length,
      totalSymbols: this.symbols.length,
      httpRoutes,
      cliCommands,
      securityHelpers,
    };
  }

  public retrieveContextForModule(
    target: ScannedModule,
    options?: { readonly topK?: number; readonly maxChars?: number },
  ): RetrievedRagContext {
    const topK = options?.topK ?? 5;
    const maxChars = options?.maxChars ?? 1800;

    // 1. Classify entrypoint reachability using the caller graph
    const rawCallers = [...(this.callersByTargetFile.get(target.relativePath) ?? [])].sort((a, b) =>
      a.localeCompare(b),
    );
    const hasHttpCaller = rawCallers.some((c) => this.fileIsHttp.has(c));
    const hasCliCaller = rawCallers.some((c) => this.fileIsCli.has(c));

    let entrypointClass: EntrypointClass = "INTERNAL_HELPER";
    if (this.fileIsHttp.has(target.relativePath) || hasHttpCaller) {
      entrypointClass = "HTTP_EXPOSED";
    } else if (this.fileIsCli.has(target.relativePath) || (hasCliCaller && !hasHttpCaller)) {
      entrypointClass = "CLI_ONLY";
    }

    const callerSummary = rawCallers.slice(0, 6).map((c) => {
      const tag = this.fileIsHttp.has(c)
        ? "HTTP_ROUTE"
        : this.fileIsCli.has(c)
          ? "CLI_COMMAND"
          : "INTERNAL";
      return `${c} [${tag}]`;
    });

    // 2. Hybrid Symbol-Graph + BM25 retrieval for cross-file security helpers & referenced symbols
    const queryTokens = tokenize(
      `${target.imports.join(" ")} ${moduleText(target).slice(0, 3500)}`,
    );
    const querySet = new Set(queryTokens);
    const N = Math.max(1, this.symbols.length);
    const k1 = 1.2;
    const b = 0.75;

    const scored: RetrievedSymbolSnippet[] = [];
    for (const sym of this.symbols) {
      if (sym.file === target.relativePath) continue;

      // Exact symbol name referenced in target file gets strong graph boost
      const exactNameHit = querySet.has(sym.name.toLowerCase());
      const securityBoost = sym.kind === "security_helper" ? 2.5 : sym.kind === "cli_command" ? 1.2 : 1.0;

      // Compute BM25 score across overlapping tokens
      const tfMap = new Map<string, number>();
      for (const tok of sym.tokens) {
        if (querySet.has(tok)) {
          tfMap.set(tok, (tfMap.get(tok) ?? 0) + 1);
        }
      }
      if (tfMap.size === 0 && !exactNameHit) continue;

      let bm25 = 0;
      const docLen = Math.max(1, sym.tokens.length);
      for (const [tok, tf] of tfMap.entries()) {
        const df = this.df.get(tok) ?? 1;
        const idf = Math.log(1 + (N - df + 0.5) / (df + 0.5));
        bm25 += idf * ((tf * (k1 + 1)) / (tf + k1 * (1 - b + b * (docLen / this.avgDocLen))));
      }

      const finalScore = (bm25 + (exactNameHit ? 6.0 : 0)) * securityBoost;
      if (finalScore >= 3.5) {
        scored.push({
          file: sym.file,
          name: sym.name,
          kind: sym.kind,
          line: sym.line,
          score: Number(finalScore.toFixed(2)),
          snippet: sym.snippet,
        });
      }
    }

    scored.sort((a, b) => b.score - a.score || a.file.localeCompare(b.file));
    const selected: RetrievedSymbolSnippet[] = [];
    let usedChars = 0;
    for (const item of scored) {
      if (selected.length >= topK) break;
      if (usedChars + item.snippet.length > maxChars && selected.length > 0) continue;
      selected.push(item);
      usedChars += item.snippet.length;
    }

    const securityPatternsDetected = [...this.globalSecurityPatterns].sort((a, b) =>
      a.localeCompare(b),
    );

    const lines: string[] = [
      `Verified Cross-File Code-RAG Context (0-token Symbol-Graph + BM25):`,
      `- Entrypoint Classification: ${entrypointClass}${entrypointClass === "CLI_ONLY" ? " (local operator CLI — NOT an unauthenticated web route!)" : entrypointClass === "INTERNAL_HELPER" ? " (internal helper — verify whether callers enforce auth/scope before flagging)" : ""}`,
      `- Known Cross-File Callers: ${callerSummary.length > 0 ? callerSummary.join(", ") : "None detected"}`,
      `- Repo-Wide Security Controls Detected: ${securityPatternsDetected.length > 0 ? securityPatternsDetected.join("; ") : "None detected"}`,
    ];

    if (selected.length > 0) {
      lines.push(`- Related Cross-File Symbols Retrieved:`);
      for (const s of selected) {
        lines.push(`  * [${s.kind}] ${s.file}:${s.line} \`${s.name}\`:\n    ${s.snippet.replace(/\r?\n/g, "\n    ")}`);
      }
    }

    return {
      entrypointClass,
      callerSummary,
      securityPatternsDetected,
      snippets: selected,
      formattedPromptBlock: lines.join("\n"),
    };
  }
}
