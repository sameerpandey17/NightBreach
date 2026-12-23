import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import {
  detectRepoTestCommand,
  getAdapterForFile,
  type DetectedRoute,
  type LanguageId,
  type TestCommand,
} from "./language-adapters.js";

export const IGNORED_DIRS = new Set([
  ".git",
  ".venv",
  "venv",
  "env",
  "__pycache__",
  "node_modules",
  ".pytest_cache",
  ".mypy_cache",
  ".ruff_cache",
  ".tox",
  ".eggs",
  "dist",
  "dist-test",
  "build",
  "target",
  ".next",
  "coverage",
  "vendor",
  "third_party",
]);

const VENDORED_ASSET_RE = /^(jquery|bootstrap|popper|lodash|moment|d3|chart|vue|react|angular)([.-].*)?\.js$/i;

export type DiscoveredRoute = DetectedRoute;

export interface CodeChunk {
  readonly file: string;
  readonly chunkIndex: number;
  readonly totalChunks: number;
  readonly lineStart: number;
  readonly lineEnd: number;
  readonly content: string;
}

export interface ScannedModule {
  readonly relativePath: string;
  readonly absolutePath: string;
  readonly language: LanguageId;
  readonly lineCount: number;
  readonly byteSize: number;
  readonly imports: readonly string[];
  readonly frameworks: readonly string[];
  readonly routes: readonly DiscoveredRoute[];
  readonly chunks: readonly CodeChunk[];
}

export interface RepoArchitectureContext {
  readonly languages: readonly LanguageId[];
  readonly frameworks: readonly string[];
  readonly globalAuthMiddlewares: readonly string[];
  readonly testCommand: TestCommand;
  readonly totalFiles: number;
  readonly totalRoutes: number;
}

export interface RepoScanResult {
  readonly repoPath: string;
  readonly modules: readonly ScannedModule[];
  readonly totalRoutes: number;
  readonly architecture: RepoArchitectureContext;
}

export interface ScanRepoOptions {
  readonly maxCharsPerChunk?: number;
  readonly maxFileBytes?: number;
  readonly ignoreDirs?: ReadonlySet<string>;
  readonly languages?: readonly LanguageId[];
}

function normalizePosix(p: string): string {
  return p.replace(/\\/g, "/");
}

export function detectRoutesInPython(file: string, content: string): DiscoveredRoute[] {
  const adapter = getAdapterForFile("sample.py");
  return adapter ? adapter.detectRoutes(file, content) : [];
}

export function chunkSourceCode(
  file: string,
  content: string,
  maxCharsPerChunk: number = 8000,
): CodeChunk[] {
  const lines = content.split(/\r?\n/);
  if (lines.length === 0) {
    return [];
  }

  const rawChunks: Array<{ lineStart: number; lineEnd: number; content: string }> = [];
  let currentLines: string[] = [];
  let currentChars = 0;
  let chunkStartLine = 1;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i] ?? "";
    const numbered = `${i + 1}: ${line}`;
    const addedLen = numbered.length + 1;

    if (currentLines.length > 0 && currentChars + addedLen > maxCharsPerChunk) {
      rawChunks.push({
        lineStart: chunkStartLine,
        lineEnd: i,
        content: currentLines.join("\n"),
      });
      currentLines = [];
      currentChars = 0;
      chunkStartLine = i + 1;
    }

    currentLines.push(numbered);
    currentChars += addedLen;
  }

  if (currentLines.length > 0) {
    rawChunks.push({
      lineStart: chunkStartLine,
      lineEnd: lines.length,
      content: currentLines.join("\n"),
    });
  }

  const totalChunks = rawChunks.length;
  return rawChunks.map((chunk, idx) => ({
    file,
    chunkIndex: idx,
    totalChunks,
    lineStart: chunk.lineStart,
    lineEnd: chunk.lineEnd,
    content: chunk.content,
  }));
}

export const chunkPythonSource = chunkSourceCode;

export function scanRepo(
  targetRepoPath: string,
  options: ScanRepoOptions = {},
): RepoScanResult {
  const repoPath = resolve(targetRepoPath);
  const maxCharsPerChunk = options.maxCharsPerChunk ?? 8000;
  const maxFileBytes = options.maxFileBytes ?? 512 * 1024;
  const ignoreDirs = options.ignoreDirs ?? IGNORED_DIRS;
  const allowedLanguages = options.languages ? new Set(options.languages) : undefined;

  if (!existsSync(repoPath)) {
    return {
      repoPath,
      modules: [],
      totalRoutes: 0,
      architecture: {
        languages: [],
        frameworks: [],
        globalAuthMiddlewares: [],
        testCommand: detectRepoTestCommand(repoPath),
        totalFiles: 0,
        totalRoutes: 0,
      },
    };
  }

  const sourceFiles: string[] = [];

  const walk = (dir: string): void => {
    const entries = readdirSync(dir, { withFileTypes: true }).sort((a, b) =>
      a.name.localeCompare(b.name),
    );
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (ignoreDirs.has(entry.name) || entry.name.endsWith(".egg-info")) {
          continue;
        }
        walk(join(dir, entry.name));
      } else if (entry.isFile()) {
        const adapter = getAdapterForFile(entry.name);
        if (!adapter) continue;
        if (allowedLanguages && !allowedLanguages.has(adapter.id)) continue;
        // Skip TypeScript declaration files and vendored/minified JS bundles to save tokens
        if (entry.name.endsWith(".d.ts") || entry.name.endsWith(".min.js") || VENDORED_ASSET_RE.test(entry.name)) continue;
        sourceFiles.push(join(dir, entry.name));
      }
    }
  };

  walk(repoPath);

  const modules: ScannedModule[] = [];
  const languageCounts = new Map<LanguageId, number>();
  const frameworkSet = new Set<string>();
  const middlewareList: string[] = [];
  let totalRoutes = 0;

  for (const absPath of sourceFiles) {
    const stats = statSync(absPath);
    if (stats.size > maxFileBytes) {
      continue;
    }
    const adapter = getAdapterForFile(absPath);
    if (!adapter) continue;

    const relPath = normalizePosix(relative(repoPath, absPath));
    const source = readFileSync(absPath, "utf-8");
    const routes = adapter.detectRoutes(relPath, source);
    const imports = adapter.extractImports(source);
    const frameworks = adapter.detectFrameworks(source);
    const middlewares = adapter.detectGlobalAuthMiddleware(relPath, source);
    const chunks = chunkSourceCode(relPath, source, maxCharsPerChunk);

    totalRoutes += routes.length;
    languageCounts.set(adapter.id, (languageCounts.get(adapter.id) ?? 0) + 1);
    for (const fw of frameworks) frameworkSet.add(fw);
    middlewareList.push(...middlewares);

    modules.push({
      relativePath: relPath,
      absolutePath: absPath,
      language: adapter.id,
      lineCount: source.split(/\r?\n/).length,
      byteSize: stats.size,
      imports,
      frameworks,
      routes,
      chunks,
    });
  }

  const languages = [...languageCounts.entries()]
    .sort((a, b) => b[1] - a[1])
    .map(([lang]) => lang);

  const testCommand = detectRepoTestCommand(repoPath, languages[0]);

  return {
    repoPath,
    modules,
    totalRoutes,
    architecture: {
      languages,
      frameworks: [...frameworkSet],
      globalAuthMiddlewares: middlewareList,
      testCommand,
      totalFiles: modules.length,
      totalRoutes,
    },
  };
}

/** Backwards-compatible wrapper scanning Python files. */
export function scanPythonRepo(
  targetRepoPath: string,
  options: Omit<ScanRepoOptions, "languages"> = {},
): RepoScanResult {
  return scanRepo(targetRepoPath, { ...options, languages: ["python"] });
}
