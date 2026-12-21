import { existsSync, readFileSync } from "node:fs";
import { extname, join } from "node:path";

export type LanguageId = "python" | "typescript" | "javascript" | "go" | "java" | "rust";

export interface TestCommand {
  readonly language: LanguageId;
  readonly bin: string;
  readonly args: readonly string[];
  readonly label: string;
}

export interface DetectedRoute {
  readonly file: string;
  readonly line: number;
  readonly language: LanguageId;
  readonly framework: string;
  readonly methodOrPattern: string;
  readonly hasAuthDecorator: boolean;
}

export interface LanguageAdapter {
  readonly id: LanguageId;
  readonly extensions: readonly string[];
  detectRoutes(file: string, content: string): DetectedRoute[];
  detectGlobalAuthMiddleware(file: string, content: string): string[];
  extractImports(content: string): string[];
  detectFrameworks(content: string): string[];
}

const AUTH_HINT_RE =
  /login_required|permission_required|jwt_required|auth_required|require_auth|requireAuth|isAuthenticated|verifyToken|authMiddleware|UseGuards|@PreAuthorize|@Secured|Depends\s*\([^)]*(?:auth|user|token|role|perm)/i;

const PYTHON_ADAPTER: LanguageAdapter = {
  id: "python",
  extensions: [".py"],
  detectRoutes(file, content) {
    const lines = content.split(/\r?\n/);
    const routes: DetectedRoute[] = [];
    const fastApiRe = /^\s*@(?:app|router|[a-zA-Z_][\w]*_router)\.(get|post|put|delete|patch|options|head|api_route)\s*\(([^)]*)\)/i;
    const flaskRe = /^\s*@(?:app|bp|blueprint|[a-zA-Z_][\w]*)\.(route)\s*\(([^)]*)\)/i;
    const djangoRe = /\b(?:re_path|path|url)\s*\(\s*r?["']([^"']+)["']/;

    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i] ?? "";
      const windowText = lines.slice(Math.max(0, i - 2), Math.min(lines.length, i + 4)).join("\n");
      const hasAuthDecorator = AUTH_HINT_RE.test(windowText);

      const m1 = fastApiRe.exec(line);
      if (m1) {
        routes.push({
          file,
          line: i + 1,
          language: "python",
          framework: "fastapi",
          methodOrPattern: `${(m1[1] ?? "").toUpperCase()} ${(m1[2] ?? "").trim()}`,
          hasAuthDecorator,
        });
        continue;
      }
      const m2 = flaskRe.exec(line);
      if (m2) {
        routes.push({
          file,
          line: i + 1,
          language: "python",
          framework: "flask",
          methodOrPattern: `ROUTE ${(m2[2] ?? "").trim()}`,
          hasAuthDecorator,
        });
        continue;
      }
      const m3 = djangoRe.exec(line);
      if (m3) {
        routes.push({
          file,
          line: i + 1,
          language: "python",
          framework: "django",
          methodOrPattern: m3[1] ?? "",
          hasAuthDecorator,
        });
      }
    }
    return routes;
  },
  detectGlobalAuthMiddleware(file, content) {
    const hits: string[] = [];
    if (/FastAPI\s*\([^)]*dependencies\s*=\s*\[[^\]]*Depends/i.test(content)) {
      hits.push(`${file}: FastAPI global dependencies=[Depends(...)]`);
    }
    if (/app\.add_middleware\s*\([^)]*(?:Auth|JWT|Session)/i.test(content)) {
      hits.push(`${file}: FastAPI/Starlette Auth middleware`);
    }
    if (/AuthenticationMiddleware|LoginRequiredMiddleware/.test(content)) {
      hits.push(`${file}: Django AuthenticationMiddleware`);
    }
    return hits;
  },
  extractImports(content) {
    const imports: string[] = [];
    for (const line of content.split(/\r?\n/)) {
      const m = /^\s*(?:from\s+([\w.]+)\s+import|import\s+([\w.]+))/.exec(line);
      const target = m?.[1] ?? m?.[2];
      if (target) imports.push(target);
    }
    return [...new Set(imports)].slice(0, 20);
  },
  detectFrameworks(content) {
    const fw: string[] = [];
    if (/\bfastapi\b/i.test(content)) fw.push("FastAPI");
    if (/\bflask\b/i.test(content)) fw.push("Flask");
    if (/\bdjango\b/i.test(content)) fw.push("Django");
    if (/\bsqlalchemy\b/i.test(content)) fw.push("SQLAlchemy");
    return fw;
  },
};

function makeJsTsAdapter(id: "typescript" | "javascript", extensions: readonly string[]): LanguageAdapter {
  return {
    id,
    extensions,
    detectRoutes(file, content) {
      const lines = content.split(/\r?\n/);
      const routes: DetectedRoute[] = [];
      const expressRe = /\b(?:app|router|server|fastify)\.(get|post|put|delete|patch|all|use)\s*\(\s*["'`]([^"'`]+)["'`]/i;
      const nestRe = /^\s*@(Get|Post|Put|Delete|Patch)\s*\(([^)]*)\)/;
      const nextAppRe = /^\s*export\s+(?:async\s+)?function\s+(GET|POST|PUT|DELETE|PATCH)\s*\(/;

      for (let i = 0; i < lines.length; i += 1) {
        const line = lines[i] ?? "";
        const windowText = lines.slice(Math.max(0, i - 3), Math.min(lines.length, i + 4)).join("\n");
        const hasAuthDecorator = AUTH_HINT_RE.test(windowText);

        const m1 = expressRe.exec(line);
        if (m1 && m1[1]?.toLowerCase() !== "use") {
          routes.push({
            file,
            line: i + 1,
            language: id,
            framework: /fastify/i.test(content) ? "fastify" : "express",
            methodOrPattern: `${(m1[1] ?? "").toUpperCase()} ${m1[2] ?? ""}`,
            hasAuthDecorator,
          });
          continue;
        }
        const m2 = nestRe.exec(line);
        if (m2) {
          routes.push({
            file,
            line: i + 1,
            language: id,
            framework: "nestjs",
            methodOrPattern: `${(m2[1] ?? "").toUpperCase()} ${(m2[2] ?? "").trim()}`,
            hasAuthDecorator,
          });
          continue;
        }
        const m3 = nextAppRe.exec(line);
        if (m3 && /route\.(?:ts|js|mjs)$/i.test(file)) {
          routes.push({
            file,
            line: i + 1,
            language: id,
            framework: "nextjs",
            methodOrPattern: `${m3[1] ?? ""} ${file}`,
            hasAuthDecorator,
          });
        }
      }
      return routes;
    },
    detectGlobalAuthMiddleware(file, content) {
      const hits: string[] = [];
      if (/\b(?:app|router)\.use\s*\([^)]*(?:auth|jwt|passport|clerk|session)/i.test(content)) {
        hits.push(`${file}: Express/Router global auth middleware`);
      }
      if (/APP_GUARD|UseGuards\s*\(/.test(content)) {
        hits.push(`${file}: NestJS Auth Guard`);
      }
      if (/middleware\.(?:ts|js)$/i.test(file) && /auth|session|token/i.test(content)) {
        hits.push(`${file}: Next.js Edge Auth Middleware`);
      }
      return hits;
    },
    extractImports(content) {
      const imports: string[] = [];
      const re = /(?:from\s+["']([^"']+)["']|require\s*\(\s*["']([^"']+)["']\s*\))/g;
      let m: RegExpExecArray | null;
      while ((m = re.exec(content)) !== null) {
        const target = m[1] ?? m[2];
        if (target) imports.push(target);
      }
      return [...new Set(imports)].slice(0, 20);
    },
    detectFrameworks(content) {
      const fw: string[] = [];
      if (/["']express["']/.test(content)) fw.push("Express");
      if (/["']fastify["']/.test(content)) fw.push("Fastify");
      if (/@nestjs\//.test(content)) fw.push("NestJS");
      if (/["']next\/|NextResponse/.test(content)) fw.push("Next.js");
      if (/["']prisma|@prisma\/client/.test(content)) fw.push("Prisma");
      return fw;
    },
  };
}

const GO_ADAPTER: LanguageAdapter = {
  id: "go",
  extensions: [".go"],
  detectRoutes(file, content) {
    const lines = content.split(/\r?\n/);
    const routes: DetectedRoute[] = [];
    const goRouteRe = /\.(GET|POST|PUT|DELETE|PATCH|HandleFunc|Handle)\s*\(\s*"([^"]+)"/;
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i] ?? "";
      const m = goRouteRe.exec(line);
      if (m) {
        const windowText = lines.slice(Math.max(0, i - 2), Math.min(lines.length, i + 3)).join("\n");
        routes.push({
          file,
          line: i + 1,
          language: "go",
          framework: /gin-gonic\/gin/.test(content) ? "gin" : /labstack\/echo/.test(content) ? "echo" : "net/http",
          methodOrPattern: `${m[1] ?? ""} ${m[2] ?? ""}`,
          hasAuthDecorator: AUTH_HINT_RE.test(windowText),
        });
      }
    }
    return routes;
  },
  detectGlobalAuthMiddleware(file, content) {
    return /\.Use\s*\([^)]*(?:Auth|JWT|RequireAuth)/i.test(content)
      ? [`${file}: Go router auth middleware`]
      : [];
  },
  extractImports(content) {
    const imports: string[] = [];
    const re = /"([a-zA-Z0-9._/-]+)"/g;
    let m: RegExpExecArray | null;
    while ((m = re.exec(content)) !== null) {
      if (m[1]?.includes("/")) imports.push(m[1]);
    }
    return [...new Set(imports)].slice(0, 15);
  },
  detectFrameworks(content) {
    const fw: string[] = [];
    if (/gin-gonic\/gin/.test(content)) fw.push("Gin");
    if (/labstack\/echo/.test(content)) fw.push("Echo");
    if (/net\/http/.test(content)) fw.push("net/http");
    return fw;
  },
};

const JAVA_ADAPTER: LanguageAdapter = {
  id: "java",
  extensions: [".java"],
  detectRoutes(file, content) {
    const lines = content.split(/\r?\n/);
    const routes: DetectedRoute[] = [];
    const springRe = /@(GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|RequestMapping)\s*\(([^)]*)\)/;
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i] ?? "";
      const m = springRe.exec(line);
      if (m) {
        const windowText = lines.slice(Math.max(0, i - 3), Math.min(lines.length, i + 3)).join("\n");
        routes.push({
          file,
          line: i + 1,
          language: "java",
          framework: "spring",
          methodOrPattern: `${m[1] ?? ""} ${(m[2] ?? "").trim()}`,
          hasAuthDecorator: AUTH_HINT_RE.test(windowText),
        });
      }
    }
    return routes;
  },
  detectGlobalAuthMiddleware(file, content) {
    return /SecurityFilterChain|WebSecurityConfigurerAdapter/.test(content)
      ? [`${file}: Spring SecurityFilterChain`]
      : [];
  },
  extractImports(content) {
    const imports: string[] = [];
    for (const line of content.split(/\r?\n/)) {
      const m = /^\s*import\s+([\w.]+);/.exec(line);
      if (m?.[1]) imports.push(m[1]);
    }
    return [...new Set(imports)].slice(0, 20);
  },
  detectFrameworks(content) {
    return /org\.springframework/.test(content) ? ["Spring Boot"] : [];
  },
};

const RUST_ADAPTER: LanguageAdapter = {
  id: "rust",
  extensions: [".rs"],
  detectRoutes(file, content) {
    const lines = content.split(/\r?\n/);
    const routes: DetectedRoute[] = [];
    const actixRe = /#\[(get|post|put|delete|patch)\s*\(\s*"([^"]+)"/;
    for (let i = 0; i < lines.length; i += 1) {
      const m = actixRe.exec(lines[i] ?? "");
      if (m) {
        const windowText = lines.slice(Math.max(0, i - 2), Math.min(lines.length, i + 3)).join("\n");
        routes.push({
          file,
          line: i + 1,
          language: "rust",
          framework: "actix-web",
          methodOrPattern: `${(m[1] ?? "").toUpperCase()} ${m[2] ?? ""}`,
          hasAuthDecorator: AUTH_HINT_RE.test(windowText),
        });
      }
    }
    return routes;
  },
  detectGlobalAuthMiddleware(file, content) {
    return /wrap\s*\([^)]*Auth/i.test(content) ? [`${file}: Rust auth middleware`] : [];
  },
  extractImports(content) {
    const imports: string[] = [];
    for (const line of content.split(/\r?\n/)) {
      const m = /^\s*use\s+([\w:]+)/.exec(line);
      if (m?.[1]) imports.push(m[1]);
    }
    return [...new Set(imports)].slice(0, 15);
  },
  detectFrameworks(content) {
    const fw: string[] = [];
    if (/actix_web/.test(content)) fw.push("Actix-web");
    if (/axum::/.test(content)) fw.push("Axum");
    return fw;
  },
};

export const LANGUAGE_ADAPTERS: readonly LanguageAdapter[] = [
  PYTHON_ADAPTER,
  makeJsTsAdapter("typescript", [".ts", ".tsx", ".mts"]),
  makeJsTsAdapter("javascript", [".js", ".jsx", ".mjs", ".cjs"]),
  GO_ADAPTER,
  JAVA_ADAPTER,
  RUST_ADAPTER,
];

const ADAPTER_BY_EXT = new Map<string, LanguageAdapter>();
for (const adapter of LANGUAGE_ADAPTERS) {
  for (const ext of adapter.extensions) {
    ADAPTER_BY_EXT.set(ext, adapter);
  }
}

export function getAdapterForFile(filePath: string): LanguageAdapter | undefined {
  return ADAPTER_BY_EXT.get(extname(filePath).toLowerCase());
}

export function detectRepoTestCommand(
  repoPath: string,
  primaryLanguage?: LanguageId,
): TestCommand {
  if (
    primaryLanguage === "python" ||
    existsSync(join(repoPath, "pytest.ini")) ||
    existsSync(join(repoPath, "pyproject.toml")) ||
    existsSync(join(repoPath, "requirements.txt"))
  ) {
    return { language: "python", bin: "python", args: ["-m", "pytest", "-q"], label: "python -m pytest -q" };
  }

  if (existsSync(join(repoPath, "package.json"))) {
    try {
      const pkg = JSON.parse(readFileSync(join(repoPath, "package.json"), "utf-8")) as {
        scripts?: Record<string, string>;
      };
      if (pkg.scripts?.["test"]) {
        const npmBin = process.platform === "win32" ? "npm.cmd" : "npm";
        return { language: "typescript", bin: npmBin, args: ["test"], label: "npm test" };
      }
    } catch {
      // ignore malformed package.json
    }
  }

  if (existsSync(join(repoPath, "go.mod"))) {
    return { language: "go", bin: "go", args: ["test", "./..."], label: "go test ./..." };
  }

  if (existsSync(join(repoPath, "Cargo.toml"))) {
    return { language: "rust", bin: "cargo", args: ["test"], label: "cargo test" };
  }

  if (existsSync(join(repoPath, "pom.xml"))) {
    return { language: "java", bin: "mvn", args: ["-q", "test"], label: "mvn -q test" };
  }

  return { language: "python", bin: "python", args: ["-m", "pytest", "-q"], label: "python -m pytest -q" };
}
