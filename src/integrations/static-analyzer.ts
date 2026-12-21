import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { Finding, Severity } from "../state/checkpoint.js";
import type { ScannedModule } from "./repo-scanner.js";

export interface SecretRule {
  readonly id: string;
  readonly name: string;
  readonly cweId: string;
  readonly severity: Severity;
  readonly pattern: RegExp;
}

const PLACEHOLDER_RE =
  /your[_-]?|example|dummy|placeholder|changeme|test[_-]?key|fake[_-]?|replace[_-]?me|xxxxx|00000|12345|sample|redacted/i;

export const SECRET_RULES: readonly SecretRule[] = [
  {
    id: "AWS_ACCESS_KEY",
    name: "Hardcoded AWS Access Key ID",
    cweId: "CWE-798",
    severity: "Critical",
    pattern: /\b(AKIA[0-9A-Z]{16})\b/,
  },
  {
    id: "GITHUB_TOKEN",
    name: "Hardcoded GitHub Personal Access Token",
    cweId: "CWE-798",
    severity: "Critical",
    pattern: /\b(ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b/,
  },
  {
    id: "GOOGLE_API_KEY",
    name: "Hardcoded Google API Key",
    cweId: "CWE-798",
    severity: "High",
    pattern: /\b(AIza[0-9A-Za-z_-]{35})\b/,
  },
  {
    id: "STRIPE_LIVE_KEY",
    name: "Hardcoded Stripe Live Secret Key",
    cweId: "CWE-798",
    severity: "Critical",
    pattern: /\b(sk_live_[0-9a-zA-Z]{24,})\b/,
  },
  {
    id: "PRIVATE_KEY_PEM",
    name: "Embedded Private Key Material",
    cweId: "CWE-321",
    severity: "Critical",
    pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/,
  },
  {
    id: "DB_CREDENTIAL_URI",
    name: "Hardcoded Database Connection String with Password",
    cweId: "CWE-798",
    severity: "High",
    pattern: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s/]+:[^@\s]{6,}@[^\s"']+/i,
  },
  {
    id: "GENERIC_SECRET_ASSIGN",
    name: "Hardcoded Secret or API Key Assignment",
    cweId: "CWE-798",
    severity: "High",
    pattern:
      /\b(?:SECRET_KEY|API_KEY|JWT_SECRET|DB_PASSWORD|PRIVATE_KEY|ACCESS_TOKEN)\s*[:=]\s*["']([A-Za-z0-9+/=_-]{16,})["']/,
  },
  {
    id: "AI_INSECURE_SECRET_FALLBACK",
    name: "Insecure Hardcoded Fallback Secret (AI Code Anti-Pattern)",
    cweId: "CWE-798",
    severity: "High",
    pattern:
      /(?:os\.getenv|os\.environ\.get)\s*\(\s*["'][^"']*(?:SECRET|TOKEN|PASSWORD|KEY)[^"']*["']\s*,\s*["'][^"']{6,}["']\s*\)|process\.env\.[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|KEY)[A-Z0-9_]*\s*(?:\|\||\?\?)\s*["'][^"']{6,}["']/,
  },
];

export interface ModuleGrepSignals {
  readonly file: string;
  readonly hasAuthSignals: boolean;
  readonly hasInputSinkSignals: boolean;
  readonly hasConfigPostureSignals: boolean;
  readonly isTestFile: boolean;
  readonly isBoilerplateOnly: boolean;
  readonly matchedPatterns: readonly string[];
}

export interface StaticPreScanResult {
  readonly findings: Finding[];
  readonly signalsByFile: Map<string, ModuleGrepSignals>;
}

const AUTH_SIGNAL_RE =
  /\b(?:jwt|token|session|password|passwd|login|logout|auth|rbac|role|permission|admin|oauth|bearer|cookie|current_user(?:_id)?|user_id|owner_id|tenant_id|account_id|get_user|is_admin|Depends|@login_required|UseGuards|PreAuthorize)\b/i;

const AUTH_FILENAME_RE = /(?:^|\/)(?:auth|login|session|rbac|acl|perm|admin|user|account|billing|invoice)/i;

const INPUT_SINK_RE =
  /\b(?:execute|executemany|raw|text\(|SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+.+\s+SET|DELETE\s+FROM|subprocess|os\.system|os\.popen|eval\(|exec\(|pickle\.loads|yaml\.load|child_process|dangerouslySetInnerHTML|innerHTML|requests\.|httpx\.|urllib|fetch\(|axios\.|open\(|readFile|writeFile|os\.path\.join|path\.join|Template\(|render_template_string)\b/i;

const CONFIG_POSTURE_RE =
  /\b(?:CORS|allow_origins|allow_credentials|DEBUG|traceback|format_exc|verify\s*=\s*False|rejectUnauthorized|md5|sha1|random\.|timeout|SECRET_KEY|0\.0\.0\.0|ssl|tls|helmet|csrf|cookie|HttpOnly|SameSite)\b/i;

function isTestPath(relativePath: string): boolean {
  const lower = relativePath.toLowerCase();
  return (
    lower.startsWith("tests/") ||
    lower.startsWith("test/") ||
    lower.includes("/tests/") ||
    lower.includes("/__tests__/") ||
    /\.test\.[a-z]+$/.test(lower) ||
    /\.spec\.[a-z]+$/.test(lower) ||
    /(?:^|\/)test_[^/]+\.py$/.test(lower)
  );
}

function stableStaticId(ruleId: string, file: string, line: number): string {
  const hash = createHash("sha256")
    .update(`static|${ruleId}|${file}|${line}`)
    .digest("hex")
    .slice(0, 8)
    .toUpperCase();
  return `SEC-${hash}`;
}

function redactSecret(snippet: string): string {
  return snippet.replace(/([A-Za-z0-9+/=_-]{8})[A-Za-z0-9+/=_-]{8,}/g, "$1...<REDACTED>");
}

export function scanModuleSignalsAndSecrets(module: ScannedModule): {
  signals: ModuleGrepSignals;
  findings: Finding[];
} {
  const source = existsSync(module.absolutePath)
    ? readFileSync(module.absolutePath, "utf-8")
    : module.chunks.map((c) => c.content).join("\n");

  const lines = source.split(/\r?\n/);
  const nonEmptyCodeLines = lines.filter((l) => {
    const t = l.trim();
    return t.length > 0 && !t.startsWith("#") && !t.startsWith("//") && !t.startsWith("*");
  });

  const isTestFile = isTestPath(module.relativePath);
  const findings: Finding[] = [];
  const matchedPatterns: string[] = [];

  // Deterministic grep scan for leaked keys / credentials (skip test fixtures)
  if (!isTestFile) {
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i] ?? "";
      if (PLACEHOLDER_RE.test(line)) continue;
      for (const rule of SECRET_RULES) {
        if (rule.pattern.test(line)) {
          matchedPatterns.push(rule.id);
          const lineNum = i + 1;
          findings.push({
            id: stableStaticId(rule.id, module.relativePath, lineNum),
            sourceAgent: "input-auditor",
            file: module.relativePath,
            lineStart: lineNum,
            lineEnd: lineNum,
            category: rule.name,
            cweId: rule.cweId,
            owaspCategory: "A02:2021-Cryptographic Failures",
            cvssScore: rule.severity === "Critical" ? 9.0 : 7.5,
            exploitability: "trivial",
            blastRadius: rule.severity === "Critical" ? "full_compromise" : "system_wide",
            severity: rule.severity,
            confidence: 96,
            evidenceSnippet: redactSecret(line.trim().slice(0, 160)),
            attackScenario: `Deterministic secret scanner matched ${rule.id} in ${module.relativePath}:${lineNum}. Any user or CI job with repo read access can harvest this credential.`,
            proofOfConcept: `Verify secret is loaded via environment variable (e.g. os.environ / process.env) and assert no literal credential exists in ${module.relativePath}:${lineNum}.`,
            suggestedFix: `Revoke/rotate the exposed credential immediately and load it from environment variables or a secret manager.`,
            remediationPlan: `1) Replace hardcoded secret with env var lookup; 2) Add regression test verifying missing env var raises a configuration error.`,
            autoFixable: false,
            origin: "agent_blind_spot",
          });
          break;
        }
      }
    }
  }

  const hasAuthSignals =
    module.routes.length > 0 ||
    AUTH_SIGNAL_RE.test(source) ||
    AUTH_FILENAME_RE.test(module.relativePath);
  const hasInputSinkSignals = INPUT_SINK_RE.test(source);
  const hasConfigPostureSignals = CONFIG_POSTURE_RE.test(source);

  if (hasAuthSignals) matchedPatterns.push("SIGNAL_AUTH");
  if (hasInputSinkSignals) matchedPatterns.push("SIGNAL_INPUT_SINK");
  if (hasConfigPostureSignals) matchedPatterns.push("SIGNAL_CONFIG_POSTURE");

  const isBoilerplateOnly =
    isTestFile ||
    nonEmptyCodeLines.length === 0 ||
    (!hasAuthSignals && !hasInputSinkSignals && !hasConfigPostureSignals && findings.length === 0);

  return {
    signals: {
      file: module.relativePath,
      hasAuthSignals,
      hasInputSinkSignals,
      hasConfigPostureSignals,
      isTestFile,
      isBoilerplateOnly,
      matchedPatterns,
    },
    findings,
  };
}

export function scanDependencyManifests(repoPath: string): Finding[] {
  const findings: Finding[] = [];

  // 1. Python requirements.txt check
  const reqPath = join(repoPath, "requirements.txt");
  if (existsSync(reqPath)) {
    const lines = readFileSync(reqPath, "utf-8").split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
      const trimmed = (lines[i] ?? "").trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      if (/^http:\/\//i.test(trimmed) || /--trusted-host/i.test(trimmed)) {
        findings.push({
          id: stableStaticId("SCA_INSECURE_PIP_HTTP", "requirements.txt", i + 1),
          sourceAgent: "config-auditor",
          file: "requirements.txt",
          lineStart: i + 1,
          lineEnd: i + 1,
          category: "Insecure Plaintext HTTP Dependency Source",
          cweId: "CWE-494",
          owaspCategory: "A08:2021-Software and Data Integrity Failures",
          cvssScore: 7.4,
          exploitability: "moderate",
          blastRadius: "full_compromise",
          severity: "High",
          confidence: 92,
          evidenceSnippet: trimmed,
          attackScenario: "Installing Python packages over plaintext HTTP or with --trusted-host allows MITM supply-chain tampering.",
          suggestedFix: "Use HTTPS package indexes with pinned versions and hashes.",
          autoFixable: false,
          origin: "agent_blind_spot",
        });
      }
    }
  }

  // 2. Node package.json wildcard dependency check
  const pkgPath = join(repoPath, "package.json");
  if (existsSync(pkgPath)) {
    try {
      const raw = readFileSync(pkgPath, "utf-8");
      const pkg = JSON.parse(raw) as {
        dependencies?: Record<string, string>;
        devDependencies?: Record<string, string>;
      };
      const allDeps = { ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}) };
      for (const [dep, ver] of Object.entries(allDeps)) {
        if (ver.trim() === "*" || ver.trim().toLowerCase() === "latest" || /^http:\/\//i.test(ver)) {
          findings.push({
            id: stableStaticId(`SCA_NPM_${dep}`, "package.json", 1),
            sourceAgent: "config-auditor",
            file: "package.json",
            lineStart: 1,
            lineEnd: 1,
            category: `Unpinned or Insecure Dependency (${dep})`,
            cweId: "CWE-829",
            owaspCategory: "A06:2021-Vulnerable and Outdated Components",
            cvssScore: 6.5,
            exploitability: "moderate",
            blastRadius: "system_wide",
            severity: "Medium",
            confidence: 90,
            evidenceSnippet: `"${dep}": "${ver}"`,
            attackScenario: `Dependency "${dep}" uses "${ver}", exposing builds to breaking or malicious upstream supply-chain updates.`,
            suggestedFix: `Pin "${dep}" to a specific semver range over HTTPS.`,
            autoFixable: false,
            origin: "agent_blind_spot",
          });
        }
      }
    } catch {
      // ignore malformed package.json
    }
  }

  return findings;
}

export function runStaticPreScan(
  repoPath: string,
  modules: readonly ScannedModule[],
): StaticPreScanResult {
  const findings: Finding[] = [];
  const signalsByFile = new Map<string, ModuleGrepSignals>();

  for (const mod of modules) {
    const res = scanModuleSignalsAndSecrets(mod);
    signalsByFile.set(mod.relativePath, res.signals);
    findings.push(...res.findings);
  }

  findings.push(...scanDependencyManifests(repoPath));

  return { findings, signalsByFile };
}
