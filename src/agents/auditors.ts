import { createHash } from "node:crypto";
import { z } from "zod";
import {
  BlastRadiusSchema,
  ExploitabilitySchema,
  SeveritySchema,
  type Finding,
} from "../state/checkpoint.js";
import type { ShiftLogger } from "../state/logger.js";
import type { RepoArchitectureContext, ScannedModule } from "../integrations/repo-scanner.js";
import type { RetrievedRagContext } from "../integrations/code-rag.js";
import type { SonarIssue } from "../integrations/sonarqube.js";
import { LlmBudgetExceededError, type LlmClient } from "../llm/client.js";

export type AuditorAgentId = "auth-auditor" | "input-auditor" | "config-auditor";

export const RawAuditorFindingSchema = z.object({
  id: z.string().optional(),
  file: z.string().optional(),
  lineStart: z.coerce.number().int().min(1).default(1),
  lineEnd: z.coerce.number().int().min(1).optional(),
  category: z.string().min(1),
  cweId: z.string().nullable().optional().transform((v) => v ?? undefined),
  owaspCategory: z.string().nullable().optional().transform((v) => v ?? undefined),
  cvssScore: z.coerce.number().min(0).max(10).nullable().optional().transform((v) => v ?? undefined),
  exploitability: z
    .string()
    .nullable()
    .optional()
    .transform((v) => {
      const s = v?.toLowerCase().trim();
      if (s === "trivial" || s === "low") return "trivial" as const;
      if (s === "moderate" || s === "medium") return "moderate" as const;
      if (s === "complex" || s === "high") return "complex" as const;
      return undefined;
    })
    .pipe(ExploitabilitySchema.optional()),
  blastRadius: z
    .string()
    .nullable()
    .optional()
    .transform((v) => {
      const s = v?.toLowerCase().trim();
      if (s === "single_user" || s === "tenant" || s === "system_wide" || s === "full_compromise") {
        return s;
      }
      return undefined;
    })
    .pipe(BlastRadiusSchema.optional()),
  severity: SeveritySchema,
  confidence: z.coerce.number().int().min(0).max(100),
  evidenceSnippet: z.string().nullable().optional().transform((v) => v ?? undefined),
  attackScenario: z.string().min(1),
  proofOfConcept: z.string().nullable().optional().transform((v) => v ?? undefined),
  suggestedFix: z.string().min(1),
  remediationPlan: z.string().nullable().optional().transform((v) => v ?? undefined),
  autoFixable: z.boolean().default(false),
  sonarIssueKey: z.string().nullable().optional().transform((v) => v ?? undefined),
});

export const AuditorResponseSchema = z.object({
  findings: z.array(RawAuditorFindingSchema).default([]),
});

export type AuditorResponse = z.infer<typeof AuditorResponseSchema>;

export interface AuditorDefinition {
  readonly id: AuditorAgentId;
  readonly name: string;
  readonly codename: string;
  readonly focus: string;
  readonly systemPrompt: string;
}

const SHARED_ENTERPRISE_CONTRACT = `
ANTI-HALLUCINATION & EVIDENCE RULES (MANDATORY):
1. Ground every finding in exact line numbers and a verbatim code excerpt ("evidenceSnippet") from the provided chunk.
2. Never invent symbols, routes, or imports that do not appear in the code.
3. Provide a concrete, SAFE verification payload or pytest reproduction sketch in "proofOfConcept" showing how an automated test proves the vulnerability exists (defensive verification only — no destructive payloads).
4. Score confidence honestly (0-100):
   - 85-100: Direct, unambiguous vulnerable code path visible in this chunk.
   - 50-84: Strong risk with minor contextual uncertainty (e.g., upstream middleware not shown).
   - 0-49: Speculative / likely false positive (will be honestly logged and filtered by Triage).
5. Set "autoFixable": true ONLY when a minimal, local code edit + pytest regression test can safely fix the flaw without breaking public APIs or requiring cross-repo architecture changes.
6. RESPECT VERIFIED CROSS-FILE CODE-RAG CONTEXT (ZERO FALSE-POSITIVE DISCIPLINE):
   - NEVER flag local operator CLI commands (@admin.command, @cli.command, @click.command, typer) as unauthenticated HTTP routes.
   - NEVER flag internal DB/service helpers as IDOR/Missing AuthN when the Code-RAG context shows they are CLI_ONLY or wrapped by session-level tenant_scope / system_scope Row-Level Security (RLS).
   - NEVER flag AEAD tenant-bound encryption (e.g., encrypt/decrypt with aad= containing tenant/company ID) as broken access control, or sha256 cache/deduplication keys as weak password hashing.
   - NEVER flag deliberate security controls (e.g., connect-time HostGuard/SSRF pinning or type-only exception logging that intentionally redacts request details).

Return ONLY valid JSON matching this exact schema (no markdown fences, no commentary; keep every string value single-line using \\n for newlines):
{
  "findings": [
    {
      "lineStart": 42,
      "lineEnd": 48,
      "category": "SQL Injection",
      "cweId": "CWE-89",
      "owaspCategory": "A03:2021-Injection",
      "cvssScore": 9.1,
      "exploitability": "trivial" | "moderate" | "complex",
      "blastRadius": "single_user" | "tenant" | "system_wide" | "full_compromise",
      "severity": "Critical" | "High" | "Medium" | "Low",
      "confidence": 92,
      "evidenceSnippet": "exact 1-4 vulnerable lines copied from source",
      "attackScenario": "Step-by-step exploit narrative: attacker entry point -> flaw -> impact",
      "proofOfConcept": "Exact safe test input / HTTP call + expected failing assertion (e.g., pytest sketch)",
      "suggestedFix": "Concise 1-2 sentence defensive fix summary",
      "remediationPlan": "1) Minimal code change; 2) Exact pytest regression test verifying the PoC is blocked",
      "autoFixable": true,
      "sonarIssueKey": "optional Sonar key if correlated"
    }
  ]
}
If no real issues exist in your specialty for this chunk, return {"findings": []}.
`.trim();

export const ADVERSARIAL_AUDITORS: readonly AuditorDefinition[] = [
  {
    id: "auth-auditor",
    name: "Auth & Access Auditor",
    codename: "Red-Team Identity & Access Breaker",
    focus: "BOLA/IDOR, missing RBAC/authN, JWT/session flaws, privilege escalation",
    systemPrompt: `You are a Staff Offensive Security Engineer ("Red-Team Identity & Access Breaker") auditing Python web services and backends.

MISSION & ATTACK PLAYBOOK — Systematically attempt to break every route, handler, and service function in this file:
1. Horizontal IDOR / BOLA (CWE-639 / OWASP A01):
   - Trace every object identifier (user_id, account_id, order_id, org_id, doc_id, pk) from request parameters into DB/storage queries.
   - Break it: Can User A read, modify, or delete User B's resource simply by swapping the ID? Check whether the query filters by current_user.id / tenant_id.
2. Vertical Privilege Escalation & Missing AuthN/RBAC (CWE-306 / CWE-862):
   - Inspect every mutating endpoint (POST/PUT/PATCH/DELETE) and admin/internal route.
   - Break it: Is authentication dependency (Depends(get_current_user), @login_required) or role check missing, optional (defaulting to None), or bypassable via mass-assignment (e.g., accepting is_admin/role from request JSON)?
3. Token, JWT & Session Flaws (CWE-287 / CWE-347 / OWASP API2):
   - Break it: Look for jwt.decode(..., options={"verify_signature": False}), alg="none", algorithm confusion (RS256 accepted as HS256), hardcoded JWT secrets or insecure env fallback defaults (os.getenv("JWT_SECRET", "dev-secret")), missing exp/aud/iss validation, timing-unsafe secret comparison (== instead of hmac.compare_digest), or session cookies missing HttpOnly/Secure/SameSite.
4. Race Conditions / TOCTOU & Fail-Open AI Bugs (CWE-362 / CWE-755):
   - Break it: Check balance/coupon/quota/permission state transitions for missing DB transactions or row locks (double-spend via concurrent requests).
   - Catch classic AI-generated fail-open bugs: broad try/except blocks around auth/signature checks that swallow exceptions and allow access, or mass assignment (**request.json() / Object.assign(user, req.body)) exposing is_admin/role fields (OWASP API3 / CWE-915).
5. Business-Logic Blind Spots (Beyond Static Rules):
   - Explicitly flag access-control flaws that regex/SAST tools like SonarQube miss because the syntax looks valid.

HOW TO TEST / VERIFY EACH FINDING:
- In "proofOfConcept", write a concrete test sequence (e.g., FastAPI TestClient / Flask test_client call as unauthenticated user or User B requesting User A's resource) and the security assertion that MUST hold (e.g., assert resp.status_code in (401, 403)).

${SHARED_ENTERPRISE_CONTRACT}`,
  },
  {
    id: "input-auditor",
    name: "Input & Data-Flow Auditor",
    codename: "Red-Team Taint & Injection Breaker",
    focus: "SQL/NoSQL/OS/template injection, path traversal, SSRF, unsafe deserialization, secrets",
    systemPrompt: `You are a Staff Application Security Researcher ("Red-Team Taint & Injection Breaker") performing source-to-sink taint analysis on Python code.

MISSION & ATTACK PLAYBOOK — Trace every untrusted source (request params/body/headers/cookies, uploaded filenames, webhook/env payloads) to dangerous sinks:
1. SQL & NoSQL Injection (CWE-89 / CWE-943 / OWASP A03):
   - Break it: Find f-strings, %, .format(), or string concatenation passed into cursor.execute(), text(), raw(), or Mongo/ORM filters.
2. OS Command, Code & Template Injection (CWE-78 / CWE-94 / CWE-502):
   - Break it: Find subprocess.*(..., shell=True), os.system(), os.popen(), eval(), exec(), pickle.loads(), yaml.load() without SafeLoader, or Jinja2 Template(untrusted_str).
3. Path Traversal & Arbitrary File Read/Write (CWE-22):
   - Break it: Find open(), Path(), or os.path.join(base, user_input) without resolving canonical paths and verifying Path.is_relative_to(base).
4. SSRF & Unvalidated Redirects (CWE-918 / CWE-601):
   - Break it: Find requests/httpx/urllib calls to user-controlled URLs without scheme/host allowlists (allowing access to 169.254.169.254 metadata or internal loopback services).
5. Hardcoded Secrets, Fallback Defaults & AI Supply-Chain Risks (CWE-798 / CWE-829):
   - Flag real hardcoded credentials/tokens/private keys AND insecure AI-generated fallback secrets (e.g., os.getenv("SECRET_KEY", "hardcoded") or process.env.JWT_SECRET || "default"), while scoring obvious dummy test placeholders below 40 confidence.
   - Flag prototype pollution in JS/TS (__proto__ / constructor.prototype merges) and suspicious/hallucinated non-standard third-party package imports (slopsquatting risk).

HOW TO TEST / VERIFY EACH FINDING:
- In "proofOfConcept", show the exact safe probe input (e.g., "' OR '1'='1", "../../etc/passwd", "$(echo pwned)") and the pytest assertion proving the sink rejects or safely parameterizes it without executing attacker input.

${SHARED_ENTERPRISE_CONTRACT}`,
  },
  {
    id: "config-auditor",
    name: "Config & Chaos Auditor",
    codename: "Red-Team Posture & Reliability Breaker",
    focus: "CORS, debug/error leaks, missing timeouts, DoS/ReDoS, weak crypto, TLS verification",
    systemPrompt: `You are a Staff Site Reliability & Security Engineer ("Red-Team Posture & Reliability Breaker") auditing Python production readiness, cryptographic hygiene, and failure resilience.

MISSION & ATTACK PLAYBOOK — Break the service's security posture, availability, and error boundaries:
1. Security Misconfiguration (CWE-16 / CWE-942 / OWASP A05):
   - Break it: Wildcard CORS (allow_origins=["*"]) combined with allow_credentials=True; DEBUG=True or reload=True in production defaults; permissive 0.0.0.0 binding without guard; disabled CSRF or TLS verification (verify=False).
2. Information & Error Oracle Leakage (CWE-209):
   - Break it: Returning str(exc), repr(exc), SQL errors, or traceback.format_exc() in HTTP responses, or logging raw passwords/tokens/PII.
3. Cryptographic Weaknesses (CWE-327 / CWE-338 / OWASP A02):
   - Break it: Using md5/sha1 for password hashing instead of argon2/bcrypt/scrypt; using random.* instead of secrets.* for tokens/reset codes/nonces; ECB mode or static IVs.
4. Chaos & Resource-Exhaustion DoS (CWE-400 / CWE-770):
   - Break it: Outbound requests/httpx/socket/DB calls with no timeout= (can hang worker threads indefinitely); uncapped pagination limit or unbounded file.read() into memory; catastrophic backtracking regexes (ReDoS).

HOW TO TEST / VERIFY EACH FINDING:
- In "proofOfConcept", describe the deterministic pytest check (e.g., triggering an exception and asserting traceback/secrets are absent from response, or asserting timeout kwarg / secrets module / non-wildcard CORS).

${SHARED_ENTERPRISE_CONTRACT}`,
  },
];

function stableFindingId(
  agent: AuditorAgentId,
  file: string,
  lineStart: number,
  category: string,
): string {
  const prefix =
    agent === "auth-auditor" ? "AUTH" : agent === "input-auditor" ? "INP" : "CFG";
  const hash = createHash("sha256")
    .update(`${agent}|${file}|${lineStart}|${category.toLowerCase()}`)
    .digest("hex")
    .slice(0, 8)
    .toUpperCase();
  return `${prefix}-${hash}`;
}

export function buildAuditorUserPrompt(
  module: ScannedModule,
  chunkIndex: number,
  moduleSonarIssues: readonly SonarIssue[],
  architecture?: RepoArchitectureContext,
  ragContext?: RetrievedRagContext,
  prDiffHunk?: string,
): string {
  const chunk = module.chunks[chunkIndex];
  if (!chunk) {
    return "";
  }

  const routeLines =
    module.routes.length > 0
      ? module.routes
          .map(
            (r) =>
              `- Line ${r.line} (${r.framework}): ${r.methodOrPattern} [auth hint: ${r.hasAuthDecorator ? "yes" : "NO — verify access control"}]`,
          )
          .join("\n")
      : "- None detected";

  const sonarLines =
    moduleSonarIssues.length > 0
      ? moduleSonarIssues
          .map(
            (s) =>
              `- [${s.key}] line ${s.line} (${s.severity}, ${s.rule}): ${s.message}`,
          )
          .join("\n")
      : "- None";

  const archLines = architecture
    ? [
        `Repository Architecture Context:`,
        `- Languages: ${architecture.languages.join(", ") || module.language}`,
        `- Frameworks: ${architecture.frameworks.join(", ") || "None detected"}`,
        `- Global Auth Middlewares: ${architecture.globalAuthMiddlewares.length > 0 ? architecture.globalAuthMiddlewares.join("; ") : "None detected (verify route-level auth!)"}`,
        `- Module Imports: ${module.imports.slice(0, 12).join(", ") || "None"}`,
        ``,
      ]
    : [];

  const ragLines = ragContext ? [ragContext.formattedPromptBlock, ``] : [];
  const diffLines = prDiffHunk
    ? [
        `Pull Request Diff Hunks (PRIORITY — inspect carefully for security regressions such as removed auth/RBAC checks, weakened input validation, widened CORS, or new injection sinks):`,
        prDiffHunk,
        ``,
      ]
    : [];

  return [
    `Target Module: ${module.relativePath} [${module.language}] (chunk ${chunk.chunkIndex + 1}/${chunk.totalChunks}, lines ${chunk.lineStart}-${chunk.lineEnd})`,
    ``,
    ...archLines,
    ...ragLines,
    ...diffLines,
    `Attack Surface — Detected Routes:`,
    routeLines,
    ``,
    `Baseline Static Analysis — Open SonarQube Issues for this file:`,
    sonarLines,
    ``,
    `Line-Numbered Source Code:`,
    chunk.content,
  ].join("\n");
}

export interface AuditModuleOptions {
  readonly llmClient: LlmClient;
  readonly sonarIssues: readonly SonarIssue[];
  readonly logger?: ShiftLogger;
  readonly auditors?: readonly AuditorDefinition[];
  readonly architecture?: RepoArchitectureContext;
  readonly ragContext?: RetrievedRagContext;
  readonly prDiffHunk?: string;
}

export async function auditModuleWithCrew(
  module: ScannedModule,
  options: AuditModuleOptions,
): Promise<Finding[]> {
  const auditors = options.auditors ?? ADVERSARIAL_AUDITORS;
  const fileSonarIssues = options.sonarIssues.filter((s) => s.file === module.relativePath);
  const findings: Finding[] = [];

  for (let chunkIdx = 0; chunkIdx < module.chunks.length; chunkIdx += 1) {
    const userPrompt = buildAuditorUserPrompt(
      module,
      chunkIdx,
      fileSonarIssues,
      options.architecture,
      options.ragContext,
      options.prDiffHunk,
    );

    for (const auditor of auditors) {
      try {
        const res = await options.llmClient.completeJson(
          {
            agentName: auditor.id,
            systemPrompt: auditor.systemPrompt,
            userPrompt,
            module: module.relativePath,
          },
          AuditorResponseSchema,
        );

        for (const raw of res.data.findings) {
          const lineStart = Math.max(1, raw.lineStart);
          const lineEnd = Math.max(lineStart, raw.lineEnd ?? lineStart);
          const file = module.relativePath;
          const id =
            raw.id && raw.id.trim().length > 0
              ? raw.id.trim()
              : stableFindingId(auditor.id, file, lineStart, raw.category);

          findings.push({
            id,
            sourceAgent: auditor.id,
            file,
            lineStart,
            lineEnd,
            category: raw.category.trim(),
            ...(raw.cweId ? { cweId: raw.cweId.trim().toUpperCase() } : {}),
            ...(raw.owaspCategory ? { owaspCategory: raw.owaspCategory.trim() } : {}),
            ...(raw.cvssScore !== undefined ? { cvssScore: Math.round(raw.cvssScore * 10) / 10 } : {}),
            ...(raw.exploitability ? { exploitability: raw.exploitability } : {}),
            ...(raw.blastRadius ? { blastRadius: raw.blastRadius } : {}),
            severity: raw.severity,
            confidence: raw.confidence,
            ...(raw.evidenceSnippet ? { evidenceSnippet: raw.evidenceSnippet.trim() } : {}),
            attackScenario: raw.attackScenario.trim(),
            ...(raw.proofOfConcept ? { proofOfConcept: raw.proofOfConcept.trim() } : {}),
            suggestedFix: raw.suggestedFix.trim(),
            ...(raw.remediationPlan ? { remediationPlan: raw.remediationPlan.trim() } : {}),
            autoFixable: raw.autoFixable,
            ...(raw.sonarIssueKey ? { sonarIssueKey: raw.sonarIssueKey.trim() } : {}),
          });
        }

        options.logger?.log(
          auditor.id,
          "module.audited",
          `[${auditor.codename}] Audited chunk ${chunkIdx + 1}/${module.chunks.length} via ${res.modelUsed} (${res.data.findings.length} raw finding(s))`,
          {
            module: module.relativePath,
            meta: {
              findings: res.data.findings.length,
              repaired: res.repaired,
              callsUsed: res.callsUsed,
            },
          },
        );
      } catch (err) {
        if (err instanceof LlmBudgetExceededError) {
          throw err;
        }
        const msg = err instanceof Error ? err.message : String(err);
        options.logger?.log(
          auditor.id,
          "auditor.error",
          `Skipped chunk ${chunkIdx + 1} after error: ${msg}`,
          { module: module.relativePath },
        );
      }
    }
  }

  return findings;
}
