import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { randomUUID } from "node:crypto";
import { z } from "zod";

export const SeveritySchema = z.enum(["Critical", "High", "Medium", "Low"]);
export type Severity = z.infer<typeof SeveritySchema>;

export const FindingOriginSchema = z.enum([
  "sonar_and_agent",
  "agent_blind_spot",
  "sonar_only",
]);
export type FindingOrigin = z.infer<typeof FindingOriginSchema>;

export const ExploitabilitySchema = z.enum(["trivial", "moderate", "complex"]);
export type Exploitability = z.infer<typeof ExploitabilitySchema>;

export const BlastRadiusSchema = z.enum([
  "single_user",
  "tenant",
  "system_wide",
  "full_compromise",
]);
export type BlastRadius = z.infer<typeof BlastRadiusSchema>;

export const FindingSchema = z.object({
  id: z.string().min(1),
  sourceAgent: z.enum(["auth-auditor", "input-auditor", "config-auditor", "sonarqube"]),
  corroboratedBy: z.array(z.string()).optional(),
  file: z.string().min(1),
  lineStart: z.number().int().min(1),
  lineEnd: z.number().int().min(1),
  category: z.string().min(1),
  cweId: z.string().optional(),
  owaspCategory: z.string().optional(),
  cvssScore: z.number().min(0).max(10).optional(),
  exploitability: ExploitabilitySchema.optional(),
  blastRadius: BlastRadiusSchema.optional(),
  severity: SeveritySchema,
  confidence: z.number().int().min(0).max(100),
  evidenceSnippet: z.string().optional(),
  attackScenario: z.string().min(1),
  proofOfConcept: z.string().optional(),
  suggestedFix: z.string().min(1),
  remediationPlan: z.string().optional(),
  autoFixable: z.boolean(),
  sonarIssueKey: z.string().optional(),
  origin: FindingOriginSchema.optional(),
});
export type Finding = z.infer<typeof FindingSchema>;

export const DiscardedFindingSchema = z.object({
  finding: FindingSchema,
  reason: z.string().min(1),
  discardedAt: z.string().min(1),
});
export type DiscardedFinding = z.infer<typeof DiscardedFindingSchema>;

export const FixResultSchema = z.object({
  findingId: z.string().min(1),
  branch: z.string().min(1),
  status: z.enum(["passed", "failed", "skipped", "reverted"]),
  attempts: z.number().int().min(0),
  summary: z.string().min(1),
  testsPassed: z.boolean(),
  sonarPassed: z.boolean().nullable(),
  filesChanged: z.number().int().min(0).optional(),
  diffPatch: z.string().optional(),
  prUrl: z.string().optional(),
  completedAt: z.string().min(1),
});
export type FixResult = z.infer<typeof FixResultSchema>;

export const CrashRecoverySchema = z.object({
  resumedAt: z.string().min(1),
  fromPhase: z.string().min(1),
  completedCount: z.number().int().min(0),
  pendingCount: z.number().int().min(0),
});
export type CrashRecovery = z.infer<typeof CrashRecoverySchema>;

export const PhaseSchema = z.enum([
  "intake",
  "audit",
  "triage",
  "remediate",
  "report",
  "completed",
]);
export type ShiftPhase = z.infer<typeof PhaseSchema>;

export const CheckpointSchema = z.object({
  runId: z.string().min(1),
  targetRepoPath: z.string().min(1),
  startedAt: z.string().min(1),
  updatedAt: z.string().min(1),
  phase: PhaseSchema,
  completedModules: z.array(z.string()),
  pendingModules: z.array(z.string()),
  findings: z.array(FindingSchema),
  sonarIssueCount: z.number().int().min(0),
  sonarQualityGate: z.enum(["PASSED", "FAILED", "UNKNOWN", "SKIPPED"]),
  remediationQueue: z.array(z.string()),
  fixResults: z.array(FixResultSchema),
  discardedFalsePositives: z.array(DiscardedFindingSchema),
  crashRecoveries: z.array(CrashRecoverySchema),
  llmCallsUsed: z.number().int().min(0),
});
export type Checkpoint = z.infer<typeof CheckpointSchema>;

export function createInitialCheckpoint(targetRepoPath: string, runId?: string): Checkpoint {
  const now = new Date().toISOString();
  return {
    runId: runId ?? `shift-${now.slice(0, 10)}-${randomUUID().slice(0, 8)}`,
    targetRepoPath,
    startedAt: now,
    updatedAt: now,
    phase: "intake",
    completedModules: [],
    pendingModules: [],
    findings: [],
    sonarIssueCount: 0,
    sonarQualityGate: "UNKNOWN",
    remediationQueue: [],
    fixResults: [],
    discardedFalsePositives: [],
    crashRecoveries: [],
    llmCallsUsed: 0,
  };
}

export class CheckpointStore {
  public readonly filePath: string;

  constructor(stateDir: string, fileName: string = "checkpoint.json") {
    this.filePath = join(stateDir, fileName);
  }

  public exists(): boolean {
    return existsSync(this.filePath);
  }

  public load(): Checkpoint | null {
    if (!this.exists()) {
      return null;
    }
    const raw = readFileSync(this.filePath, "utf-8");
    const parsed: unknown = JSON.parse(raw);
    return CheckpointSchema.parse(parsed);
  }

  public save(checkpoint: Checkpoint): void {
    const dir = dirname(this.filePath);
    mkdirSync(dir, { recursive: true });
    checkpoint.updatedAt = new Date().toISOString();
    const tmpPath = `${this.filePath}.${process.pid}.${Date.now()}.tmp`;
    writeFileSync(tmpPath, `${JSON.stringify(checkpoint, null, 2)}\n`, "utf-8");
    renameSync(tmpPath, this.filePath);
  }

  public loadOrCreate(targetRepoPath: string): { checkpoint: Checkpoint; resumed: boolean } {
    const existing = this.load();
    if (existing && existing.phase !== "completed") {
      existing.crashRecoveries.push({
        resumedAt: new Date().toISOString(),
        fromPhase: existing.phase,
        completedCount: existing.completedModules.length,
        pendingCount: existing.pendingModules.length,
      });
      this.save(existing);
      return { checkpoint: existing, resumed: true };
    }
    const fresh = createInitialCheckpoint(targetRepoPath);
    this.save(fresh);
    return { checkpoint: fresh, resumed: false };
  }
}
