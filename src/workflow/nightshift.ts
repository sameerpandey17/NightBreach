import {
  AgentWorkflowRunner,
  OmegaRuntime,
  ToolRegistry,
  defineWorkflow,
  inputStep,
  outputStep,
  tool,
  toolStep,
} from "@future-agi/omega-core";
import type { AppConfig } from "../config.js";
import {
  CheckpointStore,
  type Checkpoint,
  type FixResult,
  type ShiftPhase,
} from "../state/checkpoint.js";
import { PatrolCursorStore } from "../state/patrol-cursor.js";
import { ShiftLogger } from "../state/logger.js";
import { LlmBudgetExceededError, LlmClient, type SleepFn } from "../llm/client.js";
import {
  scanRepo,
  type RepoArchitectureContext,
  type ScannedModule,
} from "../integrations/repo-scanner.js";
import { CodebaseRagIndex, type RetrievedRagContext } from "../integrations/code-rag.js";
import {
  runStaticPreScan,
  type ModuleGrepSignals,
} from "../integrations/static-analyzer.js";
import { SonarQubeClient, type SonarIssue } from "../integrations/sonarqube.js";
import { ADVERSARIAL_AUDITORS, auditModuleWithCrew } from "../agents/auditors.js";
import {
  routeAgentsForModule,
  triageAndCorrelateFindings,
} from "../agents/orchestrator.js";
import { verifyFindingsGrounding } from "../agents/verifier.js";
import { verifyFindingsWithCritic } from "../agents/critic.js";
import { runSecurityCouncil } from "../agents/council.js";
import { runRemediationQueue, type RemediatorDeps } from "../agents/remediator.js";
import { GitOps } from "../integrations/git-ops.js";
import { openDraftPrsForGreenFixes, type DraftPrOutcome } from "../integrations/pr-creator.js";
import { generateMorningReport, type GeneratedReport } from "../report/generator.js";

const PHASE_ORDER: readonly ShiftPhase[] = [
  "intake",
  "audit",
  "triage",
  "remediate",
  "report",
  "completed",
];

function isPhasePast(current: ShiftPhase, target: ShiftPhase): boolean {
  return PHASE_ORDER.indexOf(current) > PHASE_ORDER.indexOf(target);
}

function defaultSleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export interface NightshiftPhaseContext {
  readonly config: AppConfig;
  readonly checkpoint: Checkpoint;
  readonly checkpointStore: CheckpointStore;
  readonly logger: ShiftLogger;
}

export interface NightshiftWorkflowOptions {
  readonly config: AppConfig;
  readonly checkpointStore?: CheckpointStore;
  readonly patrolCursorStore?: PatrolCursorStore;
  readonly logger?: ShiftLogger;
  readonly llmClient?: LlmClient;
  readonly sonarClient?: SonarQubeClient;
  readonly remediatorDeps?: RemediatorDeps;
  readonly fetchFn?: typeof fetch;
  readonly sleep?: SleepFn;
  readonly maxModules?: number;
  readonly diffBase?: string;
  readonly fullScan?: boolean;
  readonly openPrs?: boolean;
  readonly changedFilesOverride?: readonly string[];
  readonly onIntake?: (ctx: NightshiftPhaseContext) => Promise<void> | void;
  readonly onAudit?: (ctx: NightshiftPhaseContext) => Promise<void> | void;
  readonly onTriage?: (ctx: NightshiftPhaseContext) => Promise<void> | void;
  readonly onReport?: (ctx: NightshiftPhaseContext) => Promise<void> | void;
}

export interface NightshiftWorkflowResult {
  readonly checkpoint: Checkpoint;
  readonly resumed: boolean;
  readonly fixResults: readonly FixResult[];
  readonly draftPrs?: readonly DraftPrOutcome[];
  readonly report?: GeneratedReport;
}

export async function runNightshiftWorkflow(
  options: NightshiftWorkflowOptions,
): Promise<NightshiftWorkflowResult> {
  const { config } = options;
  const checkpointStore = options.checkpointStore ?? new CheckpointStore(config.stateDir);
  const patrolCursorStore = options.patrolCursorStore ?? new PatrolCursorStore(config.stateDir);
  const { checkpoint, resumed } = checkpointStore.loadOrCreate(config.targetRepoPath);
  const logger = options.logger ?? new ShiftLogger(config.runsDir, checkpoint.runId);
  const sleep = options.sleep ?? defaultSleep;

  const llmClient =
    options.llmClient ??
    new LlmClient({
      config,
      logger,
      initialCallsUsed: checkpoint.llmCallsUsed,
      sleep,
      onCallCountChange: (used) => {
        checkpoint.llmCallsUsed = used;
      },
    });

  const sonarClient =
    options.sonarClient ??
    new SonarQubeClient(config, {
      logger,
      ...(options.fetchFn ? { fetchImpl: options.fetchFn } : {}),
    });

  if (resumed) {
    logger.log(
      "system",
      "checkpoint.resumed",
      `Resumed shift ${checkpoint.runId} from phase "${checkpoint.phase}"`,
      {
        meta: {
          completedModules: checkpoint.completedModules.length,
          pendingModules: checkpoint.pendingModules.length,
          completedFixes: checkpoint.fixResults.length,
        },
      },
    );
  } else {
    logger.log("system", "process.started", `Started NightBreach shift ${checkpoint.runId}`);
  }

  const phaseCtx: NightshiftPhaseContext = {
    config,
    checkpoint,
    checkpointStore,
    logger,
  };

  let scannedModules: readonly ScannedModule[] = [];
  let repoArchitecture: RepoArchitectureContext | undefined;
  let ragIndex: CodebaseRagIndex | undefined;
  const ragContextByFile = new Map<string, RetrievedRagContext>();
  let signalsByFile = new Map<string, ModuleGrepSignals>();
  let sonarIssues: readonly SonarIssue[] = [];

  const expandWithAffectedImporters = (
    allModules: readonly ScannedModule[],
    directlyChanged: readonly string[],
  ): Set<string> => {
    const selected = new Set(directlyChanged.map((f) => f.replace(/\\/g, "/")));
    const changedStems = new Set<string>();
    for (const file of selected) {
      const base = file.replace(/\.[^.]+$/, "");
      const leaf = base.split("/").pop();
      const dotted = base.replace(/\//g, ".");
      if (leaf && leaf !== "__init__" && leaf !== "index") changedStems.add(leaf);
      if (dotted) changedStems.add(dotted);
    }

    for (const mod of allModules) {
      if (selected.has(mod.relativePath)) continue;
      const importsChanged = mod.imports.some((imp) => {
        const cleanImp = imp
          .replace(/^\.+\//, "")
          .replace(/\.(?:py|ts|tsx|mts|js|jsx|mjs|cjs|go|java|rs)$/i, "");
        const impLeaf = cleanImp.split(/[/.]/).pop();
        return (
          changedStems.has(cleanImp) ||
          (impLeaf !== undefined && changedStems.has(impLeaf))
        );
      });
      if (importsChanged) {
        selected.add(mod.relativePath);
      }
    }
    return selected;
  };

  let headShaAtStart: string | null = null;

  const filterModulesForScope = (modules: readonly ScannedModule[]): readonly ScannedModule[] => {
    if (options.diffBase || options.changedFilesOverride) {
      const changedFiles =
        options.changedFilesOverride ??
        new GitOps(config.targetRepoPath).getChangedFiles(options.diffBase);
      const changedSet = new Set(changedFiles.map((f) => f.replace(/\\/g, "/")));
      const filtered = modules.filter((m) => changedSet.has(m.relativePath));
      logger.log(
        "orchestrator",
        "intake.diff_filter",
        `Incremental diff mode (${options.diffBase ?? "override"}): auditing ${filtered.length}/${modules.length} changed file(s)`,
        { meta: { changedFiles: filtered.length, skippedUnchanged: modules.length - filtered.length } },
      );
      return filtered;
    }

    const gitOps = new GitOps(config.targetRepoPath);
    if (!gitOps.isGitRepo()) {
      return modules;
    }

    headShaAtStart = gitOps.getHeadSha();
    if (options.fullScan || !headShaAtStart) {
      return modules;
    }

    const cursor = patrolCursorStore.get(config.targetRepoPath);
    if (!cursor) {
      return modules;
    }

    if (!gitOps.commitExists(cursor.lastCommitSha)) {
      logger.log(
        "orchestrator",
        "patrol.cursor_reset",
        `Previous patrol commit ${cursor.lastCommitSha.slice(0, 7)} no longer exists (rebased/force-pushed); running full scan`,
      );
      return modules;
    }

    if (cursor.lastCommitSha === headShaAtStart) {
      logger.log(
        "orchestrator",
        "patrol.up_to_date",
        `No new commits since last patrol (${headShaAtStart.slice(0, 7)}); 0 modules to audit (pass --full to force)`,
        { meta: { lastCommitSha: headShaAtStart } },
      );
      return [];
    }

    const changed = gitOps.getChangedFilesBetween(cursor.lastCommitSha, headShaAtStart);
    const affected = expandWithAffectedImporters(modules, changed);
    const filtered = modules.filter((m) => affected.has(m.relativePath));
    logger.log(
      "orchestrator",
      "patrol.incremental",
      `Incremental patrol (${cursor.lastCommitSha.slice(0, 7)}..${headShaAtStart.slice(0, 7)}): ${changed.length} changed file(s), ${filtered.length}/${modules.length} module(s) with 1-hop dependents`,
      {
        meta: {
          changedFiles: changed.length,
          affectedModules: filtered.length,
          skippedUnchanged: modules.length - filtered.length,
        },
      },
    );
    return filtered;
  };

  const ensureRepoScanned = (): void => {
    if (scannedModules.length === 0) {
      const scan = scanRepo(config.targetRepoPath);
      repoArchitecture = scan.architecture;
      ragIndex = new CodebaseRagIndex(scan.modules);
      const scoped = filterModulesForScope(scan.modules);
      scannedModules =
        options.maxModules !== undefined
          ? scoped.slice(0, options.maxModules)
          : scoped;
      const preScan = runStaticPreScan(config.targetRepoPath, scannedModules);
      signalsByFile = preScan.signalsByFile;
    }
  };

  let fixResults: FixResult[] = checkpoint.fixResults;
  let draftPrOutcomes: DraftPrOutcome[] | undefined;
  let reportResult: GeneratedReport | undefined;

  const intakeTool = tool({
    name: "nightshift_intake",
    description: "Map polyglot repository architecture, run 0-token secret/SCA pre-scan, and load SonarQube issues.",
    inputSchema: { type: "object", properties: {} },
    execute: async () => {
      if (isPhasePast(checkpoint.phase, "intake")) {
        return { skipped: true, phase: checkpoint.phase };
      }
      if (options.onIntake) {
        await options.onIntake(phaseCtx);
      } else {
        const scan = scanRepo(config.targetRepoPath);
        repoArchitecture = scan.architecture;
        ragIndex = new CodebaseRagIndex(scan.modules);
        logger.log(
          "orchestrator",
          "rag.indexed",
          `Built 0-token Code-RAG index: ${ragIndex.stats.totalSymbols} symbol(s) across ${ragIndex.stats.filesIndexed} file(s) (${ragIndex.stats.httpRoutes} HTTP, ${ragIndex.stats.cliCommands} CLI, ${ragIndex.stats.securityHelpers} security helpers)`,
          { meta: { ...ragIndex.stats } },
        );
        const scoped = filterModulesForScope(scan.modules);
        scannedModules =
          options.maxModules !== undefined
            ? scoped.slice(0, options.maxModules)
            : scoped;

        const preScan = runStaticPreScan(config.targetRepoPath, scannedModules);
        signalsByFile = preScan.signalsByFile;
        if (preScan.findings.length > 0) {
          const existingIds = new Set(checkpoint.findings.map((f) => f.id));
          for (const f of preScan.findings) {
            if (!existingIds.has(f.id)) {
              checkpoint.findings.push(f);
            }
          }
          logger.log(
            "orchestrator",
            "static.prescan",
            `Deterministic grep/SCA pre-scan found ${preScan.findings.length} issue(s) at 0 LLM token cost`,
            { meta: { staticFindings: preScan.findings.length } },
          );
        }

        const completedSet = new Set(checkpoint.completedModules);
        checkpoint.pendingModules = scannedModules
          .map((m) => m.relativePath)
          .filter((p) => !completedSet.has(p));

        const sonar = await sonarClient.fetchSnapshot();
        sonarIssues = sonar.issues;
        checkpoint.sonarIssueCount = sonar.issues.length;
        checkpoint.sonarQualityGate = sonar.qualityGate;

        logger.log(
          "orchestrator",
          "intake.completed",
          `Mapped ${scannedModules.length} module(s) [${scan.architecture.languages.join(",") || "none"}], frameworks=[${scan.architecture.frameworks.join(",") || "none"}], ${scan.totalRoutes} route(s), ${sonar.issues.length} SonarQube issue(s), testRunner="${scan.architecture.testCommand.label}"`,
          {
            meta: {
              modules: scannedModules.length,
              routes: scan.totalRoutes,
              sonarIssues: sonar.issues.length,
            },
          },
        );
      }
      checkpoint.phase = "audit";
      checkpointStore.save(checkpoint);
      return { skipped: false, phase: checkpoint.phase };
    },
  });

  const auditTool = tool({
    name: "nightshift_audit",
    description: "Dynamically route and run specialized Red-Team auditors per module with atomic checkpoints.",
    inputSchema: { type: "object", properties: {} },
    execute: async () => {
      if (isPhasePast(checkpoint.phase, "audit")) {
        return { skipped: true, phase: checkpoint.phase };
      }
      if (options.onAudit) {
        await options.onAudit(phaseCtx);
      } else {
        ensureRepoScanned();
        if (sonarIssues.length === 0 && sonarClient.isConfigured()) {
          const sonar = await sonarClient.fetchSnapshot();
          sonarIssues = sonar.issues;
        }

        const completedSet = new Set(checkpoint.completedModules);
        const modulesToRun = scannedModules;

        for (let idx = 0; idx < modulesToRun.length; idx += 1) {
          const mod = modulesToRun[idx]!;
          if (completedSet.has(mod.relativePath)) {
            logger.log(
              "orchestrator",
              "module.skipped",
              `Skipping already-audited module (crash-recovery resume)`,
              { module: mod.relativePath },
            );
            continue;
          }

          const modSonar = sonarIssues.filter((s) => s.file === mod.relativePath);
          const routing = routeAgentsForModule(mod, signalsByFile.get(mod.relativePath), modSonar);

          if (routing.skipped) {
            logger.log("orchestrator", "module.routed_skip", routing.reason, {
              module: mod.relativePath,
              meta: { tokensSaved: true },
            });
            checkpoint.completedModules.push(mod.relativePath);
            completedSet.add(mod.relativePath);
            checkpoint.pendingModules = checkpoint.pendingModules.filter(
              (p) => p !== mod.relativePath,
            );
            checkpointStore.save(checkpoint);
            continue;
          }

          const selectedAuditors = ADVERSARIAL_AUDITORS.filter((a) =>
            routing.agents.includes(a.id),
          );
          logger.log("orchestrator", "module.routed", routing.reason, {
            module: mod.relativePath,
            meta: {
              agentsDispatched: selectedAuditors.length,
              agentsSaved: ADVERSARIAL_AUDITORS.length - selectedAuditors.length,
            },
          });

          try {
            const ragContext = ragIndex?.retrieveContextForModule(mod);
            if (ragContext) {
              ragContextByFile.set(mod.relativePath, ragContext);
            }
            const prDiffHunk = options.diffBase
              ? new GitOps(config.targetRepoPath).getFileDiff(options.diffBase, mod.relativePath)
              : "";
            const moduleFindings = await auditModuleWithCrew(mod, {
              llmClient,
              sonarIssues,
              logger,
              auditors: selectedAuditors,
              ...(repoArchitecture ? { architecture: repoArchitecture } : {}),
              ...(ragContext ? { ragContext } : {}),
              ...(prDiffHunk ? { prDiffHunk } : {}),
            });
            checkpoint.findings.push(...moduleFindings);
            checkpoint.completedModules.push(mod.relativePath);
            completedSet.add(mod.relativePath);
            checkpoint.pendingModules = checkpoint.pendingModules.filter(
              (p) => p !== mod.relativePath,
            );
            checkpoint.llmCallsUsed = llmClient.getCallsUsed();
            // Atomic checkpoint after EVERY module so pull-the-plug loses zero work.
            checkpointStore.save(checkpoint);
          } catch (err) {
            if (err instanceof LlmBudgetExceededError) {
              logger.log("system", "budget.exceeded", err.message, {
                module: mod.relativePath,
                meta: { llmCallsUsed: llmClient.getCallsUsed() },
              });
              checkpoint.llmCallsUsed = llmClient.getCallsUsed();
              checkpointStore.save(checkpoint);
              break;
            }
            throw err;
          }

          const hasMorePending = modulesToRun
            .slice(idx + 1)
            .some((nextMod) => !completedSet.has(nextMod.relativePath));
          if (hasMorePending && config.pacingIntervalMs > 0) {
            logger.log(
              "system",
              "pacing.wait",
              `Pacing shift for ${config.pacingIntervalMs}ms before next module`,
              { meta: { pacingIntervalMs: config.pacingIntervalMs } },
            );
            await sleep(config.pacingIntervalMs);
          }
        }
      }
      checkpoint.phase = "triage";
      checkpointStore.save(checkpoint);
      return { skipped: false, phase: checkpoint.phase };
    },
  });

  const triageTool = tool({
    name: "nightshift_triage",
    description: "Verify evidence grounding, fuse corroborated findings, correlate SonarQube, and rank remediation queue.",
    inputSchema: { type: "object", properties: {} },
    execute: async () => {
      if (isPhasePast(checkpoint.phase, "triage")) {
        return { skipped: true, phase: checkpoint.phase };
      }
      if (options.onTriage) {
        await options.onTriage(phaseCtx);
      } else {
        const grounded = verifyFindingsGrounding(config.targetRepoPath, checkpoint.findings);
        const triaged = triageAndCorrelateFindings({
          agentFindings: grounded.verified,
          sonarIssues,
          minConfidence: config.minConfidence,
        });

        // Chain-of-Verification (CoVe) Adversarial Critic pass to eliminate remaining false positives
        const criticResult = await verifyFindingsWithCritic({
          repoRoot: config.targetRepoPath,
          findings: triaged.findings,
          llmClient,
          ragContextByFile,
          logger,
        });

        // Optional Adversarial Security Council (Prosecutor + Defense + 3 blind Judges, >=2/3 KEEP)
        let finalVerified = criticResult.verified;
        let councilDropped: typeof criticResult.rejected = [];
        if (config.enableCouncil && finalVerified.length > 0) {
          logger.log(
            "orchestrator",
            "council.started",
            `Convening Adversarial Security Council (2 lawyers + 3 blind judges) for ${finalVerified.length} candidate finding(s)`,
          );
          const councilRes = await runSecurityCouncil({
            repoRoot: config.targetRepoPath,
            findings: finalVerified,
            llmClient,
            ragContextByFile,
            logger,
            maxTrials: config.councilMaxTrials,
          });
          finalVerified = councilRes.kept;
          councilDropped = councilRes.dropped;
        }
        const verifiedIds = new Set(finalVerified.map((f) => f.id));

        checkpoint.findings = finalVerified;
        checkpoint.discardedFalsePositives = [
          ...grounded.rejected,
          ...triaged.discardedFalsePositives,
          ...criticResult.rejected,
          ...councilDropped,
        ];
        checkpoint.remediationQueue = triaged.remediationQueue
          .filter((id) => verifiedIds.has(id))
          .slice(0, config.maxAutoFixes);
        checkpoint.llmCallsUsed = llmClient.getCallsUsed();

        logger.log(
          "orchestrator",
          "triage.completed",
          `Triaged ${checkpoint.findings.length} finding(s) (${triaged.duplicatesRemoved} merged, ${grounded.rejected.length} ungrounded rejected, ${criticResult.rejected.length} CoVe critic rejected, ${councilDropped.length} council dropped, ${triaged.discardedFalsePositives.length} low-confidence dropped, ${checkpoint.remediationQueue.length} queued for auto-fix)`,
          {
            meta: {
              findings: checkpoint.findings.length,
              duplicatesRemoved: triaged.duplicatesRemoved,
              ungroundedRejected: grounded.rejected.length,
              criticRejected: criticResult.rejected.length,
              councilRejected: councilDropped.length,
              discarded: checkpoint.discardedFalsePositives.length,
              queuedForFix: checkpoint.remediationQueue.length,
            },
          },
        );
      }
      checkpoint.phase = "remediate";
      checkpointStore.save(checkpoint);
      return { skipped: false, phase: checkpoint.phase };
    },
  });

  const remediateTool = tool({
    name: "nightshift_remediate",
    description: "Run Tirion headless remediation worker on top auto-fixable findings with patch & gate verification.",
    inputSchema: { type: "object", properties: {} },
    execute: async () => {
      if (isPhasePast(checkpoint.phase, "remediate")) {
        return { skipped: true, phase: checkpoint.phase, totalFixResults: checkpoint.fixResults.length };
      }
      logger.log(
        "remediator",
        "phase.started",
        `Starting remediation phase (${checkpoint.remediationQueue.length} queued finding(s))`,
      );
      fixResults = await runRemediationQueue({
        config,
        checkpoint,
        store: checkpointStore,
        logger,
        ...(repoArchitecture?.testCommand ? { testCommand: repoArchitecture.testCommand } : {}),
        ...(options.remediatorDeps ? { deps: options.remediatorDeps } : {}),
      });
      if (options.openPrs) {
        draftPrOutcomes = await openDraftPrsForGreenFixes({
          config,
          checkpoint,
          store: checkpointStore,
          logger,
          ...(options.remediatorDeps?.gitOps ? { gitOps: options.remediatorDeps.gitOps } : {}),
          ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
        });
      }
      checkpoint.phase = "report";
      checkpointStore.save(checkpoint);
      return {
        skipped: false,
        phase: checkpoint.phase,
        totalFixResults: fixResults.length,
      };
    },
  });

  const reportTool = tool({
    name: "nightshift_report",
    description: "Generate Executive Morning Threat Briefing (HTML, Markdown, SARIF 2.1.0, Shift History).",
    inputSchema: { type: "object", properties: {} },
    execute: async () => {
      if (isPhasePast(checkpoint.phase, "report")) {
        return { skipped: true, phase: checkpoint.phase };
      }
      if (options.onReport) {
        await options.onReport(phaseCtx);
      } else {
        reportResult = await generateMorningReport({
          config,
          checkpoint,
          logger,
          ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
        });
      }
      checkpoint.phase = "completed";
      checkpointStore.save(checkpoint);
      // Advance the commit cursor only after a full/incremental patrol (not partial --diff or --fast-test)
      if (!options.diffBase && !options.changedFilesOverride && options.maxModules === undefined) {
        const finalSha = headShaAtStart ?? new GitOps(config.targetRepoPath).getHeadSha();
        if (finalSha) {
          patrolCursorStore.set(config.targetRepoPath, finalSha, checkpoint.runId);
          logger.log(
            "orchestrator",
            "patrol.cursor_saved",
            `Saved patrol commit cursor ${finalSha.slice(0, 7)} for next incremental shift`,
          );
        }
      }
      return { skipped: false, phase: checkpoint.phase };
    },
  });

  const tools = new ToolRegistry();
  tools
    .register(intakeTool)
    .register(auditTool)
    .register(triageTool)
    .register(remediateTool)
    .register(reportTool);

  const runtime = new OmegaRuntime({ tools });

  const workflow = defineWorkflow({
    id: "nightbreach-shift",
    name: "NightBreach Overnight Shift",
    description: "Crash-safe polyglot Red-Team audit, Tirion remediation, and Executive Morning Report workflow.",
    steps: [
      inputStep("start"),
      toolStep("intake", intakeTool),
      toolStep("audit", auditTool),
      toolStep("triage", triageTool),
      toolStep("remediate", remediateTool),
      toolStep("report", reportTool),
      outputStep("done"),
    ],
  });

  const runner = new AgentWorkflowRunner({ runtime });
  const runOutput = await runner.run(workflow.workflow, {
    input: { runId: checkpoint.runId },
  });

  if (runOutput.status !== "succeeded") {
    throw new Error(`NightBreach workflow ended with status="${runOutput.status}"`);
  }

  return {
    checkpoint,
    resumed,
    fixResults,
    ...(draftPrOutcomes ? { draftPrs: draftPrOutcomes } : {}),
    ...(reportResult ? { report: reportResult } : {}),
  };
}

export async function runNightShift(options: {
  config: AppConfig;
  store?: CheckpointStore;
  logger?: ShiftLogger;
  fastTest?: boolean;
  overnight?: boolean;
}): Promise<NightshiftWorkflowResult> {
  const adjustedConfig: AppConfig = {
    ...options.config,
    ...(options.fastTest ? { pacingIntervalMs: 0, maxAutoFixes: Math.min(options.config.maxAutoFixes, 2) } : {}),
    ...(options.overnight ? { pacingIntervalMs: Math.max(options.config.pacingIntervalMs, 480_000) } : {}),
  };

  return runNightshiftWorkflow({
    config: adjustedConfig,
    ...(options.store ? { checkpointStore: options.store } : {}),
    ...(options.logger ? { logger: options.logger } : {}),
    ...(options.fastTest ? { maxModules: 2 } : {}),
  });
}
