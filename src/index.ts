#!/usr/bin/env node
import { rmSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { loadConfig, type AppConfig } from "./config.js";
import { CheckpointStore } from "./state/checkpoint.js";
import { ShiftLogger } from "./state/logger.js";
import { generateMorningReport, type GeneratedReport } from "./report/generator.js";
import { runNightshiftWorkflow, type NightshiftWorkflowResult } from "./workflow/nightshift.js";

export type NightBreachCommand =
  | "run"
  | "night"
  | "diff"
  | "report"
  | "patrol"
  | "strike"
  | "guard"
  | "debrief"
  | "status"
  | "reset"
  | "help";

export interface CliFlags {
  readonly command?: NightBreachCommand;
  readonly fastTest: boolean;
  readonly overnight: boolean;
  readonly reportOnly: boolean;
  readonly reset: boolean;
  readonly statusOnly: boolean;
  readonly showHelp: boolean;
  readonly openPrs: boolean;
  readonly fullScan: boolean;
  readonly diffBase?: string;
}

const KNOWN_COMMANDS = new Set<NightBreachCommand>([
  "run",
  "night",
  "diff",
  "report",
  "patrol",
  "strike",
  "guard",
  "debrief",
  "status",
  "reset",
  "help",
]);

export function parseCliArgs(argv: readonly string[]): CliFlags {
  const args = new Set(argv);
  const first = argv[0];
  const command =
    first && KNOWN_COMMANDS.has(first as NightBreachCommand)
      ? (first as NightBreachCommand)
      : undefined;

  let diffBase: string | undefined;

  if (command === "guard" || command === "diff") {
    const target = argv[1];
    diffBase = target && !target.startsWith("--") ? target : "main";
  }

  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i] ?? "";
    if (token === "--diff") {
      const next = argv[i + 1];
      diffBase = next && !next.startsWith("--") ? next : "main";
    } else if (token.startsWith("--diff=")) {
      diffBase = token.slice("--diff=".length).trim() || "main";
    }
  }

  return {
    ...(command ? { command } : {}),
    fastTest: command === "run" || command === "strike" || args.has("--fast-test"),
    overnight: command === "night" || command === "patrol" || args.has("--overnight"),
    reportOnly: command === "report" || command === "debrief" || args.has("--report-only"),
    reset: command === "reset" || args.has("--reset"),
    statusOnly: command === "status" || args.has("--status"),
    showHelp: command === "help" || args.has("--help") || args.has("-h"),
    openPrs: args.has("--open-prs"),
    fullScan: args.has("--full"),
    ...(diffBase ? { diffBase } : {}),
  };
}

export function formatCliHelp(): string {
  return [
    ``,
    `  NightBreach — Hack Yourself Before Someone Else Does`,
    `  Autonomous Red-Team Auditing & Tirion Defensive Remediation`,
    ``,
    `  Usage:`,
    `    breach <command> [options]          (or: npm run breach:<command>)`,
    ``,
    `  1. One-Shot Audit:`,
    `    breach run                          Fast Red-Team audit (0 pacing, quick check)`,
    `    breach night --full                 Full-repository sweep from scratch`,
    ``,
    `  2. Team & PR Review:`,
    `    breach diff [base]                  Audit ONLY files changed vs. base (default: main)`,
    ``,
    `  3. Daily Overnight Patrol:`,
    `    breach night                        Incremental nightly shift (last commit -> HEAD)`,
    `    breach night --open-prs             Also open Draft PRs for verified green fixes`,
    ``,
    `  Utilities:`,
    `    breach report                       Regenerate HTML/MD/SARIF & send Slack/Discord`,
    `    breach status                       Show live checkpoint progress`,
    `    breach reset                        Clear state/checkpoint.json for a fresh run`,
    ``,
  ].join("\n");
}

export interface RunCliOptions {
  readonly env?: NodeJS.ProcessEnv;
  readonly cwd?: string;
  readonly fetchFn?: typeof fetch;
}

export type CliRunOutput =
  | { readonly mode: "help"; readonly text: string }
  | { readonly mode: "status"; readonly summary: string }
  | { readonly mode: "reset"; readonly cleared: boolean }
  | { readonly mode: "report-only"; readonly report: GeneratedReport }
  | { readonly mode: "workflow"; readonly workflow: NightshiftWorkflowResult };

export async function runCli(
  argv: readonly string[] = process.argv.slice(2),
  options: RunCliOptions = {},
): Promise<CliRunOutput> {
  const flags = parseCliArgs(argv);

  if (flags.showHelp) {
    const text = formatCliHelp();
    console.log(text);
    return { mode: "help", text };
  }

  const loaded = loadConfig(options.env, options.cwd);
  const envSource = options.env ?? process.env;
  const hasExplicitPacing =
    envSource["PACING_INTERVAL_MS"] !== undefined && envSource["PACING_INTERVAL_MS"] !== "";

  const config: AppConfig = {
    ...loaded,
    ...(flags.fastTest ? { pacingIntervalMs: 0, maxAutoFixes: Math.min(loaded.maxAutoFixes, 2) } : {}),
    ...(flags.overnight && !hasExplicitPacing
      ? { pacingIntervalMs: Math.max(loaded.pacingIntervalMs, 480_000) }
      : {}),
  };

  const checkpointStore = new CheckpointStore(config.stateDir);

  if (flags.statusOnly) {
    const cp = checkpointStore.load();
    const summary = cp
      ? [
          `NightBreach Shift Status (${cp.runId})`,
          `- Phase: ${cp.phase}`,
          `- Target: ${cp.targetRepoPath}`,
          `- Modules: ${cp.completedModules.length} completed / ${cp.pendingModules.length} pending`,
          `- Findings: ${cp.findings.length} (${cp.discardedFalsePositives.length} false positives dropped)`,
          `- Fixes: ${cp.fixResults.filter((f) => f.status === "passed").length} passed / ${cp.fixResults.length} attempted`,
          `- Crash Recoveries: ${cp.crashRecoveries.length} | SonarQube: ${cp.sonarQualityGate} | LLM Calls: ${cp.llmCallsUsed}`,
        ].join("\n")
      : `No active checkpoint found at ${checkpointStore.filePath}.`;
    console.log(summary);
    return { mode: "status", summary };
  }

  if (flags.reset) {
    const existed = checkpointStore.exists();
    if (existed) {
      rmSync(checkpointStore.filePath, { force: true });
      console.log(`Cleared checkpoint at ${checkpointStore.filePath}`);
    }
    if (!flags.fastTest && !flags.overnight && !flags.diffBase && !flags.reportOnly && !flags.openPrs) {
      return { mode: "reset", cleared: existed };
    }
  }

  if (flags.reportOnly) {
    const checkpoint = checkpointStore.load();
    if (!checkpoint) {
      throw new Error(
        `No checkpoint found at ${checkpointStore.filePath}. Run a shift first before using debrief / --report-only.`,
      );
    }
    const logger = new ShiftLogger(config.runsDir, checkpoint.runId);
    const report = await generateMorningReport({
      config,
      checkpoint,
      logger,
      ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
    });
    console.log(
      `Morning Threat Briefing written to:\n- ${report.htmlPath}\n- ${report.mdPath}\n- ${report.sarifPath}`,
    );
    return { mode: "report-only", report };
  }

  const workflow = await runNightshiftWorkflow({
    config,
    checkpointStore,
    ...(flags.fastTest ? { maxModules: 2 } : {}),
    ...(flags.diffBase ? { diffBase: flags.diffBase } : {}),
    ...(flags.fullScan ? { fullScan: true } : {}),
    ...(flags.openPrs ? { openPrs: true } : {}),
    ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
  });

  if (workflow.report) {
    console.log(
      `Morning Threat Briefing written to:\n- ${workflow.report.htmlPath}\n- ${workflow.report.mdPath}\n- ${workflow.report.sarifPath}`,
    );
  }
  return { mode: "workflow", workflow };
}

const isDirectExecution =
  process.argv[1] !== undefined &&
  fileURLToPath(import.meta.url).toLowerCase() === process.argv[1].toLowerCase();

if (isDirectExecution) {
  const handleSignal = (signal: NodeJS.Signals): void => {
    console.error(`\nReceived ${signal}; latest atomic checkpoint is preserved on disk. Exiting.`);
    process.exit(130);
  };
  process.once("SIGINT", handleSignal);
  process.once("SIGTERM", handleSignal);

  runCli().catch((err) => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exitCode = 1;
  });
}
