import type { AppConfig } from "../config.js";
import type { Checkpoint, CheckpointStore, Finding, FixResult } from "../state/checkpoint.js";
import type { ShiftLogger } from "../state/logger.js";
import { GitOps } from "../integrations/git-ops.js";
import type { TestCommand } from "../integrations/language-adapters.js";
import { SonarQubeClient, type SonarQualityGateStatus } from "../integrations/sonarqube.js";
import { runTirionHeadlessFix, type TirionFixOutcome } from "../integrations/tirion-worker.js";

export interface RemediatorDeps {
  gitOps: GitOps;
  invokeTirion: (opts: {
    config: AppConfig;
    finding: Finding;
    logger: ShiftLogger;
    previousFailure?: string;
  }) => Promise<TirionFixOutcome>;
  checkSonarGate?: () => Promise<SonarQualityGateStatus>;
}

export async function runRemediationQueue(options: {
  config: AppConfig;
  checkpoint: Checkpoint;
  store: CheckpointStore;
  logger: ShiftLogger;
  testCommand?: TestCommand;
  deps?: RemediatorDeps;
}): Promise<FixResult[]> {
  const { config, checkpoint, store, logger } = options;
  const gitOps = options.deps?.gitOps ?? new GitOps(config.targetRepoPath);
  const invokeTirion = options.deps?.invokeTirion ?? runTirionHeadlessFix;
  const checkSonarGate =
    options.deps?.checkSonarGate ??
    (() => new SonarQubeClient(config, { logger }).fetchQualityGateStatus());

  const doneIds = new Set(checkpoint.fixResults.map((r) => r.findingId));
  const pendingIds = checkpoint.remediationQueue.filter((id) => !doneIds.has(id));

  if (pendingIds.length === 0) {
    logger.log("remediator", "remediate.empty", "No pending auto-fixable findings in queue");
    return checkpoint.fixResults;
  }

  if (!gitOps.isGitRepo()) {
    logger.log(
      "remediator",
      "remediate.skipped",
      `Target ${config.targetRepoPath} is not a git repo — skipping branch remediation`,
    );
    for (const id of pendingIds) {
      checkpoint.fixResults.push({
        findingId: id,
        branch: "none",
        status: "skipped",
        attempts: 0,
        summary: "Target repository is not initialized with git.",
        testsPassed: false,
        sonarPassed: null,
        completedAt: new Date().toISOString(),
      });
    }
    store.save(checkpoint);
    return checkpoint.fixResults;
  }

  const baseBranch = gitOps.currentBranch();
  if (!gitOps.isClean()) {
    logger.log(
      "remediator",
      "remediate.skipped",
      "Target repo has uncommitted changes — refusing to mutate working tree automatically",
    );
    for (const id of pendingIds) {
      checkpoint.fixResults.push({
        findingId: id,
        branch: baseBranch,
        status: "skipped",
        attempts: 0,
        summary: "Skipped because target repo had uncommitted changes before remediation.",
        testsPassed: false,
        sonarPassed: null,
        completedAt: new Date().toISOString(),
      });
    }
    store.save(checkpoint);
    return checkpoint.fixResults;
  }

  const findingById = new Map(checkpoint.findings.map((f) => [f.id, f]));

  for (const id of pendingIds) {
    const finding = findingById.get(id);
    if (!finding) continue;

    const branchName = `nightshift/fix-${finding.id}`;
    const created = gitOps.createFixBranch(branchName, baseBranch);
    if (!created.ok) {
      checkpoint.fixResults.push({
        findingId: id,
        branch: branchName,
        status: "failed",
        attempts: 0,
        summary: `Could not create branch: ${created.stderr}`,
        testsPassed: false,
        sonarPassed: null,
        completedAt: new Date().toISOString(),
      });
      store.save(checkpoint);
      continue;
    }

    let lastFailure = "";
    let landed = false;
    let attempts = 0;

    for (let attempt = 1; attempt <= config.maxFixRetries + 1; attempt++) {
      attempts = attempt;
      const tirionRes = await invokeTirion({
        config,
        finding,
        logger,
        ...(lastFailure ? { previousFailure: lastFailure } : {}),
      });

      if (!tirionRes.ok) {
        lastFailure = tirionRes.summary;
        continue;
      }

      if (!gitOps.hasChanges()) {
        lastFailure = "Tirion exited cleanly but produced no file changes.";
        continue;
      }

      if (typeof gitOps.checkPatchIntegrity === "function") {
        const integrity = gitOps.checkPatchIntegrity();
        if (!integrity.ok) {
          lastFailure = integrity.reason ?? "Patch integrity check failed.";
          logger.log("remediator", "gate.failed", lastFailure, { module: finding.file });
          continue;
        }
      }

      const testRes =
        options.testCommand && typeof gitOps.runTests === "function"
          ? gitOps.runTests(options.testCommand)
          : gitOps.runPytest();
      if (!testRes.ok) {
        lastFailure = (testRes.stderr || testRes.stdout || "tests failed").slice(0, 500);
        logger.log("remediator", "gate.failed", `Tests failed on attempt ${attempt} for ${finding.id}`, {
          module: finding.file,
        });
        continue;
      }

      const sonarGate = await checkSonarGate();
      if (sonarGate === "PASSED" || sonarGate === "FAILED") {
        checkpoint.sonarQualityGate = sonarGate;
      }
      if (sonarGate === "FAILED") {
        lastFailure = "SonarQube Quality Gate returned FAILED; refusing to keep fix branch.";
        logger.log("sonarqube", "gate.failed", `SonarQube gate FAILED on attempt ${attempt} for ${finding.id}`, {
          module: finding.file,
        });
        continue;
      }

      const diffPatch =
        typeof gitOps.getUnifiedDiff === "function" ? gitOps.getUnifiedDiff(4000) : "";
      const filesChanged =
        typeof gitOps.checkPatchIntegrity === "function"
          ? gitOps.checkPatchIntegrity().filesChanged
          : undefined;

      gitOps.commitAll(`fix(nightshift): ${finding.category} in ${finding.file} (${finding.id})`);
      logger.log(
        "remediator",
        "gate.passed",
        `Branch ${branchName} passed tests and SonarQube (${sonarGate}) on attempt ${attempt}`,
        { module: finding.file },
      );
      checkpoint.fixResults.push({
        findingId: id,
        branch: branchName,
        status: "passed",
        attempts,
        summary: tirionRes.summary,
        testsPassed: true,
        sonarPassed: sonarGate === "PASSED" ? true : null,
        ...(filesChanged !== undefined ? { filesChanged } : {}),
        ...(diffPatch ? { diffPatch } : {}),
        completedAt: new Date().toISOString(),
      });
      landed = true;
      break;
    }

    if (!landed) {
      gitOps.discardAndReturn(baseBranch, branchName);
      logger.log("remediator", "fix.reverted", `Reverted ${branchName} after ${attempts} attempt(s): ${lastFailure}`, {
        module: finding.file,
      });
      checkpoint.fixResults.push({
        findingId: id,
        branch: branchName,
        status: "reverted",
        attempts,
        summary: `Reverted after ${attempts} attempt(s). Last failure: ${lastFailure}`,
        testsPassed: false,
        sonarPassed: null,
        completedAt: new Date().toISOString(),
      });
    } else {
      gitOps.discardAndReturn(baseBranch);
    }

    store.save(checkpoint);
  }

  return checkpoint.fixResults;
}
