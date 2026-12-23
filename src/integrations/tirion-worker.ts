import { mkdirSync, readFileSync, existsSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  FileSubagentSessionStore,
  LocalSandbox,
  SubagentSupervisor,
  createShellSubagentProfile,
} from "@future-agi/omega-core";
import type { AppConfig } from "../config.js";
import type { Finding } from "../state/checkpoint.js";
import type { ShiftLogger } from "../state/logger.js";

export interface TirionFixOutcome {
  ok: boolean;
  exitCode: number | null;
  status: string;
  summary: string;
}

export function buildTirionFixPrompt(finding: Finding, previousFailure?: string): string {
  const retryBlock = previousFailure
    ? `\nPrevious attempt failed verification with:\n${previousFailure}\nFix that error while keeping the change minimal.\n`
    : "";

  const telemetryParts = [
    finding.cweId ? `CWE: ${finding.cweId}` : "",
    finding.owaspCategory ? `OWASP: ${finding.owaspCategory}` : "",
    finding.cvssScore !== undefined ? `CVSS: ${finding.cvssScore}` : "",
    finding.exploitability ? `Exploitability: ${finding.exploitability}` : "",
    finding.blastRadius ? `Blast Radius: ${finding.blastRadius}` : "",
  ].filter(Boolean);

  return [
    `Apply a minimal, defensive security/reliability fix for this finding in ${finding.file} (lines ${finding.lineStart}-${finding.lineEnd}):`,
    `- Category: ${finding.category}`,
    `- Severity: ${finding.severity} (confidence: ${finding.confidence}%)`,
    ...(telemetryParts.length > 0 ? [`- Classification: ${telemetryParts.join(" | ")}`] : []),
    `- Attack Scenario: ${finding.attackScenario}`,
    ...(finding.evidenceSnippet ? [`- Vulnerable Code Evidence:\n${finding.evidenceSnippet}`] : []),
    ...(finding.proofOfConcept
      ? [`- Verification PoC / Test Trigger (must be blocked after fix):\n${finding.proofOfConcept}`]
      : []),
    `- Suggested Fix: ${finding.suggestedFix}`,
    ...(finding.remediationPlan ? [`- Remediation Plan: ${finding.remediationPlan}`] : []),
    retryBlock,
    "Rules:",
    "1. Make only the smallest safe defensive edit needed in the repository.",
    "2. Add or update a focused pytest regression test that reproduces the Verification PoC and asserts the attack is blocked.",
    "3. Do NOT weaken security checks, disable linters, or modify unrelated files.",
    "4. Finish with a concise 1-2 sentence summary of what you changed and what test verifies it.",
  ].join("\n");
}

export async function runTirionHeadlessFix(options: {
  config: AppConfig;
  finding: Finding;
  logger: ShiftLogger;
  previousFailure?: string;
}): Promise<TirionFixOutcome> {
  const { config, finding, logger, previousFailure } = options;
  const sessionDir = join(config.stateDir, "tirion-sessions");
  mkdirSync(sessionDir, { recursive: true });

  const lastMessageFile = join(sessionDir, `${finding.id}-last.txt`);
  const resultFile = join(sessionDir, `${finding.id}-result.json`);
  const promptFile = join(sessionDir, `${finding.id}-prompt.txt`);
  const storePath = join(sessionDir, "subagent-sessions.json");

  const prompt = buildTirionFixPrompt(finding, previousFailure);
  writeFileSync(promptFile, prompt, "utf-8");
  const resolvedTirionBin =
    config.tirionBin === "tirion" &&
    process.platform === "win32" &&
    process.env["LOCALAPPDATA"] &&
    existsSync(join(process.env["LOCALAPPDATA"], "Programs", "tirion", "tirion.exe"))
      ? join(process.env["LOCALAPPDATA"], "Programs", "tirion", "tirion.exe")
      : config.tirionBin;

  // Parse "<provider>:<model>" from PRIMARY_MODEL (e.g. google:gemini-2.5-flash) so headless Tirion
  // doesn't get stuck on a stale saved custom profile (e.g. an expired Colab tunnel URL).
  const colonIdx = config.primaryModel.indexOf(":");
  const modelProvider = colonIdx > 0 ? config.primaryModel.slice(0, colonIdx).trim() : "";
  const rawModelId = colonIdx > 0 ? config.primaryModel.slice(colonIdx + 1).trim() : "";
  const modelId =
    modelProvider === "google" && rawModelId === "gemini-2.5-flash"
      ? "gemini-3.5-flash-lite"
      : rawModelId;
  const supportedTirionProfiles = new Set(["google", "ollama", "groq", "openrouter", "anthropic", "openai"]);
  const providerArgs =
    supportedTirionProfiles.has(modelProvider) && modelId
      ? ["--build-provider-profile", modelProvider, "--build-base-model", modelId]
      : [];

  const profile = createShellSubagentProfile({
    id: `tirion-${finding.id}`,
    name: `Tirion Fixer (${finding.id})`,
    command: resolvedTirionBin,
    args: [
      "-C",
      config.targetRepoPath,
      ...providerArgs,
      "--prompt",
      `@${promptFile}`,
      "--prompt-permission-mode",
      "auto-approve-ask",
      "--timeout",
      String(config.tirionTimeoutSec),
      "--format",
      "jsonl",
      "--ephemeral",
      "--output-last-message",
      lastMessageFile,
      "--result-file",
      resultFile,
    ],
    env: {
      // Minimal non-secret OS path vars so tirion.exe can locate its local config/temp dirs on Windows/Linux
      ...(process.env["PATH"] ? { PATH: process.env["PATH"] } : {}),
      ...(process.env["HOME"] ? { HOME: process.env["HOME"] } : {}),
      ...(process.env["USERPROFILE"] ? { USERPROFILE: process.env["USERPROFILE"] } : {}),
      ...(process.env["APPDATA"] ? { APPDATA: process.env["APPDATA"] } : {}),
      ...(process.env["LOCALAPPDATA"] ? { LOCALAPPDATA: process.env["LOCALAPPDATA"] } : {}),
      ...(process.env["TEMP"] ? { TEMP: process.env["TEMP"] } : {}),
      ...(process.env["TMP"] ? { TMP: process.env["TMP"] } : {}),
      ...(process.env["SystemRoot"] ? { SystemRoot: process.env["SystemRoot"] } : {}),
      ...(process.env["ComSpec"] ? { ComSpec: process.env["ComSpec"] } : {}),
      ...(process.env["OLLAMA_HOST"] ? { OLLAMA_HOST: process.env["OLLAMA_HOST"] } : {}),
      ...(config.googleApiKey ? { GOOGLE_API_KEY: config.googleApiKey } : {}),
      ...(config.groqApiKey ? { GROQ_API_KEY: config.groqApiKey } : {}),
      ...(config.openRouterApiKey ? { OPENROUTER_API_KEY: config.openRouterApiKey } : {}),
    },
    timeoutMs: (config.tirionTimeoutSec + 30) * 1000,
  });

  // Sandbox keeps unrelated parent secrets out of the worker process (Omega Cookbook 52)
  const sandbox = new LocalSandbox({
    mode: "local",
    root: config.targetRepoPath,
    inheritEnv: false,
  });
  const supervisor = new SubagentSupervisor({
    store: new FileSubagentSessionStore(storePath),
  });

  logger.log("tirion", "tirion.invoked", `Launching headless Tirion for ${finding.id} (${finding.file}:${finding.lineStart})`, {
    module: finding.file,
  });

  try {
    const started = await supervisor.start({ task: prompt, profile, sandbox });
    const finished = await supervisor.wait(started.id);
    const hasLastMessage = existsSync(lastMessageFile) && readFileSync(lastMessageFile, "utf-8").trim().length > 0;
    const summary = hasLastMessage
      ? readFileSync(lastMessageFile, "utf-8").trim().slice(0, 400)
      : finished.status;
    let resultCompleted = false;
    if (existsSync(resultFile)) {
      try {
        const parsed = JSON.parse(readFileSync(resultFile, "utf-8")) as {
          exit_code?: number;
          outcome?: { status?: string };
        };
        resultCompleted =
          parsed.exit_code === 0 ||
          parsed.outcome?.status === "completed" ||
          (parsed.outcome?.status === "incomplete" && hasLastMessage);
      } catch {
        // ignore malformed result file
      }
    }
    const ok = finished.status === "succeeded" || resultCompleted;
    logger.log("tirion", ok ? "tirion.succeeded" : "tirion.failed", `Status=${finished.status}: ${summary}`, {
      module: finding.file,
    });
    return {
      ok,
      exitCode: ok ? 0 : 1,
      status: finished.status,
      summary: summary || finished.status,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    logger.log("tirion", "tirion.error", `Tirion invocation failed: ${msg}`, {
      module: finding.file,
    });
    return {
      ok: false,
      exitCode: null,
      status: "error",
      summary: msg,
    };
  }
}
