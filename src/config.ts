import { readFileSync, existsSync } from "node:fs";
import { resolve } from "node:path";
import { z } from "zod";

const ConfigSchema = z.object({
  targetRepoPath: z.string().min(1).default("./sample-target"),
  primaryModel: z.string().min(1).default("ollama:qwen2.5-coder:7b"),
  fallbackModel: z.string().optional().default(""),
  googleApiKey: z.string().optional().default(""),
  groqApiKey: z.string().optional().default(""),
  openRouterApiKey: z.string().optional().default(""),
  pacingIntervalMs: z.coerce.number().int().min(0).default(480_000),
  maxLlmCalls: z.coerce.number().int().min(1).default(120),
  sonarHostUrl: z.string().url().default("https://sonarcloud.io"),
  sonarToken: z.string().optional().default(""),
  sonarProjectKey: z.string().optional().default(""),
  tirionBin: z.string().min(1).default("tirion"),
  tirionTimeoutSec: z.coerce.number().int().min(30).max(1800).default(300),
  discordWebhookUrl: z.string().optional().default(""),
  slackWebhookUrl: z.string().optional().default(""),
  stateDir: z.string().min(1).default("./state"),
  runsDir: z.string().min(1).default("./runs"),
  minConfidence: z.coerce.number().int().min(0).max(100).default(50),
  maxFixRetries: z.coerce.number().int().min(0).max(5).default(2),
  maxAutoFixes: z.coerce.number().int().min(0).max(50).default(5),
  githubToken: z.string().optional().default(""),
  githubRepo: z.string().optional().default(""),
  maxPrsPerShift: z.coerce.number().int().min(0).max(20).default(3),
  enableCouncil: z.coerce.boolean().default(false),
  councilMaxTrials: z.coerce.number().int().min(1).max(100).default(30),
});

export type AppConfig = z.infer<typeof ConfigSchema>;

export function parseDotEnv(content: string): Record<string, string> {
  const result: Record<string, string> = {};
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) {
      continue;
    }
    const eqIndex = line.indexOf("=");
    if (eqIndex <= 0) {
      continue;
    }
    const key = line.slice(0, eqIndex).trim();
    let value = line.slice(eqIndex + 1).trim();
    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    }
    result[key] = value;
  }
  return result;
}

export function loadConfig(envOverride?: NodeJS.ProcessEnv, cwd: string = process.cwd()): AppConfig {
  const envFile = resolve(cwd, ".env");
  const fileVars = existsSync(envFile) ? parseDotEnv(readFileSync(envFile, "utf-8")) : {};
  const source: NodeJS.ProcessEnv = { ...fileVars, ...(envOverride ?? process.env) };

  const parsed = ConfigSchema.parse({
    targetRepoPath: source["TARGET_REPO_PATH"] || "./sample-target",
    primaryModel: source["PRIMARY_MODEL"] || "ollama:qwen2.5-coder:7b",
    fallbackModel: source["FALLBACK_MODEL"] || "",
    googleApiKey: source["GOOGLE_API_KEY"] || "",
    groqApiKey: source["GROQ_API_KEY"] || "",
    openRouterApiKey: source["OPENROUTER_API_KEY"] || "",
    pacingIntervalMs: source["PACING_INTERVAL_MS"] ?? 480_000,
    maxLlmCalls: source["MAX_LLM_CALLS"] ?? 120,
    sonarHostUrl: source["SONAR_HOST_URL"] || "https://sonarcloud.io",
    sonarToken: source["SONAR_TOKEN"] || "",
    sonarProjectKey: source["SONAR_PROJECT_KEY"] || "",
    tirionBin: source["TIRION_BIN"] || "tirion",
    tirionTimeoutSec: source["TIRION_TIMEOUT_SEC"] ?? 300,
    discordWebhookUrl: source["DISCORD_WEBHOOK_URL"] || "",
    slackWebhookUrl: source["SLACK_WEBHOOK_URL"] || "",
    stateDir: source["STATE_DIR"] || "./state",
    runsDir: source["RUNS_DIR"] || "./runs",
    minConfidence: source["MIN_CONFIDENCE"] ?? 50,
    maxFixRetries: source["MAX_FIX_RETRIES"] ?? 2,
    maxAutoFixes: source["MAX_AUTO_FIXES"] ?? 5,
    githubToken: source["GITHUB_TOKEN"] || "",
    githubRepo: source["GITHUB_REPO"] || "",
    maxPrsPerShift: source["MAX_PRS_PER_SHIFT"] ?? 3,
    enableCouncil:
      String(source["ENABLE_COUNCIL"] ?? "").toLowerCase() === "true" ||
      source["ENABLE_COUNCIL"] === "1",
    councilMaxTrials: source["COUNCIL_MAX_TRIALS"] ?? 30,
  });

  // Hydrate LLM provider API keys from .env into process.env so Omega's runAgent finds them.
  if (!envOverride) {
    if (parsed.googleApiKey && !process.env["GOOGLE_API_KEY"]) {
      process.env["GOOGLE_API_KEY"] = parsed.googleApiKey;
    }
    if (parsed.groqApiKey && !process.env["GROQ_API_KEY"]) {
      process.env["GROQ_API_KEY"] = parsed.groqApiKey;
    }
    if (parsed.openRouterApiKey && !process.env["OPENROUTER_API_KEY"]) {
      process.env["OPENROUTER_API_KEY"] = parsed.openRouterApiKey;
    }
    if (source["OLLAMA_HOST"] && !process.env["OLLAMA_HOST"]) {
      process.env["OLLAMA_HOST"] = source["OLLAMA_HOST"].trim();
    }
  }

  return parsed;
}
