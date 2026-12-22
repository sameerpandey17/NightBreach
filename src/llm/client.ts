import { runAgent } from "@future-agi/omega-core";
import type { z } from "zod";
import type { AppConfig } from "../config.js";
import type { ShiftLogger } from "../state/logger.js";

export class LlmBudgetExceededError extends Error {
  constructor(used: number, limit: number) {
    super(`LLM call budget exceeded (${used}/${limit} calls used). Stopping to protect quota.`);
    this.name = "LlmBudgetExceededError";
  }
}

export interface ModelInvocationRequest {
  readonly model: string;
  readonly agentName: string;
  readonly systemPrompt: string;
  readonly userPrompt: string;
}

export type ModelInvoker = (request: ModelInvocationRequest) => Promise<string>;
export type SleepFn = (ms: number) => Promise<void>;

export interface LlmClientOptions {
  readonly config: AppConfig;
  readonly logger?: ShiftLogger;
  readonly initialCallsUsed?: number;
  readonly maxRetries?: number;
  readonly baseBackoffMs?: number;
  readonly invokeModel?: ModelInvoker;
  readonly sleep?: SleepFn;
  readonly onCallCountChange?: (callsUsed: number) => void;
}

export interface CompleteJsonRequest {
  readonly agentName: string;
  readonly systemPrompt: string;
  readonly userPrompt: string;
  readonly module?: string;
}

export interface CompleteJsonResult<T> {
  readonly data: T;
  readonly modelUsed: string;
  readonly repaired: boolean;
  readonly callsUsed: number;
}

function defaultSleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function extractTextContent(content: unknown): string {
  if (typeof content === "string") {
    return content;
  }
  if (Array.isArray(content)) {
    return content
      .map((part) => {
        if (typeof part === "string") return part;
        if (part && typeof part === "object" && "text" in part && typeof part.text === "string") {
          return part.text;
        }
        return "";
      })
      .join("\n");
  }
  return String(content ?? "");
}

async function defaultOmegaInvoker(request: ModelInvocationRequest): Promise<string> {
  const output = await runAgent(
    {
      name: request.agentName,
      model: request.model,
      instructions: request.systemPrompt,
    },
    request.userPrompt,
  );
  return extractTextContent(output.content);
}

export function isRetryableLlmError(err: unknown): boolean {
  if (!err || typeof err !== "object") {
    return false;
  }
  const status =
    ("status" in err && typeof err.status === "number" ? err.status : undefined) ??
    ("statusCode" in err && typeof err.statusCode === "number" ? err.statusCode : undefined);

  if (status === 429 || (status !== undefined && status >= 500 && status <= 599)) {
    return true;
  }

  const msg = err instanceof Error ? err.message : String(err);
  return /\b(429|rate[_ -]?limit|too many requests|50[0234]|529|temporarily unavailable|timeout|ECONNRESET|ETIMEDOUT)\b/i.test(
    msg,
  );
}

function sanitizeJsonControlChars(jsonStr: string): string {
  let out = "";
  let inString = false;
  let escaped = false;
  for (let i = 0; i < jsonStr.length; i += 1) {
    const ch = jsonStr[i]!;
    if (inString) {
      if (escaped) {
        out += ch;
        escaped = false;
      } else if (ch === "\\") {
        out += ch;
        escaped = true;
      } else if (ch === '"') {
        out += ch;
        inString = false;
      } else if (ch === "\n") {
        out += "\\n";
      } else if (ch === "\r") {
        out += "\\r";
      } else if (ch === "\t") {
        out += "\\t";
      } else {
        out += ch;
      }
    } else {
      if (ch === '"') {
        inString = true;
      }
      out += ch;
    }
  }
  return out;
}

export function extractJsonPayload(raw: string): string {
  const trimmed = raw.trim();
  const fenceStart = trimmed.indexOf("```");
  if (fenceStart >= 0) {
    const afterStart = trimmed.indexOf("\n", fenceStart + 3);
    const bodyStart = afterStart >= 0 ? afterStart + 1 : fenceStart + 3;
    const fenceEnd = trimmed.indexOf("```", bodyStart);
    if (fenceEnd > bodyStart) {
      return trimmed.slice(bodyStart, fenceEnd).trim();
    }
  }

  const firstBrace = trimmed.indexOf("{");
  const firstBracket = trimmed.indexOf("[");
  let start = -1;
  if (firstBrace >= 0 && firstBracket >= 0) {
    start = Math.min(firstBrace, firstBracket);
  } else {
    start = Math.max(firstBrace, firstBracket);
  }
  if (start < 0) {
    return trimmed;
  }

  const openChar = trimmed[start];
  const closeChar = openChar === "{" ? "}" : "]";
  const end = trimmed.lastIndexOf(closeChar);
  if (end > start) {
    return trimmed.slice(start, end + 1).trim();
  }
  return trimmed.slice(start).trim();
}

export class LlmClient {
  private readonly config: AppConfig;
  private readonly logger?: ShiftLogger;
  private readonly maxRetries: number;
  private readonly baseBackoffMs: number;
  private readonly invokeModel: ModelInvoker;
  private readonly sleep: SleepFn;
  private readonly onCallCountChange?: (callsUsed: number) => void;
  private callsUsed: number;

  constructor(options: LlmClientOptions) {
    this.config = options.config;
    this.logger = options.logger;
    this.callsUsed = options.initialCallsUsed ?? 0;
    this.maxRetries = options.maxRetries ?? 3;
    this.baseBackoffMs = options.baseBackoffMs ?? 1500;
    this.invokeModel = options.invokeModel ?? defaultOmegaInvoker;
    this.sleep = options.sleep ?? defaultSleep;
    this.onCallCountChange = options.onCallCountChange;
  }

  public getCallsUsed(): number {
    return this.callsUsed;
  }

  private consumeCallBudget(): void {
    if (this.callsUsed >= this.config.maxLlmCalls) {
      throw new LlmBudgetExceededError(this.callsUsed, this.config.maxLlmCalls);
    }
    this.callsUsed += 1;
    this.onCallCountChange?.(this.callsUsed);
  }

  private async invokeSingleModel(
    model: string,
    agentName: string,
    systemPrompt: string,
    userPrompt: string,
    module?: string,
  ): Promise<string> {
    let lastError: unknown;

    for (let attempt = 0; attempt <= this.maxRetries; attempt += 1) {
      this.consumeCallBudget();
      try {
        return await this.invokeModel({
          model,
          agentName,
          systemPrompt,
          userPrompt,
        });
      } catch (err) {
        lastError = err;
        if (err instanceof LlmBudgetExceededError) {
          throw err;
        }
        const retryable = isRetryableLlmError(err);
        if (!retryable || attempt === this.maxRetries) {
          throw err;
        }
        const jitter = Math.floor(Math.random() * Math.max(1, Math.floor(this.baseBackoffMs * 0.25)));
        const delayMs = this.baseBackoffMs * 2 ** attempt + jitter;
        const errMsg = err instanceof Error ? err.message : String(err);
        this.logger?.log(
          "system",
          "rate_limit.backoff",
          `Model ${model} transient error (${errMsg}); backing off ${delayMs}ms (attempt ${attempt + 1}/${this.maxRetries})`,
          { ...(module ? { module } : {}), meta: { model, delayMs, attempt: attempt + 1 } },
        );
        await this.sleep(delayMs);
      }
    }

    throw lastError;
  }

  public async completeText(request: CompleteJsonRequest): Promise<{ text: string; modelUsed: string }> {
    const primary = this.config.primaryModel;
    const fallback = this.config.fallbackModel.trim();

    try {
      const text = await this.invokeSingleModel(
        primary,
        request.agentName,
        request.systemPrompt,
        request.userPrompt,
        request.module,
      );
      return { text, modelUsed: primary };
    } catch (primaryErr) {
      if (primaryErr instanceof LlmBudgetExceededError || !fallback || fallback === primary) {
        throw primaryErr;
      }
      const errMsg = primaryErr instanceof Error ? primaryErr.message : String(primaryErr);
      this.logger?.log(
        "system",
        "llm.failover",
        `Primary model ${primary} failed (${errMsg}); failing over to ${fallback}`,
        { ...(request.module ? { module: request.module } : {}), meta: { primary, fallback } },
      );
      const text = await this.invokeSingleModel(
        fallback,
        request.agentName,
        request.systemPrompt,
        request.userPrompt,
        request.module,
      );
      return { text, modelUsed: fallback };
    }
  }

  public async completeJson<T>(
    request: CompleteJsonRequest,
    schema: z.ZodType<T, z.ZodTypeDef, unknown>,
  ): Promise<CompleteJsonResult<T>> {
    const first = await this.completeText(request);
    const firstAttempt = this.tryParseSchema(first.text, schema);
    if (firstAttempt.ok) {
      return {
        data: firstAttempt.data,
        modelUsed: first.modelUsed,
        repaired: false,
        callsUsed: this.callsUsed,
      };
    }

    // 1 repair attempt for malformed JSON / schema validation failure
    this.logger?.log(
      "system",
      "llm.json_repair",
      `Invalid JSON from ${first.modelUsed} (${firstAttempt.error}); attempting 1 repair call`,
      { ...(request.module ? { module: request.module } : {}) },
    );

    const repairPrompt = [
      `Your previous response did not match the required JSON schema.`,
      `Validation error: ${firstAttempt.error}`,
      ``,
      `Previous invalid response:`,
      first.text.slice(0, 4000),
      ``,
      `Return ONLY valid JSON matching the exact schema. Do not include markdown fences or commentary.`,
    ].join("\n");

    const repaired = await this.completeText({
      ...request,
      userPrompt: repairPrompt,
    });
    const secondAttempt = this.tryParseSchema(repaired.text, schema);
    if (secondAttempt.ok) {
      return {
        data: secondAttempt.data,
        modelUsed: repaired.modelUsed,
        repaired: true,
        callsUsed: this.callsUsed,
      };
    }

    throw new Error(
      `LLM JSON validation failed after repair attempt (${secondAttempt.error})`,
    );
  }

  private tryParseSchema<T>(
    raw: string,
    schema: z.ZodType<T, z.ZodTypeDef, unknown>,
  ): { ok: true; data: T } | { ok: false; error: string } {
    try {
      const jsonStr = extractJsonPayload(raw);
      let parsed: unknown;
      try {
        parsed = JSON.parse(jsonStr);
      } catch {
        parsed = JSON.parse(sanitizeJsonControlChars(jsonStr));
      }
      const validated = schema.safeParse(parsed);
      if (!validated.success) {
        const msg = validated.error.issues
          .slice(0, 4)
          .map((i) => `${i.path.join(".") || "(root)"}: ${i.message}`)
          .join("; ");
        return { ok: false, error: msg };
      }
      return { ok: true, data: validated.data };
    } catch (err) {
      return {
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }
}
