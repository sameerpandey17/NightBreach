import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { tmpdir } from "node:os";
import { z } from "zod";
import { loadConfig } from "../src/config.js";
import {
  LlmBudgetExceededError,
  LlmClient,
  extractJsonPayload,
} from "../src/llm/client.js";

const SampleSchema = z.object({
  ok: z.boolean(),
  count: z.number().int(),
});

describe("LlmClient", () => {
  it("extracts JSON from markdown code fences cleanly", () => {
    const raw = 'Here you go:\n```json\n{"ok": true, "count": 2}\n```';
    assert.equal(extractJsonPayload(raw), '{"ok": true, "count": 2}');
  });

  it("sanitizes raw unescaped newlines inside JSON strings from smaller local models", async () => {
    const config = { ...loadConfig({}, tmpdir()), maxLlmCalls: 5 };
    const TextSchema = z.object({ note: z.string() });
    const client = new LlmClient({
      config,
      invokeModel: async () => '{"note": "line one\nline two"}',
    });

    const res = await client.completeJson(
      { agentName: "config-auditor", systemPrompt: "s", userPrompt: "u" },
      TextSchema,
    );
    assert.equal(res.repaired, false);
    assert.equal(res.data.note, "line one\nline two");
  });

  it("retries with exponential backoff on HTTP 429 and succeeds", async () => {
    const config = { ...loadConfig({}, tmpdir()), maxLlmCalls: 10 };
    const delays: number[] = [];
    let attempts = 0;

    const client = new LlmClient({
      config,
      baseBackoffMs: 10,
      sleep: async (ms) => {
        delays.push(ms);
      },
      invokeModel: async () => {
        attempts += 1;
        if (attempts < 3) {
          const err = new Error("HTTP 429 Too Many Requests");
          throw err;
        }
        return JSON.stringify({ ok: true, count: 3 });
      },
    });

    const res = await client.completeJson(
      { agentName: "auth-auditor", systemPrompt: "sys", userPrompt: "usr" },
      SampleSchema,
    );

    assert.deepEqual(res.data, { ok: true, count: 3 });
    assert.equal(attempts, 3);
    assert.equal(delays.length, 2);
    assert.ok((delays[1] ?? 0) >= (delays[0] ?? 0));
  });

  it("fails over to FALLBACK_MODEL when PRIMARY_MODEL exhausts retries", async () => {
    const config = {
      ...loadConfig({}, tmpdir()),
      primaryModel: "google:gemini-2.5-flash",
      fallbackModel: "groq:llama-3.3-70b-versatile",
      maxLlmCalls: 10,
    };

    const modelsCalled: string[] = [];
    const client = new LlmClient({
      config,
      maxRetries: 1,
      baseBackoffMs: 5,
      sleep: async () => {},
      invokeModel: async ({ model }) => {
        modelsCalled.push(model);
        if (model === config.primaryModel) {
          throw new Error("HTTP 503 Service Unavailable");
        }
        return JSON.stringify({ ok: true, count: 7 });
      },
    });

    const res = await client.completeJson(
      { agentName: "input-auditor", systemPrompt: "sys", userPrompt: "usr" },
      SampleSchema,
    );

    assert.equal(res.modelUsed, "groq:llama-3.3-70b-versatile");
    assert.deepEqual(res.data, { ok: true, count: 7 });
    assert.ok(modelsCalled.includes("google:gemini-2.5-flash"));
    assert.ok(modelsCalled.includes("groq:llama-3.3-70b-versatile"));
  });

  it("performs 1 JSON repair retry on malformed output", async () => {
    const config = { ...loadConfig({}, tmpdir()), maxLlmCalls: 10 };
    let call = 0;

    const client = new LlmClient({
      config,
      invokeModel: async () => {
        call += 1;
        if (call === 1) {
          return "{not valid json";
        }
        return JSON.stringify({ ok: true, count: 1 });
      },
    });

    const res = await client.completeJson(
      { agentName: "config-auditor", systemPrompt: "sys", userPrompt: "usr" },
      SampleSchema,
    );

    assert.equal(res.repaired, true);
    assert.equal(call, 2);
    assert.deepEqual(res.data, { ok: true, count: 1 });
  });

  it("enforces hard MAX_LLM_CALLS budget cap", async () => {
    const config = { ...loadConfig({}, tmpdir()), maxLlmCalls: 2 };
    const client = new LlmClient({
      config,
      invokeModel: async () => JSON.stringify({ ok: true, count: 1 }),
    });

    await client.completeJson(
      { agentName: "a", systemPrompt: "s", userPrompt: "u" },
      SampleSchema,
    );
    await client.completeJson(
      { agentName: "a", systemPrompt: "s", userPrompt: "u" },
      SampleSchema,
    );

    await assert.rejects(
      () =>
        client.completeJson(
          { agentName: "a", systemPrompt: "s", userPrompt: "u" },
          SampleSchema,
        ),
      LlmBudgetExceededError,
    );
  });
});
