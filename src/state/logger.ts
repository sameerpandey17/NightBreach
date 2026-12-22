import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";

export type LogAgent =
  | "system"
  | "orchestrator"
  | "auth-auditor"
  | "input-auditor"
  | "config-auditor"
  | "remediator"
  | "tirion"
  | "sonarqube"
  | "reporter";

export interface LogEntry {
  timestamp: string;
  runId: string;
  agent: LogAgent;
  event: string;
  module?: string;
  detail: string;
  meta?: Record<string, string | number | boolean | null>;
}

export class ShiftLogger {
  public readonly logPath: string;
  private readonly runId: string;

  constructor(runsDir: string, runId: string, fileName: string = "night-shift.log") {
    this.logPath = join(runsDir, fileName);
    this.runId = runId;
    mkdirSync(dirname(this.logPath), { recursive: true });
  }

  public log(
    agent: LogAgent,
    event: string,
    detail: string,
    options?: { module?: string; meta?: Record<string, string | number | boolean | null> },
  ): LogEntry {
    const entry: LogEntry = {
      timestamp: new Date().toISOString(),
      runId: this.runId,
      agent,
      event,
      detail,
      ...(options?.module ? { module: options.module } : {}),
      ...(options?.meta ? { meta: options.meta } : {}),
    };
    mkdirSync(dirname(this.logPath), { recursive: true });
    appendFileSync(this.logPath, `${JSON.stringify(entry)}\n`, "utf-8");

    const clock = entry.timestamp.slice(11, 19);
    const modTag = entry.module ? ` [${entry.module}]` : "";
    console.log(`${clock}  ${entry.agent.padEnd(14)} ${entry.event}${modTag} — ${entry.detail}`);
    return entry;
  }

  public readAll(): LogEntry[] {
    if (!existsSync(this.logPath)) {
      return [];
    }
    const content = readFileSync(this.logPath, "utf-8").trim();
    if (!content) {
      return [];
    }
    const entries: LogEntry[] = [];
    for (const line of content.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed) {
        continue;
      }
      try {
        entries.push(JSON.parse(trimmed) as LogEntry);
      } catch {
        // Ignore malformed trailing line if a process was killed mid-write
      }
    }
    return entries;
  }
}
