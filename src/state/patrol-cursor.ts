import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { z } from "zod";

const CursorEntrySchema = z.object({
  lastCommitSha: z.string().min(1),
  updatedAt: z.string().min(1),
  runId: z.string().min(1),
});

const CursorFileSchema = z.record(z.string(), CursorEntrySchema);

export type PatrolCursorEntry = z.infer<typeof CursorEntrySchema>;

/**
 * Persists only the last audited git commit SHA per target repository so
 * consecutive `nightbreach patrol` runs diff against yesterday's HEAD
 * without storing full file-hash caches.
 */
export class PatrolCursorStore {
  public readonly filePath: string;

  constructor(stateDir: string, fileName: string = "patrol-cursor.json") {
    this.filePath = join(stateDir, fileName);
  }

  private loadAll(): Record<string, PatrolCursorEntry> {
    if (!existsSync(this.filePath)) {
      return {};
    }
    try {
      const raw = readFileSync(this.filePath, "utf-8");
      return CursorFileSchema.parse(JSON.parse(raw));
    } catch {
      return {};
    }
  }

  public get(targetRepoPath: string): PatrolCursorEntry | null {
    const key = resolve(targetRepoPath);
    const all = this.loadAll();
    return all[key] ?? null;
  }

  public set(targetRepoPath: string, lastCommitSha: string, runId: string): PatrolCursorEntry {
    const key = resolve(targetRepoPath);
    const all = this.loadAll();
    const entry: PatrolCursorEntry = {
      lastCommitSha,
      updatedAt: new Date().toISOString(),
      runId,
    };
    all[key] = entry;

    mkdirSync(dirname(this.filePath), { recursive: true });
    const tmpPath = `${this.filePath}.${process.pid}.${Date.now()}.tmp`;
    writeFileSync(tmpPath, `${JSON.stringify(all, null, 2)}\n`, "utf-8");
    renameSync(tmpPath, this.filePath);
    return entry;
  }
}
