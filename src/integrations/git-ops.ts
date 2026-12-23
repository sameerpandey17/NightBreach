import { execFileSync } from "node:child_process";
import type { TestCommand } from "./language-adapters.js";

const PROTECTED_BRANCHES = new Set(["main", "master"]);

export interface GitCommandResult {
  ok: boolean;
  stdout: string;
  stderr: string;
}

export interface PatchIntegrityCheck {
  readonly ok: boolean;
  readonly filesChanged: number;
  readonly linesChanged: number;
  readonly deletedTestFiles: readonly string[];
  readonly reason?: string;
}

export class GitOps {
  public readonly repoPath: string;

  constructor(repoPath: string) {
    this.repoPath = repoPath;
  }

  private run(command: string, args: readonly string[], timeoutMs: number = 60_000): GitCommandResult {
    try {
      const stdout = execFileSync(command, [...args], {
        cwd: this.repoPath,
        encoding: "utf-8",
        timeout: timeoutMs,
        stdio: ["ignore", "pipe", "pipe"],
      });
      return { ok: true, stdout: stdout.trim(), stderr: "" };
    } catch (err) {
      const e = err as { stdout?: string; stderr?: string; message?: string };
      return {
        ok: false,
        stdout: (e.stdout ?? "").toString().trim(),
        stderr: (e.stderr ?? e.message ?? "").toString().trim(),
      };
    }
  }

  public isGitRepo(): boolean {
    return this.run("git", ["rev-parse", "--is-inside-work-tree"]).ok;
  }

  public currentBranch(): string {
    const res = this.run("git", ["rev-parse", "--abbrev-ref", "HEAD"]);
    return res.ok ? res.stdout : "unknown";
  }

  public isClean(): boolean {
    const res = this.run("git", ["status", "--porcelain"]);
    return res.ok && res.stdout === "";
  }

  public createFixBranch(branchName: string, baseBranch: string): GitCommandResult {
    if (PROTECTED_BRANCHES.has(branchName.toLowerCase()) || !branchName.startsWith("nightshift/fix-")) {
      return { ok: false, stdout: "", stderr: `Refusing to create non-fix branch: ${branchName}` };
    }
    this.run("git", ["checkout", baseBranch]);
    return this.run("git", ["checkout", "-B", branchName]);
  }

  public hasChanges(): boolean {
    const res = this.run("git", ["status", "--porcelain"]);
    return res.ok && res.stdout.length > 0;
  }

  public checkPatchIntegrity(
    maxFiles: number = 8,
    maxLines: number = 300,
  ): PatchIntegrityCheck {
    const status = this.run("git", ["status", "--porcelain"]);
    const statusLines = status.stdout ? status.stdout.split(/\r?\n/).filter(Boolean) : [];
    const deletedTestFiles: string[] = [];

    for (const line of statusLines) {
      const code = line.slice(0, 2);
      const file = line.slice(3).trim();
      const isDeleted = code.includes("D");
      const lowerFile = file.toLowerCase();
      const isTest =
        /(?:^|\/)(?:tests?|__tests__)\//.test(lowerFile) ||
        lowerFile.includes(".test.") ||
        lowerFile.includes(".spec.") ||
        /(?:^|\/)test_[^/]+\.py$/.test(lowerFile);
      if (isDeleted && isTest) {
        deletedTestFiles.push(file);
      }
    }

    const numstat = this.run("git", ["diff", "--numstat"]);
    let linesChanged = 0;
    if (numstat.ok && numstat.stdout) {
      for (const row of numstat.stdout.split(/\r?\n/)) {
        const parts = row.split(/\s+/);
        const added = Number.parseInt(parts[0] ?? "0", 10);
        const removed = Number.parseInt(parts[1] ?? "0", 10);
        if (Number.isFinite(added)) linesChanged += added;
        if (Number.isFinite(removed)) linesChanged += removed;
      }
    }

    const filesChanged = statusLines.length;
    if (deletedTestFiles.length > 0) {
      return {
        ok: false,
        filesChanged,
        linesChanged,
        deletedTestFiles,
        reason: `Patch integrity violation: deleted existing test file(s): ${deletedTestFiles.join(", ")}`,
      };
    }
    if (filesChanged > maxFiles) {
      return {
        ok: false,
        filesChanged,
        linesChanged,
        deletedTestFiles,
        reason: `Patch integrity violation: modified ${filesChanged} files (max ${maxFiles} allowed for scoped auto-fix)`,
      };
    }
    if (linesChanged > maxLines) {
      return {
        ok: false,
        filesChanged,
        linesChanged,
        deletedTestFiles,
        reason: `Patch integrity violation: changed ${linesChanged} lines (max ${maxLines} allowed for scoped auto-fix)`,
      };
    }

    return { ok: true, filesChanged, linesChanged, deletedTestFiles };
  }

  public getUnifiedDiff(maxChars: number = 4000): string {
    const res = this.run("git", ["diff"]);
    if (!res.ok || !res.stdout) {
      return "";
    }
    return res.stdout.length > maxChars
      ? `${res.stdout.slice(0, maxChars)}\n... (diff truncated)`
      : res.stdout;
  }

  public commitAll(message: string): GitCommandResult {
    const current = this.currentBranch();
    if (PROTECTED_BRANCHES.has(current.toLowerCase()) || !current.startsWith("nightshift/fix-")) {
      return {
        ok: false,
        stdout: "",
        stderr: `Safety guardrail: refusing to commit on protected/non-fix branch "${current}"`,
      };
    }
    const add = this.run("git", ["add", "-A"]);
    if (!add.ok) return add;
    return this.run("git", [
      "-c",
      "user.name=NightBreach Bot",
      "-c",
      "user.email=nightbreach-bot@users.noreply.github.com",
      "commit",
      "-m",
      message,
    ]);
  }

  public discardAndReturn(baseBranch: string, branchToDelete?: string): void {
    this.run("git", ["reset", "--hard"]);
    this.run("git", ["clean", "-fd"]);
    this.run("git", ["checkout", baseBranch]);
    if (
      branchToDelete &&
      branchToDelete !== baseBranch &&
      !PROTECTED_BRANCHES.has(branchToDelete.toLowerCase()) &&
      branchToDelete.startsWith("nightshift/fix-")
    ) {
      this.run("git", ["branch", "-D", branchToDelete]);
    }
  }

  public runTests(testCommand?: TestCommand): GitCommandResult {
    if (testCommand) {
      return this.run(testCommand.bin, testCommand.args, 120_000);
    }
    return this.runPytest();
  }

  public runPytest(): GitCommandResult {
    return this.run("python", ["-m", "pytest", "-q"], 120_000);
  }

  public getRemoteOriginUrl(): string | null {
    const res = this.run("git", ["remote", "get-url", "origin"]);
    return res.ok && res.stdout ? res.stdout : null;
  }

  public getHeadSha(): string | null {
    const res = this.run("git", ["rev-parse", "HEAD"]);
    return res.ok && res.stdout ? res.stdout : null;
  }

  public commitExists(sha: string): boolean {
    if (!sha.trim()) return false;
    return this.run("git", ["cat-file", "-e", `${sha}^{commit}`]).ok;
  }

  public getChangedFilesBetween(baseSha: string, headRef: string = "HEAD"): string[] {
    const res = this.run("git", ["diff", "--name-only", "--diff-filter=ACMR", `${baseSha}..${headRef}`]);
    if (!res.ok || !res.stdout) return [];
    const changed = new Set<string>();
    for (const line of res.stdout.split(/\r?\n/)) {
      const clean = line.trim().replace(/\\/g, "/");
      if (clean) changed.add(clean);
    }
    return [...changed].sort((a, b) => a.localeCompare(b));
  }

  public pushFixBranch(branchName: string): GitCommandResult {
    if (PROTECTED_BRANCHES.has(branchName.toLowerCase()) || !branchName.startsWith("nightshift/fix-")) {
      return {
        ok: false,
        stdout: "",
        stderr: `Safety guardrail: refusing to push protected/non-fix branch "${branchName}"`,
      };
    }
    return this.run("git", ["push", "-u", "origin", branchName], 60_000);
  }

  /**
   * Returns POSIX relative paths of files changed since `baseRef` (plus any
   * uncommitted local edits) so developers and PR CI can audit ONLY changed code.
   */
  public getChangedFiles(baseRef: string = "main"): string[] {
    const changed = new Set<string>();

    const diffRes = this.run("git", ["diff", "--name-only", "--diff-filter=ACMR", `${baseRef}...HEAD`]);
    if (diffRes.ok && diffRes.stdout) {
      for (const line of diffRes.stdout.split(/\r?\n/)) {
        const clean = line.trim().replace(/\\/g, "/");
        if (clean) changed.add(clean);
      }
    }

    const statusRes = this.run("git", ["status", "--porcelain"]);
    if (statusRes.ok && statusRes.stdout) {
      for (const line of statusRes.stdout.split(/\r?\n/)) {
        if (line.length < 4) continue;
        const code = line.slice(0, 2);
        if (code.includes("D")) continue;
        const rawPath = line.slice(3).trim();
        const arrowIdx = rawPath.indexOf(" -> ");
        const clean = (arrowIdx >= 0 ? rawPath.slice(arrowIdx + 4) : rawPath).replace(/\\/g, "/");
        if (clean) changed.add(clean);
      }
    }

    return [...changed].sort((a, b) => a.localeCompare(b));
  }

  /**
   * Returns unified git diff hunks for a specific file relative to `baseRef`
   * (plus uncommitted local changes) so PR audits can spot security regressions.
   */
  public getFileDiff(baseRef: string, relativePath: string, maxChars: number = 3000): string {
    const committed = this.run("git", ["diff", "-U3", `${baseRef}...HEAD`, "--", relativePath]);
    const local = this.run("git", ["diff", "-U3", "--", relativePath]);
    const combined = [committed.ok ? committed.stdout : "", local.ok ? local.stdout : ""]
      .filter(Boolean)
      .join("\n")
      .trim();
    if (!combined) return "";
    return combined.length > maxChars ? `${combined.slice(0, maxChars)}\n... (diff truncated)` : combined;
  }
}
