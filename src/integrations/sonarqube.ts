import type { AppConfig } from "../config.js";
import type { Severity } from "../state/checkpoint.js";
import type { ShiftLogger } from "../state/logger.js";

export type SonarFetchLike = (
  input: string | URL | Request,
  init?: RequestInit,
) => Promise<Response>;

export interface SonarIssue {
  readonly key: string;
  readonly rule: string;
  readonly file: string;
  readonly line: number;
  readonly message: string;
  readonly severity: Severity;
  readonly kind: "issue" | "hotspot";
}

export type SonarQualityGateStatus = "PASSED" | "FAILED" | "UNKNOWN" | "SKIPPED";

export interface SonarSnapshot {
  readonly configured: boolean;
  readonly issues: readonly SonarIssue[];
  readonly qualityGate: SonarQualityGateStatus;
  readonly warning?: string;
}

function mapSonarSeverity(raw?: string): Severity {
  const upper = (raw ?? "").toUpperCase();
  if (upper === "BLOCKER" || upper === "CRITICAL") return "Critical";
  if (upper === "MAJOR" || upper === "HIGH") return "High";
  if (upper === "MINOR" || upper === "MEDIUM") return "Medium";
  return "Low";
}

function extractRelativeComponentPath(component?: string): string {
  if (!component) {
    return "unknown";
  }
  const colonIdx = component.indexOf(":");
  return (colonIdx >= 0 ? component.slice(colonIdx + 1) : component).replace(/\\/g, "/");
}

export class SonarQubeClient {
  private readonly hostUrl: string;
  private readonly token: string;
  private readonly projectKey: string;
  private readonly logger?: ShiftLogger;
  private readonly fetchImpl: SonarFetchLike;

  constructor(
    config: Pick<AppConfig, "sonarHostUrl" | "sonarToken" | "sonarProjectKey">,
    options?: { logger?: ShiftLogger; fetchImpl?: SonarFetchLike },
  ) {
    let normalizedHost = config.sonarHostUrl.trim();
    while (normalizedHost.endsWith("/")) {
      normalizedHost = normalizedHost.slice(0, -1);
    }
    this.hostUrl = normalizedHost;
    this.token = config.sonarToken.trim();
    this.projectKey = config.sonarProjectKey.trim();
    this.logger = options?.logger;
    this.fetchImpl = options?.fetchImpl ?? fetch;
  }

  public isConfigured(): boolean {
    return this.token.length > 0 && this.projectKey.length > 0;
  }

  private async getJson<T>(pathWithQuery: string): Promise<T> {
    const url = `${this.hostUrl}${pathWithQuery}`;
    const response = await this.fetchImpl(url, {
      headers: {
        Authorization: `Bearer ${this.token}`,
        Accept: "application/json",
      },
      signal: AbortSignal.timeout(15_000),
    });
    if (!response.ok) {
      throw new Error(`SonarQube API ${pathWithQuery} failed with HTTP ${response.status}`);
    }
    return (await response.json()) as T;
  }

  public async fetchQualityGateStatus(): Promise<SonarQualityGateStatus> {
    if (!this.isConfigured()) {
      return "SKIPPED";
    }
    try {
      const data = await this.getJson<{ projectStatus?: { status?: string } }>(
        `/api/qualitygates/project_status?projectKey=${encodeURIComponent(this.projectKey)}`,
      );
      const status = data.projectStatus?.status?.toUpperCase();
      if (status === "OK") return "PASSED";
      if (status === "ERROR") return "FAILED";
      return "UNKNOWN";
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.logger?.log("sonarqube", "sonarqube.warning", `Quality gate lookup failed: ${msg}`);
      return "UNKNOWN";
    }
  }

  public async fetchSnapshot(): Promise<SonarSnapshot> {
    if (!this.isConfigured()) {
      const warning =
        "SONAR_TOKEN or SONAR_PROJECT_KEY unset; running in local-only mode without SonarQube Cloud.";
      this.logger?.log("sonarqube", "sonarqube.skipped", warning);
      return {
        configured: false,
        issues: [],
        qualityGate: "SKIPPED",
        warning,
      };
    }

    const issues: SonarIssue[] = [];
    let warning: string | undefined;

    try {
      const issueResp = await this.getJson<{
        issues?: Array<{
          key?: string;
          rule?: string;
          component?: string;
          line?: number;
          message?: string;
          severity?: string;
        }>;
      }>(
        `/api/issues/search?componentKeys=${encodeURIComponent(this.projectKey)}&resolved=false&ps=100`,
      );

      for (const item of issueResp.issues ?? []) {
        if (!item.key) continue;
        issues.push({
          key: item.key,
          rule: item.rule ?? "sonarqube:issue",
          file: extractRelativeComponentPath(item.component),
          line: Math.max(1, item.line ?? 1),
          message: item.message ?? "SonarQube issue",
          severity: mapSonarSeverity(item.severity),
          kind: "issue",
        });
      }
    } catch (err) {
      warning = err instanceof Error ? err.message : String(err);
      this.logger?.log("sonarqube", "sonarqube.warning", `Failed to fetch issues: ${warning}`);
    }

    try {
      const hotspotResp = await this.getJson<{
        hotspots?: Array<{
          key?: string;
          ruleKey?: string;
          component?: string;
          line?: number;
          message?: string;
          vulnerabilityProbability?: string;
        }>;
      }>(
        `/api/hotspots/search?projectKey=${encodeURIComponent(this.projectKey)}&status=TO_REVIEW&ps=100`,
      );

      for (const hs of hotspotResp.hotspots ?? []) {
        if (!hs.key) continue;
        issues.push({
          key: hs.key,
          rule: hs.ruleKey ?? "sonarqube:hotspot",
          file: extractRelativeComponentPath(hs.component),
          line: Math.max(1, hs.line ?? 1),
          message: hs.message ?? "SonarQube security hotspot",
          severity: mapSonarSeverity(hs.vulnerabilityProbability),
          kind: "hotspot",
        });
      }
    } catch (err) {
      const hsMsg = err instanceof Error ? err.message : String(err);
      warning = warning ? `${warning}; ${hsMsg}` : hsMsg;
      this.logger?.log("sonarqube", "sonarqube.warning", `Failed to fetch hotspots: ${hsMsg}`);
    }

    const qualityGate = await this.fetchQualityGateStatus();
    this.logger?.log(
      "sonarqube",
      "sonarqube.fetched",
      `Loaded ${issues.length} open issue(s)/hotspot(s); Quality Gate: ${qualityGate}`,
      { meta: { issueCount: issues.length, qualityGate } },
    );

    return {
      configured: true,
      issues,
      qualityGate,
      ...(warning ? { warning } : {}),
    };
  }
}
