import type {
  FindingsResponse,
  GitHubAuthSummary,
  GitHubPullSummary,
  GitHubReposResponse,
  GitHubReviewEvent,
  ManualReviewJob,
  OverviewResponse,
  ProjectInvariantItem,
  PublishReviewResponse,
  RebuttalSubmissionResponse,
  RunDetailResponse,
  RunsListResponse,
  ServerSettingsSnapshot,
  SystemStatusResponse,
} from "../types/dashboard";

export class ApiClientError extends Error {
  readonly status: number;
  readonly errorCode: string | null;

  constructor(message: string, status = 0, errorCode: string | null = null) {
    super(message);
    this.status = status;
    this.errorCode = errorCode;
  }
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const method = (init?.method ?? "GET").toUpperCase();
  const isMutation =
    method === "POST" || method === "PUT" || method === "PATCH" || method === "DELETE";
  let response: Response;
  try {
    response = await fetch(url, {
      ...init,
      credentials: "same-origin",
      cache: "no-store",
      headers: {
        Accept: "application/json",
        ...(isMutation ? { "X-ReflexiGuard-UI": "1" } : {}),
        ...(init?.headers ?? {}),
      },
    });
  } catch {
    throw new ApiClientError(
      "Cannot reach the ReflexiGuard backend service. Check that the server is running.",
      0,
      "BACKEND_UNREACHABLE",
    );
  }

  let data: unknown = null;
  try {
    data = await response.json();
  } catch {
    data = null;
  }

  if (!response.ok) {
    const obj = typeof data === "object" && data !== null ? (data as Record<string, unknown>) : null;
    const detail =
      obj && typeof obj.detail === "string"
        ? obj.detail
        : `Request failed with status ${response.status}.`;
    const errorCode = obj && typeof obj.error_code === "string" ? obj.error_code : null;
    throw new ApiClientError(detail, response.status, errorCode);
  }

  return data as T;
}

export const dashboardApi = {
  getOverview(): Promise<OverviewResponse> {
    return requestJson<OverviewResponse>("/api/dashboard/overview");
  },

  getRuns(params?: { status?: string; q?: string; limit?: number }): Promise<RunsListResponse> {
    const sp = new URLSearchParams();
    if (params?.status) sp.set("status", params.status);
    if (params?.q) sp.set("q", params.q);
    if (params?.limit) sp.set("limit", String(params.limit));
    const qs = sp.toString();
    return requestJson<RunsListResponse>(`/api/dashboard/runs${qs ? `?${qs}` : ""}`);
  },

  getRunDetail(runId: string): Promise<RunDetailResponse> {
    return requestJson<RunDetailResponse>(
      `/api/dashboard/runs/${encodeURIComponent(runId)}`,
    );
  },

  getFindings(params?: {
    severity?: string;
    category?: string;
    domain?: string;
    q?: string;
  }): Promise<FindingsResponse> {
    const sp = new URLSearchParams();
    if (params?.severity) sp.set("severity", params.severity);
    if (params?.category) sp.set("category", params.category);
    if (params?.domain) sp.set("domain", params.domain);
    if (params?.q) sp.set("q", params.q);
    const qs = sp.toString();
    return requestJson<FindingsResponse>(`/api/dashboard/findings${qs ? `?${qs}` : ""}`);
  },

  getStatus(): Promise<SystemStatusResponse> {
    return requestJson<SystemStatusResponse>("/api/dashboard/status");
  },

  getSettings(): Promise<ServerSettingsSnapshot> {
    return requestJson<ServerSettingsSnapshot>("/api/dashboard/settings");
  },

  submitReview(body: {
    repo: string;
    pr_number: number;
    depth: string;
  }): Promise<ManualReviewJob> {
    return requestJson<ManualReviewJob>("/api/dashboard/reviews", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
  },

  getJobStatus(jobId: string): Promise<ManualReviewJob> {
    return requestJson<ManualReviewJob>(
      `/api/dashboard/reviews/jobs/${encodeURIComponent(jobId)}`,
    );
  },

  setGitHubToken(token: string): Promise<GitHubAuthSummary> {
    return requestJson<GitHubAuthSummary>("/api/dashboard/github/token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token }),
    });
  },

  clearGitHubToken(): Promise<GitHubAuthSummary> {
    return requestJson<GitHubAuthSummary>("/api/dashboard/github/token", {
      method: "DELETE",
    });
  },

  listGitHubRepos(): Promise<GitHubReposResponse> {
    return requestJson<GitHubReposResponse>("/api/dashboard/github/repos");
  },

  listGitHubRepoPulls(owner: string, repo: string): Promise<{ items: GitHubPullSummary[] }> {
    return requestJson<{ items: GitHubPullSummary[] }>(
      `/api/dashboard/github/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/pulls`,
    );
  },

  publishReviewToGitHub(
    runId: string,
    body: { event: GitHubReviewEvent; dry_run?: boolean },
  ): Promise<PublishReviewResponse> {
    return requestJson<PublishReviewResponse>(
      `/api/dashboard/reviews/${encodeURIComponent(runId)}/publish`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          event: body.event,
          dry_run: Boolean(body.dry_run),
        }),
      },
    );
  },

  listInvariants(params?: {
    repo?: string;
    status?: string;
  }): Promise<{
    items: ProjectInvariantItem[];
    suppressions?: unknown[];
    audit_log?: unknown[];
  }> {
    const qs = new URLSearchParams();
    if (params?.repo) qs.set("repo", params.repo);
    if (params?.status) qs.set("status", params.status);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return requestJson<{
      items: ProjectInvariantItem[];
      suppressions?: unknown[];
      audit_log?: unknown[];
    }>(`/api/dashboard/invariants${suffix}`);
  },

  submitRebuttal(body: {
    run_id: string;
    finding_fingerprint: string;
    rebuttal_text: string;
    author?: string;
  }): Promise<RebuttalSubmissionResponse> {
    return requestJson<RebuttalSubmissionResponse>("/api/dashboard/rebuttals", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
  },

  approveInvariant(
    invariantId: string,
    body?: { reviewer?: string; expires_in_days?: number },
  ): Promise<{ invariant: ProjectInvariantItem }> {
    return requestJson<{ invariant: ProjectInvariantItem }>(
      `/api/dashboard/invariants/${encodeURIComponent(invariantId)}/approve`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body ?? { reviewer: "dashboard-developer" }),
      },
    );
  },

  rejectInvariant(
    invariantId: string,
    body?: { reviewer?: string },
  ): Promise<{ invariant: ProjectInvariantItem }> {
    return requestJson<{ invariant: ProjectInvariantItem }>(
      `/api/dashboard/invariants/${encodeURIComponent(invariantId)}/reject`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body ?? { reviewer: "dashboard-developer" }),
      },
    );
  },
};
