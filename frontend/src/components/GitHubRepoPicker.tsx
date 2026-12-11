import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  Code2,
  FolderGit2,
  GitBranch,
  GitPullRequest,
  Globe,
  KeyRound,
  Lock,
  RefreshCw,
  Search,
  ShieldCheck,
} from "lucide-react";
import { ApiClientError, dashboardApi } from "../api/client";
import type {
  GitHubAuthSummary,
  GitHubPullSummary,
  GitHubRepoSummary,
} from "../types/dashboard";
import { GitHubConnectCard } from "./GitHubConnectCard";

type BrowserState =
  | "checking"
  | "disconnected"
  | "expired"
  | "loading_repos"
  | "repo_error"
  | "empty_repos"
  | "ready";

type VisibilityFilter = "all" | "public" | "private";

interface GitHubRepoPickerProps {
  repoValue: string;
  prValue: string;
  onRepoChange: (repo: string) => void;
  onPrChange: (pr: string) => void;
  onAuthChanged?: () => void;
  authSyncKey?: number;
  mode?: "picker" | "browser";
  onLaunchReview?: (repo: string, prNumber: number) => void;
}

export function GitHubRepoPicker({
  repoValue,
  prValue,
  onRepoChange,
  onPrChange,
  onAuthChanged,
  authSyncKey = 0,
  mode = "picker",
  onLaunchReview,
}: GitHubRepoPickerProps) {
  const [browserState, setBrowserState] = useState<BrowserState>("checking");
  const [showTokenPanel, setShowTokenPanel] = useState(false);
  const [accountLogin, setAccountLogin] = useState<string | null>(null);
  const [repos, setRepos] = useState<GitHubRepoSummary[]>([]);
  const [reposError, setReposError] = useState<string | null>(null);
  const [permissionNotice, setPermissionNotice] = useState<string | null>(null);

  const [repoSearch, setRepoSearch] = useState("");
  const [visibilityFilter, setVisibilityFilter] = useState<VisibilityFilter>("all");

  const [pulls, setPulls] = useState<GitHubPullSummary[]>([]);
  const [pullsLoading, setPullsLoading] = useState(false);
  const [pullsError, setPullsError] = useState<string | null>(null);
  const [pullsFetchedFor, setPullsFetchedFor] = useState<string | null>(null);
  const pullsRequestSeqRef = useRef(0);

  const isSessionAuthenticated =
    browserState === "loading_repos" ||
    browserState === "repo_error" ||
    browserState === "empty_repos" ||
    browserState === "ready";

  const loadRepos = useCallback(async () => {
    setBrowserState("loading_repos");
    setReposError(null);
    setPermissionNotice(null);
    try {
      const res = await dashboardApi.listGitHubRepos();
      setAccountLogin(res.account_login);
      setRepos(res.repos);
      setPermissionNotice(res.permission_notice ?? null);
      setBrowserState(res.repos.length > 0 ? "ready" : "empty_repos");
    } catch (err) {
      setRepos([]);
      if (err instanceof ApiClientError) {
        if (err.status === 401 || err.errorCode === "SESSION_EXPIRED" || err.errorCode === "INVALID_TOKEN") {
          setAccountLogin(null);
          setReposError(err.message);
          setBrowserState("expired");
          setShowTokenPanel(true);
          return;
        }
        // Keep session connected on 403/404/429/502/504/network failure!
        setReposError(err.message);
      } else {
        setReposError("Could not load repositories due to an unexpected network error.");
      }
      setBrowserState("repo_error");
    }
  }, []);

  const syncAuthAndRepos = useCallback(async () => {
    try {
      const snap = await dashboardApi.getSettings();
      const isSessionActive = Boolean(
        snap.github_session_connected ?? snap.github_token_source === "custom",
      );
      if (isSessionActive) {
        setAccountLogin(snap.github_account_login ?? null);
        setShowTokenPanel(false);
        await loadRepos();
      } else {
        setAccountLogin(null);
        setRepos([]);
        setPulls([]);
        setReposError(null);
        setBrowserState("disconnected");
      }
    } catch {
      setBrowserState((prev) => (prev === "checking" ? "disconnected" : prev));
    }
  }, [loadRepos]);

  useEffect(() => {
    void syncAuthAndRepos();
  }, [syncAuthAndRepos, authSyncKey]);

  const loadPullsForRepo = useCallback(async (fullName: string) => {
    const cleaned = fullName.trim();
    const requestSeq = ++pullsRequestSeqRef.current;
    if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(cleaned)) {
      setPulls([]);
      setPullsError(null);
      setPullsFetchedFor(null);
      setPullsLoading(false);
      return;
    }
    const [owner, repo] = cleaned.split("/", 2);
    setPullsLoading(true);
    setPullsError(null);
    try {
      const res = await dashboardApi.listGitHubRepoPulls(owner, repo);
      if (pullsRequestSeqRef.current !== requestSeq) return;
      setPulls(res.items);
      setPullsFetchedFor(cleaned);
    } catch (err) {
      if (pullsRequestSeqRef.current !== requestSeq) return;
      setPulls([]);
      setPullsFetchedFor(cleaned);
      if (err instanceof ApiClientError) {
        if (err.status === 401 || err.errorCode === "SESSION_EXPIRED" || err.errorCode === "INVALID_TOKEN") {
          setAccountLogin(null);
          setReposError(err.message);
          setBrowserState("expired");
          setShowTokenPanel(true);
          return;
        }
        setPullsError(err.message);
      } else {
        setPullsError("Unable to load open pull requests right now.");
      }
    } finally {
      if (pullsRequestSeqRef.current === requestSeq) {
        setPullsLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    if (!isSessionAuthenticated) {
      pullsRequestSeqRef.current += 1;
      setPulls([]);
      setPullsError(null);
      setPullsFetchedFor(null);
      setPullsLoading(false);
      return;
    }
    const cleaned = repoValue.trim();
    if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(cleaned)) {
      pullsRequestSeqRef.current += 1;
      setPulls([]);
      setPullsError(null);
      setPullsFetchedFor(null);
      setPullsLoading(false);
      return;
    }
    const timerId = window.setTimeout(() => {
      void loadPullsForRepo(cleaned);
    }, 150);
    return () => window.clearTimeout(timerId);
  }, [repoValue, isSessionAuthenticated, loadPullsForRepo]);

  const handleAuthUpdated = (summary: GitHubAuthSummary) => {
    const isSessionActive = Boolean(summary.session_connected ?? summary.source === "custom");
    setAccountLogin(isSessionActive ? summary.account_login : null);
    if (isSessionActive) {
      setShowTokenPanel(false);
      void loadRepos();
    } else {
      setRepos([]);
      setPulls([]);
      setReposError(null);
      setPullsError(null);
      setBrowserState("disconnected");
    }
    onAuthChanged?.();
  };

  const publicCount = useMemo(() => repos.filter((r) => !r.private).length, [repos]);
  const privateCount = useMemo(() => repos.filter((r) => r.private).length, [repos]);

  const filteredRepos = useMemo(() => {
    const q = repoSearch.trim().toLowerCase();
    return repos.filter((r) => {
      if (visibilityFilter === "public" && r.private) return false;
      if (visibilityFilter === "private" && !r.private) return false;
      if (!q) return true;
      return (
        r.full_name.toLowerCase().includes(q) ||
        (r.language ?? "").toLowerCase().includes(q) ||
        (r.description ?? "").toLowerCase().includes(q)
      );
    });
  }, [repos, repoSearch, visibilityFilter]);

  const selectedPrObj = pulls.find((p) => String(p.number) === prValue) ?? null;

  return (
    <div className="space-y-3">
      {/* Connection & Action Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-card-elevated)]/55 px-3.5 py-2.5">
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <FolderGit2 className="h-4 w-4 text-[var(--accent-teal)]" />
          <span className="font-semibold text-[var(--text-main)]">
            {isSessionAuthenticated && accountLogin
              ? `GitHub Account: @${accountLogin}`
              : isSessionAuthenticated
                ? "GitHub Session Connected"
                : browserState === "expired"
                  ? "GitHub Session Expired"
                  : "Browse Account Repositories"}
          </span>

          {isSessionAuthenticated && (
            <span
              style={{
                backgroundColor: "var(--tone-emerald-bg)",
                borderColor: "var(--tone-emerald-border)",
                color: "var(--tone-emerald-text)",
              }}
              className="inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-semibold"
            >
              <ShieldCheck className="h-3 w-3" />
              Connected
            </span>
          )}

          {repos.length > 0 && (
            <span
              style={{
                backgroundColor: "var(--tone-teal-bg)",
                borderColor: "var(--tone-teal-border)",
                color: "var(--tone-teal-text)",
              }}
              className="rounded-full border px-2 py-0.5 text-[11px] font-semibold"
            >
              {repos.length} accessible
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {isSessionAuthenticated && (
            <button
              type="button"
              onClick={() => void loadRepos()}
              disabled={browserState === "loading_repos"}
              className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-card)] px-2.5 py-1 text-[11px] font-semibold text-[var(--text-secondary)] transition hover:border-[var(--border-strong)] hover:text-[var(--text-main)] disabled:opacity-60"
            >
              <RefreshCw
                className={`h-3 w-3 ${browserState === "loading_repos" ? "animate-spin" : ""}`}
              />
              {browserState === "loading_repos" ? "Loading..." : "Refresh Repos"}
            </button>
          )}
          <button
            type="button"
            onClick={() => setShowTokenPanel((v) => !v)}
            style={
              showTokenPanel
                ? {
                    backgroundColor: "var(--tone-violet-bg)",
                    borderColor: "var(--tone-violet-border)",
                    color: "var(--tone-violet-text)",
                  }
                : undefined
            }
            className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-card)] px-2.5 py-1 text-[11px] font-semibold text-[var(--tone-emerald-text)] transition hover:border-[var(--tone-emerald-border)]"
          >
            <KeyRound className="h-3 w-3" />
            {showTokenPanel
              ? "Hide Token Panel"
              : isSessionAuthenticated
                ? "Manage Account"
                : "Enter GitHub Token"}
          </button>
        </div>
      </div>

      {showTokenPanel && (
        <GitHubConnectCard
          compact
          externalSyncKey={authSyncKey}
          onAuthChanged={handleAuthUpdated}
        />
      )}

      {/* Disconnected / Expired States */}
      {browserState === "disconnected" && (
        <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-card-elevated)]/40 px-4 py-3 text-xs text-[var(--text-secondary)]">
          Connect your GitHub Personal Access Token to browse your public and private repositories
          {mode === "picker" ? ", or type any public owner/repository below." : "."}
        </div>
      )}

      {browserState === "expired" && (
        <div
          role="alert"
          style={{
            backgroundColor: "var(--alert-warn-bg)",
            borderColor: "var(--alert-warn-border)",
            color: "var(--alert-warn-text)",
          }}
          className="flex flex-wrap items-center justify-between gap-2 rounded-xl border px-3.5 py-2.5 text-xs"
        >
          <span>{reposError || "Your GitHub session expired. Reconnect to browse repositories."}</span>
        </div>
      )}

      {/* Connected: Loading Skeleton */}
      {browserState === "loading_repos" && (
        <div className="space-y-2" aria-label="Loading repositories">
          <div className="h-12 animate-pulse rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-card-elevated)]/60" />
          <div className="h-12 animate-pulse rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-card-elevated)]/45" />
          <div className="h-12 animate-pulse rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-card-elevated)]/30" />
        </div>
      )}

      {/* Connected: Repository Fetching Failed (Preserves Authenticated Session!) */}
      {browserState === "repo_error" && (
        <div
          role="alert"
          style={{
            backgroundColor: "var(--alert-warn-bg)",
            borderColor: "var(--alert-warn-border)",
            color: "var(--alert-warn-text)",
          }}
          className="flex flex-wrap items-center justify-between gap-3 rounded-xl border px-4 py-3 text-xs"
        >
          <div className="flex items-start gap-2">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
            <div>
              <div className="font-semibold">
                Connected{accountLogin ? ` as @${accountLogin}` : ""}, but repository listing failed
              </div>
              <p className="mt-0.5 opacity-90">{reposError}</p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => void loadRepos()}
            className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-current/30 bg-[var(--bg-card)] px-3 py-1.5 text-[11px] font-semibold text-[var(--text-main)] transition hover:opacity-90"
          >
            <RefreshCw className="h-3 w-3" />
            Retry
          </button>
        </div>
      )}

      {/* Connected: Zero Repositories Returned */}
      {browserState === "empty_repos" && (
        <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-card-elevated)]/45 p-4 text-xs">
          <div className="font-semibold text-[var(--text-main)]">
            Connected{accountLogin ? ` as @${accountLogin}` : ""} — No Accessible Repositories Found
          </div>
          <p className="mt-1 text-[var(--text-secondary)]">
            {permissionNotice ||
              "Your GitHub token authenticated cleanly, but no repositories were returned. For fine-grained PATs, enable repository access with Metadata: Read, Pull requests: Read, and Contents: Read."}
          </p>
        </div>
      )}

      {/* Connected: Interactive Repository & PR Browser */}
      {browserState === "ready" && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
          {/* Repository Browser Pane */}
          <div className="space-y-2.5 lg:col-span-7">
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative flex-1 min-w-[180px]">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]" />
                <input
                  type="text"
                  value={repoSearch}
                  onChange={(e) => setRepoSearch(e.target.value)}
                  placeholder="Search repositories by name, language, or description..."
                  aria-label="Search connected GitHub repositories"
                  className="rg-input w-full py-1.5 pl-8 pr-3 text-xs"
                />
              </div>

              <div className="flex items-center gap-1 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-card)] p-0.5 text-[11px]">
                {(
                  [
                    { id: "all", label: `All (${repos.length})` },
                    { id: "public", label: `Public (${publicCount})` },
                    { id: "private", label: `Private (${privateCount})` },
                  ] as const
                ).map((tab) => {
                  const active = visibilityFilter === tab.id;
                  return (
                    <button
                      key={tab.id}
                      type="button"
                      onClick={() => setVisibilityFilter(tab.id)}
                      style={
                        active
                          ? {
                              backgroundColor: "var(--tone-violet-bg)",
                              borderColor: "var(--tone-violet-border)",
                              color: "var(--tone-violet-text)",
                            }
                          : undefined
                      }
                      className={`rounded-lg border px-2 py-1 font-semibold transition ${
                        active
                          ? ""
                          : "border-transparent text-[var(--text-secondary)] hover:text-[var(--text-main)]"
                      }`}
                    >
                      {tab.label}
                    </button>
                  );
                })}
              </div>
            </div>

            {filteredRepos.length === 0 ? (
              <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-card-elevated)]/35 px-4 py-6 text-center text-xs text-[var(--text-secondary)]">
                No repositories match your current search or visibility filter.
              </div>
            ) : (
              <div
                className="max-h-72 space-y-2 overflow-y-auto pr-1"
                role="listbox"
                aria-label="Accessible GitHub repositories"
              >
                {filteredRepos.map((r) => {
                  const selected = r.full_name === repoValue;
                  const ownerLabel = r.owner || r.full_name.split("/", 1)[0];
                  const nameLabel = r.name || r.full_name.split("/", 2)[1] || r.full_name;
                  return (
                    <button
                      key={r.full_name}
                      type="button"
                      role="option"
                      aria-selected={selected}
                      onClick={() => {
                        onRepoChange(r.full_name);
                        onPrChange("");
                      }}
                      style={
                        selected
                          ? {
                              backgroundColor: "var(--tone-violet-bg)",
                              borderColor: "var(--tone-violet-border)",
                            }
                          : undefined
                      }
                      className={`w-full rounded-xl border p-3 text-left transition ${
                        selected
                          ? "shadow-xs"
                          : "border-[var(--border-subtle)] bg-[var(--bg-card)] hover:border-[var(--border-strong)]"
                      }`}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex min-w-0 items-center gap-1.5 text-xs">
                          <span className="text-[var(--text-muted)]">{ownerLabel}/</span>
                          <span className="truncate font-bold text-[var(--text-main)]">
                            {nameLabel}
                          </span>
                        </div>
                        <div className="flex shrink-0 items-center gap-1.5">
                          <span
                            style={
                              r.private
                                ? {
                                    backgroundColor: "var(--tone-amber-bg)",
                                    borderColor: "var(--tone-amber-border)",
                                    color: "var(--tone-amber-text)",
                                  }
                                : {
                                    backgroundColor: "var(--tone-emerald-bg)",
                                    borderColor: "var(--tone-emerald-border)",
                                    color: "var(--tone-emerald-text)",
                                  }
                            }
                            className="inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[10px] font-semibold"
                          >
                            {r.private ? (
                              <Lock className="h-2.5 w-2.5" />
                            ) : (
                              <Globe className="h-2.5 w-2.5" />
                            )}
                            {r.private ? "Private" : "Public"}
                          </span>
                        </div>
                      </div>

                      {r.description && (
                        <p className="mt-1 line-clamp-2 text-[11px] text-[var(--text-secondary)]">
                          {r.description}
                        </p>
                      )}

                      <div className="mt-2 flex flex-wrap items-center gap-3 text-[11px] text-[var(--text-muted)]">
                        <span className="inline-flex items-center gap-1">
                          <GitBranch className="h-3 w-3 text-[var(--accent-teal)]" />
                          {r.default_branch}
                        </span>
                        {r.language && (
                          <span className="inline-flex items-center gap-1">
                            <Code2 className="h-3 w-3 text-[var(--accent-violet)]" />
                            {r.language}
                          </span>
                        )}
                      </div>
                    </button>
                  );
                })}
              </div>
            )}
          </div>

          {/* Open Pull Requests Pane */}
          <div className="space-y-2.5 lg:col-span-5">
            <div className="flex items-center justify-between gap-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-card)] px-3 py-2 text-xs">
              <div className="flex items-center gap-1.5 font-semibold text-[var(--text-main)]">
                <GitPullRequest className="h-3.5 w-3.5 text-[var(--accent-violet)]" />
                {repoValue ? `Open PRs (${repoValue})` : "Open Pull Requests"}
              </div>
              {repoValue && (
                <button
                  type="button"
                  onClick={() => void loadPullsForRepo(repoValue)}
                  disabled={pullsLoading}
                  className="text-[11px] font-semibold text-[var(--text-secondary)] hover:text-[var(--text-main)] disabled:opacity-60"
                >
                  {pullsLoading ? "Loading..." : "Refresh"}
                </button>
              )}
            </div>

            {!repoValue ? (
              <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-card-elevated)]/35 px-4 py-8 text-center text-xs text-[var(--text-secondary)]">
                Click any repository on the left to inspect its open pull requests.
              </div>
            ) : pullsLoading ? (
              <div className="space-y-2" aria-label="Loading pull requests">
                <div className="h-14 animate-pulse rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-card-elevated)]/55" />
                <div className="h-14 animate-pulse rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-card-elevated)]/35" />
              </div>
            ) : pullsError ? (
              <div
                role="alert"
                style={{
                  backgroundColor: "var(--alert-warn-bg)",
                  borderColor: "var(--alert-warn-border)",
                  color: "var(--alert-warn-text)",
                }}
                className="space-y-2 rounded-xl border p-3 text-xs"
              >
                <p>{pullsError}</p>
                <button
                  type="button"
                  onClick={() => void loadPullsForRepo(repoValue)}
                  className="inline-flex items-center gap-1 rounded-lg border border-current/30 bg-[var(--bg-card)] px-2.5 py-1 text-[11px] font-semibold text-[var(--text-main)]"
                >
                  <RefreshCw className="h-3 w-3" />
                  Retry PRs
                </button>
              </div>
            ) : pulls.length === 0 ? (
              <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-card-elevated)]/35 px-4 py-6 text-center text-xs text-[var(--text-secondary)]">
                {pullsFetchedFor === repoValue
                  ? `No open pull requests found in ${repoValue}.`
                  : "Select a repository to view open pull requests."}
              </div>
            ) : (
              <div className="max-h-72 space-y-2 overflow-y-auto pr-1">
                {pulls.map((p) => {
                  const selected = String(p.number) === prValue;
                  return (
                    <button
                      key={p.number}
                      type="button"
                      onClick={() => onPrChange(String(p.number))}
                      style={
                        selected
                          ? {
                              backgroundColor: "var(--tone-teal-bg)",
                              borderColor: "var(--tone-teal-border)",
                            }
                          : undefined
                      }
                      className={`w-full rounded-xl border p-3 text-left transition ${
                        selected
                          ? "shadow-xs"
                          : "border-[var(--border-subtle)] bg-[var(--bg-card)] hover:border-[var(--border-strong)]"
                      }`}
                    >
                      <div className="flex items-start justify-between gap-2">
                        <span className="text-xs font-bold text-[var(--text-main)]">
                          #{p.number} {p.title}
                        </span>
                        <span
                          style={{
                            backgroundColor: p.draft
                              ? "var(--tone-amber-bg)"
                              : "var(--tone-emerald-bg)",
                            borderColor: p.draft
                              ? "var(--tone-amber-border)"
                              : "var(--tone-emerald-border)",
                            color: p.draft
                              ? "var(--tone-amber-text)"
                              : "var(--tone-emerald-text)",
                          }}
                          className="shrink-0 rounded-full border px-2 py-0.5 text-[10px] font-semibold uppercase"
                        >
                          {p.draft ? "Draft" : p.state || "Open"}
                        </span>
                      </div>
                      <div className="mt-1.5 flex flex-wrap items-center gap-1.5 text-[11px] text-[var(--text-secondary)]">
                        <code className="rounded bg-[var(--bg-card-elevated)] px-1.5 py-0.5">
                          {p.branch || "head"}
                        </code>
                        <ArrowRight className="h-3 w-3 text-[var(--text-muted)]" />
                        <code className="rounded bg-[var(--bg-card-elevated)] px-1.5 py-0.5">
                          {p.base_branch || "main"}
                        </code>
                      </div>
                    </button>
                  );
                })}
              </div>
            )}

            {mode === "browser" && onLaunchReview && repoValue && selectedPrObj && (
              <button
                type="button"
                onClick={() => onLaunchReview(repoValue, selectedPrObj.number)}
                className="rg-cta-primary inline-flex w-full items-center justify-center gap-2 rounded-xl px-4 py-2 text-xs font-semibold"
              >
                <GitPullRequest className="h-3.5 w-3.5" />
                Review {repoValue} #{selectedPrObj.number}
              </button>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
