import { useEffect, useState } from "react";
import { ArrowUpRight, GitBranch, Play } from "lucide-react";
import { ApiClientError, dashboardApi } from "../api/client";
import { StatusBadge, formatDateTime } from "../components/Badges";
import { CircuitShieldLoader } from "../components/CircuitShieldLoader";
import { GitHubRepoPicker } from "../components/GitHubRepoPicker";
import { REVIEW_DEPTH_OPTIONS } from "../components/ReviewModal";
import { EmptyState, ErrorBanner } from "../components/StateBlocks";
import type { ManualReviewJob, ReviewSummaryItem } from "../types/dashboard";

const FILTER_TABS = [
  {
    id: "all",
    label: "All",
    bg: "var(--tone-violet-bg)",
    border: "var(--tone-violet-border)",
    text: "var(--tone-violet-text)",
  },
  {
    id: "completed",
    label: "Completed",
    bg: "var(--tone-emerald-bg)",
    border: "var(--tone-emerald-border)",
    text: "var(--tone-emerald-text)",
  },
  {
    id: "in_progress",
    label: "In Progress",
    bg: "var(--tone-teal-bg)",
    border: "var(--tone-teal-border)",
    text: "var(--tone-teal-text)",
  },
  {
    id: "partial",
    label: "Partial",
    bg: "var(--tone-amber-bg)",
    border: "var(--tone-amber-border)",
    text: "var(--tone-amber-text)",
  },
  {
    id: "failed",
    label: "Failed",
    bg: "var(--tone-red-bg)",
    border: "var(--tone-red-border)",
    text: "var(--tone-red-text)",
  },
] as const;

interface PullRequestsPageProps {
  defaultDepth: string;
  searchQuery: string;
  activeJob: ManualReviewJob | null;
  onJobUpdated: (job: ManualReviewJob | null) => void;
  onSelectRun: (runId: string) => void;
  githubAuthVersion?: number;
  onGitHubAuthChanged?: () => void;
  prefillTarget?: { repo: string; prNumber: number } | null;
  onPrefillConsumed?: () => void;
  title?: string;
  subtitle?: string;
  showNewReviewForm?: boolean;
}

export function PullRequestsPage({
  defaultDepth,
  searchQuery,
  activeJob,
  onJobUpdated,
  onSelectRun,
  githubAuthVersion = 0,
  onGitHubAuthChanged,
  prefillTarget = null,
  onPrefillConsumed,
  title = "Pull Requests",
  subtitle = "Start a new pull request review or filter analyzed repositories.",
  showNewReviewForm = true,
}: PullRequestsPageProps) {
  const [statusFilter, setStatusFilter] = useState<string>("all");
  const [items, setItems] = useState<ReviewSummaryItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [repoInput, setRepoInput] = useState(prefillTarget?.repo ?? "");
  const [prInput, setPrInput] = useState(
    prefillTarget ? String(prefillTarget.prNumber) : "",
  );
  const [depth, setDepth] = useState(defaultDepth || "auto");
  const [formError, setFormError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (!prefillTarget) return;
    setRepoInput(prefillTarget.repo);
    setPrInput(String(prefillTarget.prNumber));
    onPrefillConsumed?.();
  }, [prefillTarget, onPrefillConsumed]);

  const loadRuns = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await dashboardApi.getRuns({
        status: statusFilter,
        q: searchQuery,
        limit: 80,
      });
      if (res.error) setError(res.error);
      setItems(res.items);
    } catch (err) {
      setError(
        err instanceof ApiClientError
          ? err.message
          : "Unable to load pull request reviews.",
      );
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadRuns();
  }, [statusFilter, searchQuery, activeJob?.status]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    const cleaned = repoInput.trim();
    if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(cleaned)) {
      setFormError("Enter the repository using owner/repository format (e.g. octocat/hello-world).");
      return;
    }
    const prNum = Number.parseInt(prInput, 10);
    if (!Number.isFinite(prNum) || prNum < 1) {
      setFormError("Enter a pull request number of 1 or greater.");
      return;
    }

    setSubmitting(true);
    try {
      const job = await dashboardApi.submitReview({
        repo: cleaned,
        pr_number: prNum,
        depth,
      });
      onJobUpdated(job);
      setRepoInput("");
      setPrInput("");
    } catch (err) {
      setFormError(
        err instanceof ApiClientError
          ? err.message
          : "Could not submit review request.",
      );
    } finally {
      setSubmitting(false);
    }
  };

  const isRunningJob =
    activeJob && (activeJob.status === "queued" || activeJob.status === "running");

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-[var(--text-main)]">{title}</h2>
          <p className="mt-1 text-sm text-[var(--text-secondary)]">{subtitle}</p>
        </div>
        {!loading && (
          <span
            style={{
              backgroundColor: "var(--tone-teal-bg)",
              borderColor: "var(--tone-teal-border)",
              color: "var(--tone-teal-text)",
            }}
            className="rounded-full border px-3 py-1 text-xs font-semibold"
          >
            {items.length} {items.length === 1 ? "Review" : "Reviews"}
          </span>
        )}
      </div>

      {isRunningJob && (
        <CircuitShieldLoader
          compact
          title={`Reviewing ${activeJob.repo} #${activeJob.pr_number}`}
          activeStepText={activeJob.step || null}
        />
      )}

      {showNewReviewForm && (
        <section
          style={{ borderTopWidth: "3px", borderTopColor: "var(--accent-violet)" }}
          className="rg-card p-5 sm:p-6"
        >
          <h3 className="text-sm font-bold text-[var(--text-main)]">Review a Pull Request</h3>
          <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
            Select a GitHub repository and review depth. Reviews respect local resource and safety
            controls.
          </p>

          <div className="mt-4">
            <GitHubRepoPicker
              repoValue={repoInput}
              prValue={prInput}
              onRepoChange={setRepoInput}
              onPrChange={setPrInput}
              authSyncKey={githubAuthVersion}
              onAuthChanged={() => onGitHubAuthChanged?.()}
            />
          </div>

          <form onSubmit={handleSubmit} className="mt-4 space-y-4">
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
              <div className="sm:col-span-2">
                <label
                  htmlFor="pr-form-repo"
                  className="block text-xs font-semibold text-[var(--text-main)]"
                >
                  GitHub Repository (owner/repository)
                </label>
                <input
                  id="pr-form-repo"
                  type="text"
                  value={repoInput}
                  onChange={(e) => setRepoInput(e.target.value)}
                  placeholder="owner/repository"
                  className="rg-input mt-1.5 w-full px-3 py-2 text-sm"
                  required
                />
              </div>

              <div>
                <label
                  htmlFor="pr-form-num"
                  className="block text-xs font-semibold text-[var(--text-main)]"
                >
                  Pull Request #
                </label>
                <input
                  id="pr-form-num"
                  type="number"
                  min={1}
                  value={prInput}
                  onChange={(e) => setPrInput(e.target.value)}
                  placeholder="1"
                  className="rg-input mt-1.5 w-full px-3 py-2 text-sm"
                  required
                />
              </div>
            </div>

            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
              {REVIEW_DEPTH_OPTIONS.map((opt) => {
                const selected = depth === opt.value;
                const Icon = opt.Icon;
                return (
                  <button
                    key={opt.value}
                    type="button"
                    onClick={() => setDepth(opt.value)}
                    style={
                      selected
                        ? {
                            backgroundColor: opt.accentBg,
                            borderColor: opt.accentBorder,
                          }
                        : undefined
                    }
                    className={`rounded-xl border p-3.5 text-left transition ${
                      selected
                        ? "shadow-xs"
                        : "border-[var(--border-subtle)] hover:border-[var(--border-strong)]"
                    }`}
                  >
                    <div className="flex items-center gap-1.5">
                      <span style={{ color: opt.iconColor }}>
                        <Icon className="h-4 w-4" />
                      </span>
                      <span
                        style={selected ? { color: opt.accentText } : undefined}
                        className="text-xs font-semibold text-[var(--text-main)]"
                      >
                        {opt.title}
                      </span>
                    </div>
                    <p className="mt-1.5 text-[11px] leading-snug text-[var(--text-secondary)]">
                      {opt.desc}
                    </p>
                  </button>
                );
              })}
            </div>

            {formError && (
              <div
                role="alert"
                style={{
                  backgroundColor: "var(--alert-err-bg)",
                  borderColor: "var(--alert-err-border)",
                  color: "var(--alert-err-text)",
                }}
                className="rounded-xl border px-3.5 py-2.5 text-xs"
              >
                {formError}
              </div>
            )}

            <div className="flex justify-end">
              <button
                type="submit"
                disabled={submitting}
                className="rg-cta-primary inline-flex items-center gap-2 rounded-xl px-4 py-2 text-xs font-semibold disabled:opacity-60"
              >
                <Play className="h-3.5 w-3.5" />
                {submitting ? "Submitting..." : "Start Pull Request Review"}
              </button>
            </div>
          </form>
        </section>
      )}

      {error && <ErrorBanner message={error} onRetry={loadRuns} />}

      {/* Filter tabs */}
      <div className="flex flex-wrap items-center gap-2">
        {FILTER_TABS.map((tab) => {
          const active = statusFilter === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setStatusFilter(tab.id)}
              style={
                active
                  ? {
                      backgroundColor: tab.bg,
                      borderColor: tab.border,
                      color: tab.text,
                    }
                  : undefined
              }
              className={`rounded-xl border px-3.5 py-1.5 text-xs font-semibold transition ${
                active
                  ? ""
                  : "border-[var(--border-subtle)] text-[var(--text-secondary)] hover:border-[var(--border-strong)] hover:text-[var(--text-main)]"
              }`}
            >
              {tab.label}
            </button>
          );
        })}
      </div>

      {loading ? (
        <CircuitShieldLoader compact title="Loading Pull Requests" rotateMessages={false} />
      ) : items.length === 0 ? (
        <EmptyState
          title="No matching pull request reviews"
          description="Try clearing your filter or start a new repository review."
        />
      ) : (
        <div className="rg-card overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-[var(--border-subtle)] bg-[var(--bg-card-elevated)]/45 text-xs uppercase text-[var(--text-muted)]">
                <tr>
                  <th className="px-5 py-3 font-semibold">Repository</th>
                  <th className="px-5 py-3 font-semibold">PR</th>
                  <th className="px-5 py-3 font-semibold">Revision</th>
                  <th className="px-5 py-3 font-semibold">Depth</th>
                  <th className="px-5 py-3 font-semibold">Last Review</th>
                  <th className="px-5 py-3 font-semibold">Status</th>
                  <th className="px-5 py-3 font-semibold">Issues</th>
                  <th className="px-5 py-3 font-semibold" />
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-subtle)]">
                {items.map((item) => (
                  <tr
                    key={item.run_id}
                    onClick={() => item.status !== "IN_PROGRESS" && onSelectRun(item.run_id)}
                    className={
                      item.status === "IN_PROGRESS"
                        ? "bg-[var(--tone-teal-bg)]"
                        : "cursor-pointer transition hover:bg-[var(--bg-hover)]"
                    }
                  >
                    <td className="px-5 py-3.5 font-semibold text-[var(--text-main)]">
                      {item.repo}
                    </td>
                    <td className="px-5 py-3.5">
                      <span
                        style={{
                          backgroundColor: "var(--tone-teal-bg)",
                          borderColor: "var(--tone-teal-border)",
                          color: "var(--tone-teal-text)",
                        }}
                        className="inline-flex rounded-md border px-2 py-0.5 font-mono text-xs font-semibold"
                      >
                        #{item.pr_number}
                      </span>
                    </td>
                    <td className="px-5 py-3.5">
                      <span className="inline-flex items-center gap-1 font-mono text-xs text-[var(--text-secondary)]">
                        <GitBranch className="h-3 w-3 text-[var(--accent-violet)]" />
                        {item.branch_display}
                      </span>
                    </td>
                    <td className="px-5 py-3.5 text-xs font-medium text-[var(--text-secondary)]">
                      {item.depth_label}
                    </td>
                    <td className="px-5 py-3.5 text-xs text-[var(--text-secondary)]">
                      {formatDateTime(item.started_at)}
                    </td>
                    <td className="px-5 py-3.5">
                      <StatusBadge label={item.friendly_status} tone={item.tone} />
                    </td>
                    <td className="px-5 py-3.5 text-xs font-bold text-[var(--text-main)]">
                      {item.findings_count}
                    </td>
                    <td className="px-5 py-3.5 text-right text-xs font-semibold text-[var(--tone-violet-text)]">
                      {item.status !== "IN_PROGRESS" && (
                        <span className="inline-flex items-center gap-1">
                          Details <ArrowUpRight className="h-3.5 w-3.5" />
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
