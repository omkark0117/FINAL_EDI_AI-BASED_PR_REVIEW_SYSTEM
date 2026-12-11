import { useEffect, useState } from "react";
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  ExternalLink,
  Eye,
  FileText,
  Layers,
  Send,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { ApiClientError, dashboardApi } from "../api/client";
import { StatusBadge, formatDateTime } from "../components/Badges";
import { CircuitShieldLoader } from "../components/CircuitShieldLoader";
import { FindingCard } from "../components/FindingCard";
import { EmptyState, ErrorBanner } from "../components/StateBlocks";
import type {
  GitHubReviewEvent,
  PublishReviewResponse,
  PublishStatus,
  RunDetailResponse,
} from "../types/dashboard";

interface ReviewDetailsPageProps {
  runId: string;
  onBack: () => void;
}

const REVIEW_EVENT_OPTIONS: {
  value: GitHubReviewEvent;
  label: string;
  description: string;
}[] = [
  {
    value: "COMMENT",
    label: "Comment Only (Default)",
    description: "Posts inline findings and review summary neutrally without approving or requesting changes.",
  },
  {
    value: "REQUEST_CHANGES",
    label: "Request Changes",
    description: "Marks the GitHub PR review as changes requested alongside inline comments and summary.",
  },
  {
    value: "APPROVE",
    label: "Approve PR",
    description: "Explicitly approves the pull request on GitHub with the review summary attached.",
  },
];

function formatPublishOutcome(action: string, event: string): {
  label: string;
  tone: "success" | "warning" | "danger" | "info";
} {
  if (action === "failed") {
    return { label: `${event} Failed`, tone: "danger" };
  }
  if (action === "already_published") {
    return { label: `${event} Already Posted`, tone: "info" };
  }
  if (action === "dry_run") {
    return { label: `${event} Preview`, tone: "info" };
  }
  if (action === "submitted") {
    if (event === "APPROVE") return { label: "Approved on GitHub", tone: "success" };
    if (event === "REQUEST_CHANGES") return { label: "Changes Requested", tone: "warning" };
    return { label: "Comment Posted", tone: "info" };
  }
  return { label: "Not Yet Published", tone: "info" };
}

export function ReviewDetailsPage({ runId, onBack }: ReviewDetailsPageProps) {
  const [data, setData] = useState<RunDetailResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [showTech, setShowTech] = useState(false);

  const [selectedEvent, setSelectedEvent] = useState<GitHubReviewEvent>("COMMENT");
  const [publishing, setPublishing] = useState(false);
  const [previewing, setPreviewing] = useState(false);
  const [publishResult, setPublishResult] = useState<PublishReviewResponse | null>(null);
  const [publishError, setPublishError] = useState<string | null>(null);
  const [previewSummaryText, setPreviewSummaryText] = useState<string | null>(null);
  const [domainFilter, setDomainFilter] = useState<
    "all" | "security" | "correctness" | "code_quality"
  >("all");

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await dashboardApi.getRunDetail(runId);
      setData(res);
      if (
        res.publish_status?.review_event === "COMMENT" ||
        res.publish_status?.review_event === "APPROVE" ||
        res.publish_status?.review_event === "REQUEST_CHANGES"
      ) {
        setSelectedEvent(res.publish_status.review_event);
      }
    } catch (err) {
      setError(
        err instanceof ApiClientError
          ? err.message
          : "Unable to load review details.",
      );
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    setPublishResult(null);
    setPublishError(null);
    setPreviewSummaryText(null);
    void load();
  }, [runId]);

  const handlePublish = async (dryRun: boolean) => {
    if (dryRun) {
      setPreviewing(true);
    } else {
      setPublishing(true);
    }
    setPublishError(null);
    try {
      const res = await dashboardApi.publishReviewToGitHub(runId, {
        event: selectedEvent,
        dry_run: dryRun,
      });
      setPublishResult(res);
      if (res.summary_body) {
        setPreviewSummaryText(res.summary_body);
      }
      if (!dryRun) {
        const refreshed = await dashboardApi.getRunDetail(runId);
        setData(refreshed);
      }
    } catch (err) {
      setPublishError(
        err instanceof ApiClientError
          ? err.message
          : "Failed to publish review to GitHub. Check your GitHub session and permissions.",
      );
    } finally {
      setPublishing(false);
      setPreviewing(false);
    }
  };

  if (loading && !data) {
    return <CircuitShieldLoader title="Preparing Your Security Report" />;
  }

  if (error && !data) {
    return (
      <div className="space-y-4">
        <button
          type="button"
          onClick={onBack}
          className="inline-flex items-center gap-1.5 text-xs font-semibold text-[var(--tone-violet-text)] hover:opacity-85"
        >
          <ArrowLeft className="h-4 w-4" />
          Back to Reviews
        </button>
        <ErrorBanner message={error} onRetry={load} />
      </div>
    );
  }

  if (!data) return null;

  const { review, findings, files_reviewed, publish_status, escalation, technical } = data;
  const categorySelection = data.category_selection ?? review.category_selection ?? null;
  const filteredFindings = findings.filter((f) => {
    if (domainFilter === "all") return true;
    return (f.domain ?? "security") === domainFilter;
  });
  const securityFindingsCount = findings.filter(
    (f) => (f.domain ?? "security") === "security",
  ).length;
  const correctnessFindingsCount = findings.filter(
    (f) => (f.domain ?? "security") === "correctness",
  ).length;
  const qualityFindingsCount = findings.length - securityFindingsCount - correctnessFindingsCount;
  const activePublish: PublishStatus | undefined = publishResult ?? publish_status;
  const publishBadge = formatPublishOutcome(
    activePublish?.review_action ?? "none",
    activePublish?.review_event ?? selectedEvent,
  );
  const prGithubUrl =
    activePublish?.pr_url ?? `https://github.com/${review.repo}/pull/${review.pr_number}`;
  const reviewGithubUrl = activePublish?.review_url ?? prGithubUrl;
  const hasHighOrCritical = review.critical_count > 0 || review.high_count > 0;
  const headlineTone =
    review.tone === "danger"
      ? "danger"
      : review.tone === "warning" || hasHighOrCritical
        ? "warning"
        : review.findings_count > 0
          ? "info"
          : review.tone;

  const bannerStyle =
    headlineTone === "success"
      ? {
          bg: "var(--tone-emerald-bg)",
          border: "var(--tone-emerald-border)",
          text: "var(--tone-emerald-text)",
        }
      : headlineTone === "danger"
        ? {
            bg: "var(--tone-red-bg)",
            border: "var(--tone-red-border)",
            text: "var(--tone-red-text)",
          }
        : headlineTone === "warning"
          ? {
              bg: "var(--tone-amber-bg)",
              border: "var(--tone-amber-border)",
              text: "var(--tone-amber-text)",
            }
          : {
              bg: "var(--tone-violet-bg)",
              border: "var(--tone-violet-border)",
              text: "var(--tone-violet-text)",
            };

  const BannerIcon =
    headlineTone === "success"
      ? CheckCircle2
      : headlineTone === "danger"
        ? XCircle
        : AlertTriangle;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <button
          type="button"
          onClick={onBack}
          className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-card)] px-3.5 py-1.5 text-xs font-semibold text-[var(--text-secondary)] transition hover:border-[var(--border-strong)] hover:text-[var(--text-main)]"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back
        </button>

        <StatusBadge label={review.friendly_status} tone={review.tone} />
      </div>

      {/* Summary headline banner */}
      <div
        style={{
          backgroundColor: bannerStyle.bg,
          borderColor: bannerStyle.border,
          color: bannerStyle.text,
        }}
        className="flex items-start gap-3 rounded-2xl border p-5 shadow-xs"
      >
        <BannerIcon className="mt-0.5 h-5 w-5 shrink-0" />
        <div>
          <h2 className="text-base font-bold sm:text-lg">{review.headline}</h2>
          <p className="mt-0.5 text-xs text-[var(--text-main)] opacity-90">
            Repository <strong>{review.repo}</strong> · Pull Request{" "}
            <strong>#{review.pr_number}</strong> · Reviewed {formatDateTime(review.started_at)}
          </p>
        </div>
      </div>

      {/* Explicit partial-review limitation disclosure */}
      {review.limitations.length > 0 && (
        <div
          style={{
            backgroundColor: "var(--alert-warn-bg)",
            borderColor: "var(--alert-warn-border)",
          }}
          className="rg-card p-5"
        >
          <div className="flex items-center gap-2 text-sm font-bold text-[var(--tone-amber-text)]">
            <AlertTriangle className="h-4 w-4 text-[var(--accent-amber)]" />
            Analysis Coverage Notice
          </div>
          <p className="mt-1 text-xs text-[var(--text-secondary)]">
            Some files or deeper review checks were skipped or bounded during this run:
          </p>
          <ul className="mt-2 list-disc space-y-1 pl-5 text-xs text-[var(--text-main)]">
            {review.limitations.map((lim, i) => (
              <li key={i}>{lim}</li>
            ))}
          </ul>
        </div>
      )}

      {/* Key metrics grid */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div
          style={{ borderTopWidth: "3px", borderTopColor: "var(--accent-violet)" }}
          className="rg-card p-4"
        >
          <div className="flex items-center gap-1.5 text-xs font-medium text-[var(--text-secondary)]">
            <Layers className="h-3.5 w-3.5 text-[var(--accent-violet)]" />
            Review Depth
          </div>
          <div className="mt-1.5 text-lg font-bold text-[var(--tone-violet-text)]">
            {review.depth_label}
          </div>
        </div>

        <div
          style={{ borderTopWidth: "3px", borderTopColor: "var(--accent-teal)" }}
          className="rg-card p-4"
        >
          <div className="flex items-center gap-1.5 text-xs font-medium text-[var(--text-secondary)]">
            <Clock className="h-3.5 w-3.5 text-[var(--accent-teal)]" />
            Review Duration
          </div>
          <div className="mt-1.5 text-lg font-bold text-[var(--tone-teal-text)]">
            {review.duration_sec.toFixed(2)}s
          </div>
        </div>

        <div
          style={{ borderTopWidth: "3px", borderTopColor: "var(--accent-coral)" }}
          className="rg-card p-4"
        >
          <div className="flex items-center gap-1.5 text-xs font-medium text-[var(--text-secondary)]">
            <ShieldAlert className="h-3.5 w-3.5 text-[var(--accent-coral)]" />
            Total Findings
          </div>
          <div className="mt-1.5 text-lg font-bold text-[var(--tone-coral-text)]">
            {review.findings_count}
          </div>
        </div>

        <div
          style={{ borderTopWidth: "3px", borderTopColor: "var(--accent-emerald)" }}
          className="rg-card p-4"
        >
          <div className="text-xs font-medium text-[var(--text-secondary)]">Severity Breakdown</div>
          <div className="mt-2 flex flex-wrap gap-1.5 text-xs font-semibold">
            <span
              style={{
                backgroundColor: "var(--tone-red-bg)",
                borderColor: "var(--tone-red-border)",
                color: "var(--tone-red-text)",
              }}
              className="rounded-md border px-2 py-0.5"
            >
              C: {review.severity_counts.CRITICAL ?? 0}
            </span>
            <span
              style={{
                backgroundColor: "var(--tone-orange-bg)",
                borderColor: "var(--tone-orange-border)",
                color: "var(--tone-orange-text)",
              }}
              className="rounded-md border px-2 py-0.5"
            >
              H: {review.severity_counts.HIGH ?? 0}
            </span>
            <span
              style={{
                backgroundColor: "var(--tone-amber-bg)",
                borderColor: "var(--tone-amber-border)",
                color: "var(--tone-amber-text)",
              }}
              className="rounded-md border px-2 py-0.5"
            >
              M: {review.severity_counts.MEDIUM ?? 0}
            </span>
            <span
              style={{
                backgroundColor: "var(--tone-emerald-bg)",
                borderColor: "var(--tone-emerald-border)",
                color: "var(--tone-emerald-text)",
              }}
              className="rounded-md border px-2 py-0.5"
            >
              L: {review.severity_counts.LOW ?? 0}
            </span>
          </div>
        </div>
      </div>

      {/* Human escalation banner if applicable */}
      {escalation.escalated && (
        <div
          style={{
            backgroundColor: "var(--tone-magenta-bg)",
            borderColor: "var(--tone-magenta-border)",
          }}
          className="rg-card p-5"
        >
          <h3 className="flex items-center gap-2 text-sm font-bold text-[var(--tone-magenta-text)]">
            <ShieldAlert className="h-4 w-4 text-[var(--accent-magenta)]" />
            Recommended for Human Reviewer Attention
          </h3>
          {escalation.reasons.length > 0 && (
            <ul className="mt-2 list-disc space-y-1 pl-5 text-xs text-[var(--text-main)]">
              {escalation.reasons.map((r, idx) => (
                <li key={idx}>{r}</li>
              ))}
            </ul>
          )}
        </div>
      )}

      {/* Post Review to GitHub Card */}
      <section className="rg-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-bold text-[var(--text-main)]">
              Post Review to GitHub
            </h3>
            <p className="mt-0.5 text-xs text-[var(--text-muted)]">
              Publish inline diff comments and the PR summary directly to{" "}
              <a
                href={prGithubUrl}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1 font-semibold text-[var(--tone-violet-text)] underline-offset-2 hover:underline"
              >
                {review.repo}#{review.pr_number}
                <ExternalLink className="h-3 w-3" />
              </a>
            </p>
          </div>
          <StatusBadge label={publishBadge.label} tone={publishBadge.tone} />
        </div>

        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
          {REVIEW_EVENT_OPTIONS.map((opt) => {
            const active = selectedEvent === opt.value;
            return (
              <button
                key={opt.value}
                type="button"
                onClick={() => setSelectedEvent(opt.value)}
                disabled={publishing || previewing}
                style={
                  active
                    ? {
                        backgroundColor: "var(--tone-violet-bg)",
                        borderColor: "var(--tone-violet-border)",
                      }
                    : undefined
                }
                className={`rounded-xl border p-3 text-left transition ${
                  active
                    ? "ring-1 ring-[var(--tone-violet-border)]"
                    : "border-[var(--border-subtle)] bg-[var(--bg-main)] hover:border-[var(--border-strong)]"
                }`}
              >
                <div className="text-xs font-bold text-[var(--text-main)]">{opt.label}</div>
                <p className="mt-1 text-[11px] leading-snug text-[var(--text-muted)]">
                  {opt.description}
                </p>
              </button>
            );
          })}
        </div>

        {selectedEvent === "APPROVE" && hasHighOrCritical && (
          <div
            style={{
              backgroundColor: "var(--tone-amber-bg)",
              borderColor: "var(--tone-amber-border)",
              color: "var(--tone-amber-text)",
            }}
            className="flex items-start gap-2.5 rounded-xl border px-3.5 py-2.5 text-xs"
          >
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
            <span>
              Warning: This review detected {review.critical_count} Critical and{" "}
              {review.high_count} High severity finding(s). Confirm you still intend to post an{" "}
              <strong>APPROVE</strong> review.
            </span>
          </div>
        )}

        {selectedEvent === "REQUEST_CHANGES" && (
          <div
            style={{
              backgroundColor: "var(--tone-teal-bg)",
              borderColor: "var(--tone-teal-border)",
              color: "var(--tone-teal-text)",
            }}
            className="rounded-xl border px-3.5 py-2 text-[11px]"
          >
            Note: Submitting <strong>REQUEST_CHANGES</strong> sets the GitHub PR review status;
            actual merge blocking depends on the repository&apos;s branch-protection or ruleset
            settings.
          </div>
        )}

        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            onClick={() => void handlePublish(false)}
            disabled={publishing || previewing}
            className="inline-flex items-center gap-2 rounded-xl bg-[var(--accent-violet)] px-4 py-2 text-xs font-semibold text-white shadow-xs transition hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-60"
          >
            <Send className="h-3.5 w-3.5" />
            {publishing ? "Posting Review..." : "Post Review to GitHub"}
          </button>

          <button
            type="button"
            onClick={() => void handlePublish(true)}
            disabled={publishing || previewing}
            className="inline-flex items-center gap-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-main)] px-3.5 py-2 text-xs font-semibold text-[var(--text-secondary)] transition hover:border-[var(--border-strong)] hover:text-[var(--text-main)] disabled:cursor-not-allowed disabled:opacity-60"
          >
            <Eye className="h-3.5 w-3.5" />
            {previewing ? "Rendering Preview..." : "Preview Summary"}
          </button>

          {activePublish &&
            (activePublish.review_action === "submitted" ||
              activePublish.review_action === "already_published") && (
              <a
                href={reviewGithubUrl}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1.5 text-xs font-semibold text-[var(--tone-emerald-text)] hover:underline"
              >
                View Review on GitHub
                <ExternalLink className="h-3.5 w-3.5" />
              </a>
            )}
        </div>

        {(publishError || activePublish?.error_detail) && (
          <div
            style={{
              backgroundColor: "var(--tone-red-bg)",
              borderColor: "var(--tone-red-border)",
              color: "var(--tone-red-text)",
            }}
            className="rounded-xl border px-3.5 py-2.5 text-xs"
          >
            {publishError ?? activePublish?.error_detail}
          </div>
        )}

        {activePublish && activePublish.review_action !== "none" && (
          <div className="grid grid-cols-2 gap-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-main)] p-3 text-xs sm:grid-cols-4">
            <div>
              <span className="text-[11px] text-[var(--text-muted)]">Inline Posted</span>
              <div className="font-bold text-[var(--text-main)]">
                {activePublish.published_inline}
              </div>
            </div>
            <div>
              <span className="text-[11px] text-[var(--text-muted)]">Summary Only</span>
              <div className="font-bold text-[var(--text-main)]">
                {activePublish.summary_only_count}
              </div>
            </div>
            <div>
              <span className="text-[11px] text-[var(--text-muted)]">Duplicates Skipped</span>
              <div className="font-bold text-[var(--text-main)]">
                {activePublish.skipped_duplicate}
              </div>
            </div>
            <div>
              <span className="text-[11px] text-[var(--text-muted)]">Inline Fallbacks</span>
              <div className="font-bold text-[var(--text-main)]">
                {activePublish.failed_inline}
              </div>
            </div>
          </div>
        )}

        {previewSummaryText && (
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-xs font-semibold text-[var(--text-main)]">
              <span>Rendered GitHub Summary Markdown</span>
              <button
                type="button"
                onClick={() => setPreviewSummaryText(null)}
                className="text-[11px] text-[var(--text-muted)] hover:text-[var(--text-main)]"
              >
                Hide Preview
              </button>
            </div>
            <pre className="max-h-72 overflow-auto rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-main)] p-3 font-mono text-[11px] whitespace-pre-wrap text-[var(--text-secondary)]">
              {previewSummaryText}
            </pre>
          </div>
        )}
      </section>

      {/* Phase 4: Time- and Resource-Aware Category Selection & Coverage */}
      {categorySelection && categorySelection.categories.length > 0 && (
        <section className="rg-card overflow-hidden p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="flex items-center gap-2 text-sm font-bold text-[var(--text-main)]">
                <Layers className="h-4 w-4 text-[var(--accent-violet)]" />
                Review Category Selection & Coverage
              </h3>
              <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
                Time-, PR-size-, RAM-, and VOI-guided coverage decisions (deterministic security checks always preserved).
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2 text-[11px] font-semibold">
              <span className="rounded-full border border-[var(--border-subtle)] bg-[var(--bg-main)] px-2.5 py-0.5 text-[var(--text-secondary)]">
                Pressure: {categorySelection.pressure_level}
              </span>
              <span className="rounded-full border border-[var(--border-subtle)] bg-[var(--bg-main)] px-2.5 py-0.5 text-[var(--text-secondary)]">
                Files: {categorySelection.pr_files_count} · Lines: {categorySelection.pr_changed_lines}
              </span>
              {typeof categorySelection.available_ram_gib === "number" && (
                <span className="rounded-full border border-[var(--border-subtle)] bg-[var(--bg-main)] px-2.5 py-0.5 text-[var(--text-secondary)]">
                  Free RAM: {categorySelection.available_ram_gib.toFixed(1)} GiB
                </span>
              )}
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
            {categorySelection.categories.map((cat) => {
              const st = cat.status.toLowerCase();
              const tone =
                st === "complete"
                  ? ("success" as const)
                  : st === "partial"
                    ? ("warning" as const)
                    : st === "deferred"
                      ? ("info" as const)
                      : ("danger" as const);
              return (
                <div
                  key={cat.category}
                  className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-main)] p-3.5 space-y-1.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-bold text-[var(--text-main)]">{cat.label}</span>
                    <StatusBadge label={cat.status.toUpperCase()} tone={tone} />
                  </div>
                  <div className="flex flex-wrap items-center gap-2 text-[11px] text-[var(--text-muted)]">
                    <span>Depth: <code>{cat.depth}</code></span>
                    <span>·</span>
                    <span>Findings: <strong>{cat.finding_count}</strong></span>
                    {!cat.is_clean && cat.finding_count === 0 && (
                      <>
                        <span>·</span>
                        <span className="text-[var(--tone-amber-text)]">Not verified clean</span>
                      </>
                    )}
                  </div>
                  {cat.reasons.length > 0 && (
                    <p className="text-[11px] leading-relaxed text-[var(--text-secondary)]">
                      {cat.reasons[0]}
                    </p>
                  )}
                </div>
              );
            })}
          </div>
        </section>
      )}

      {/* Findings list */}
      <section className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h3 className="text-base font-bold text-[var(--text-main)]">
            Detected Issues ({filteredFindings.length}
            {domainFilter !== "all" ? ` of ${findings.length}` : ""})
          </h3>
          {findings.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 text-xs">
              {(
                [
                  ["all", `All (${findings.length})`],
                  ["security", `Security (${securityFindingsCount})`],
                  ["correctness", `Correctness & Bugs (${correctnessFindingsCount})`],
                  ["code_quality", `General Code Quality (${qualityFindingsCount})`],
                ] as const
              ).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => setDomainFilter(key)}
                  className={`rounded-lg border px-2.5 py-1 font-medium transition ${
                    domainFilter === key
                      ? "border-[var(--accent-violet)] bg-[var(--tone-violet-bg)] text-[var(--tone-violet-text)]"
                      : "border-[var(--border-subtle)] bg-[var(--bg-card)] text-[var(--text-secondary)] hover:border-[var(--border-strong)]"
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          )}
        </div>
        {filteredFindings.length === 0 ? (
          <EmptyState
            title="No findings reported for this review"
            description="Automated security and code quality checks found no issues to report in the selected view."
          />
        ) : (
          <div className="space-y-3">
            {filteredFindings.map((f, idx) => (
              <FindingCard
                key={`${f.id}-${idx}`}
                finding={f}
                showRepoMeta={false}
                runId={review.run_id}
              />
            ))}
          </div>
        )}
      </section>

      {/* Files reviewed */}
      <section className="rg-card overflow-hidden">
        <div className="border-b border-[var(--border-subtle)] px-5 py-3.5">
          <h3 className="flex items-center gap-2 text-sm font-bold text-[var(--text-main)]">
            <FileText className="h-4 w-4 text-[var(--accent-teal)]" />
            Files Reviewed ({files_reviewed.length})
          </h3>
        </div>
        {files_reviewed.length === 0 ? (
          <p className="px-5 py-4 text-xs text-[var(--text-muted)]">
            Detailed per-file manifest metadata was not recorded for this run.
          </p>
        ) : (
          <div className="divide-y divide-[var(--border-subtle)]">
            {files_reviewed.map((file) => (
              <div
                key={file.path}
                className="flex flex-wrap items-center justify-between gap-2 px-5 py-3 text-xs"
              >
                <span className="font-mono font-medium text-[var(--text-main)]">{file.path}</span>
                <div className="flex items-center gap-2">
                  <span
                    style={{
                      backgroundColor: "var(--tone-emerald-bg)",
                      borderColor: "var(--tone-emerald-border)",
                      color: "var(--tone-emerald-text)",
                    }}
                    className="inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-semibold"
                  >
                    <ShieldCheck className="h-3 w-3" />
                    {file.status}
                  </span>
                  {file.skip_reason && (
                    <span
                      style={{
                        backgroundColor: "var(--tone-amber-bg)",
                        borderColor: "var(--tone-amber-border)",
                        color: "var(--tone-amber-text)",
                      }}
                      className="rounded-full border px-2 py-0.5 text-[11px] font-semibold"
                    >
                      Skipped: {file.skip_reason}
                    </span>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Expandable Technical Details for Developers */}
      <section className="rg-card overflow-hidden">
        <button
          type="button"
          onClick={() => setShowTech((v) => !v)}
          className="flex w-full items-center justify-between px-5 py-3.5 text-left text-xs font-semibold text-[var(--text-secondary)] transition hover:bg-[var(--bg-hover)] hover:text-[var(--text-main)]"
        >
          <span>Technical Execution Details (Developer View)</span>
          {showTech ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
        </button>

        {showTech && (
          <div className="space-y-4 border-t border-[var(--border-subtle)] p-5 text-xs text-[var(--text-secondary)]">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <span className="font-semibold text-[var(--text-main)]">Run ID:</span>{" "}
                <code>{review.run_id}</code>
              </div>
              <div>
                <span className="font-semibold text-[var(--text-main)]">Commit SHA:</span>{" "}
                <code>{review.head_sha || "—"}</code>
              </div>
            </div>

            {technical.partial_reasons.length > 0 && (
              <div>
                <div className="font-semibold text-[var(--text-main)]">Raw Partial Reasons:</div>
                <ul className="mt-1 list-disc pl-5">
                  {technical.partial_reasons.map((r, i) => (
                    <li key={i} className="font-mono">
                      {r}
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {(technical.invariant_revalidation_failures?.length ?? 0) > 0 && (
              <div>
                <div className="font-semibold text-[var(--tone-amber-text)]">
                  Retained Findings (Invariant Revalidation Failed):
                </div>
                <ul className="mt-1 list-disc space-y-1 pl-5">
                  {technical.invariant_revalidation_failures!.map((rf, i) => (
                    <li key={i} className="font-mono">
                      {rf.rule_id} at {rf.file_path}:{rf.line_start} ({rf.invariant_id}:{" "}
                      {rf.verification_status}) — {rf.reason}
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {technical.decisions.length > 0 && (
              <div>
                <div className="mb-1.5 font-semibold text-[var(--text-main)]">
                  Routing Decisions ({technical.decisions.length}):
                </div>
                <div className="space-y-1.5">
                  {technical.decisions.slice(0, 12).map((d, i) => (
                    <div
                      key={`${d.unit_id}-${i}`}
                      className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-main)] p-2.5"
                    >
                      <span className="font-mono text-[var(--tone-teal-text)]">{d.unit_id}</span> →{" "}
                      <strong>{d.chosen_arm}</strong> · {d.rationale}
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </section>
    </div>
  );
}
