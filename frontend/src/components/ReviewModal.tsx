import { useState } from "react";
import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import { Cpu, GitPullRequest, ShieldCheck, Sparkles, X, Zap } from "lucide-react";
import { ApiClientError, dashboardApi } from "../api/client";
import type { ManualReviewJob } from "../types/dashboard";
import { GitHubRepoPicker } from "./GitHubRepoPicker";

export const REVIEW_DEPTH_OPTIONS = [
  {
    value: "A1",
    title: "Quick Review",
    desc: "Fast deterministic security, secrets, and code quality checks without waiting for AI inference.",
    accentBorder: "var(--tone-teal-border)",
    accentBg: "var(--tone-teal-bg)",
    accentText: "var(--tone-teal-text)",
    iconColor: "var(--accent-teal)",
    Icon: Zap,
  },
  {
    value: "A2",
    title: "Standard Review",
    desc: "Static security checks paired with lightweight local AI review on changed code functions.",
    accentBorder: "var(--tone-violet-border)",
    accentBg: "var(--tone-violet-bg)",
    accentText: "var(--tone-violet-text)",
    iconColor: "var(--accent-violet)",
    Icon: Cpu,
  },
  {
    value: "A3",
    title: "Deep AI Review",
    desc: "Expanded repository context, deeper AI security inspection, and test coverage suggestions.",
    accentBorder: "var(--tone-magenta-border)",
    accentBg: "var(--tone-magenta-bg)",
    accentText: "var(--tone-magenta-text)",
    iconColor: "var(--accent-magenta)",
    Icon: Sparkles,
  },
  {
    value: "auto",
    title: "Automatic Review",
    desc: "Chooses the best depth automatically based on code risk, system memory, and deadlines.",
    accentBorder: "var(--tone-emerald-border)",
    accentBg: "var(--tone-emerald-bg)",
    accentText: "var(--tone-emerald-text)",
    iconColor: "var(--accent-emerald)",
    Icon: ShieldCheck,
  },
] as const;

interface ReviewModalProps {
  open: boolean;
  defaultDepth: string;
  githubAuthVersion?: number;
  onGitHubAuthChanged?: () => void;
  onClose: () => void;
  onSubmitted: (job: ManualReviewJob) => void;
}

export function ReviewModal({
  open,
  defaultDepth,
  githubAuthVersion = 0,
  onGitHubAuthChanged,
  onClose,
  onSubmitted,
}: ReviewModalProps) {
  const prefersReducedMotion = useReducedMotion();
  const [repo, setRepo] = useState("");
  const [prNum, setPrNum] = useState("");
  const [depth, setDepth] = useState(defaultDepth || "auto");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    const cleaned = repo.trim();
    if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(cleaned)) {
      setError("Please enter a valid GitHub repository such as owner/repository.");
      return;
    }
    const parsedPr = Number.parseInt(prNum, 10);
    if (!Number.isFinite(parsedPr) || parsedPr < 1) {
      setError("Pull request number must be a positive whole number.");
      return;
    }

    setSubmitting(true);
    try {
      const job = await dashboardApi.submitReview({
        repo: cleaned,
        pr_number: parsedPr,
        depth,
      });
      onSubmitted(job);
      onClose();
    } catch (err) {
      setError(
        err instanceof ApiClientError
          ? err.message
          : "Unable to start pull request review right now.",
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <AnimatePresence>
      {open && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="rg-review-modal-title"
        >
          <motion.div
            initial={prefersReducedMotion ? false : { opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={prefersReducedMotion ? undefined : { opacity: 0 }}
            className="fixed inset-0 bg-[#111019]/80 backdrop-blur-xs"
            onClick={onClose}
            aria-hidden="true"
          />
          <motion.div
            initial={prefersReducedMotion ? false : { opacity: 0, scale: 0.96, y: 8 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={prefersReducedMotion ? undefined : { opacity: 0, scale: 0.97, y: 6 }}
            transition={{ duration: 0.18 }}
            className="rg-card relative z-10 w-full max-w-lg p-6"
          >
            <div className="flex items-start justify-between gap-4">
              <div className="flex items-center gap-3">
                <div
                  style={{
                    backgroundColor: "var(--tone-violet-bg)",
                    borderColor: "var(--tone-violet-border)",
                    color: "var(--accent-violet)",
                  }}
                  className="flex h-10 w-10 items-center justify-center rounded-xl border"
                >
                  <GitPullRequest className="h-5 w-5" />
                </div>
                <div>
                  <h2
                    id="rg-review-modal-title"
                    className="text-base font-bold text-[var(--text-main)]"
                  >
                    Review a Pull Request
                  </h2>
                  <p className="text-xs text-[var(--text-muted)]">
                    Analyze code changes for security and reliability issues before merging.
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={onClose}
                aria-label="Close modal"
                className="rounded-lg p-1.5 text-[var(--text-muted)] transition hover:bg-[var(--bg-hover)] hover:text-[var(--text-main)]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="mt-5">
              <GitHubRepoPicker
                repoValue={repo}
                prValue={prNum}
                onRepoChange={setRepo}
                onPrChange={setPrNum}
                authSyncKey={githubAuthVersion}
                onAuthChanged={() => onGitHubAuthChanged?.()}
              />
            </div>

            <form onSubmit={handleSubmit} className="mt-4 space-y-4">
              <div>
                <label
                  htmlFor="modal-repo"
                  className="block text-xs font-semibold text-[var(--text-main)]"
                >
                  GitHub Repository
                </label>
                <input
                  id="modal-repo"
                  type="text"
                  value={repo}
                  onChange={(e) => setRepo(e.target.value)}
                  placeholder="owner/repository"
                  className="rg-input mt-1.5 w-full px-3 py-2 text-sm"
                  required
                />
              </div>

              <div>
                <label
                  htmlFor="modal-pr"
                  className="block text-xs font-semibold text-[var(--text-main)]"
                >
                  Pull Request Number
                </label>
                <input
                  id="modal-pr"
                  type="number"
                  min={1}
                  value={prNum}
                  onChange={(e) => setPrNum(e.target.value)}
                  placeholder="e.g. 1"
                  className="rg-input mt-1.5 w-full px-3 py-2 text-sm"
                  required
                />
              </div>

              <div>
                <span className="block text-xs font-semibold text-[var(--text-main)]">
                  Review Depth
                </span>
                <div className="mt-1.5 grid grid-cols-1 gap-2 sm:grid-cols-2">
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
                        className={`rounded-xl border p-3 text-left transition ${
                          selected
                            ? ""
                            : "border-[var(--border-subtle)] hover:border-[var(--border-strong)]"
                        }`}
                      >
                        <div className="flex items-center gap-1.5">
                          <span style={{ color: opt.iconColor }}>
                            <Icon className="h-3.5 w-3.5" />
                          </span>
                          <span
                            style={selected ? { color: opt.accentText } : undefined}
                            className="text-xs font-semibold text-[var(--text-main)]"
                          >
                            {opt.title}
                          </span>
                        </div>
                        <p className="mt-1 text-[11px] leading-snug text-[var(--text-secondary)]">
                          {opt.desc}
                        </p>
                      </button>
                    );
                  })}
                </div>
              </div>

              {error && (
                <div
                  role="alert"
                  style={{
                    backgroundColor: "var(--alert-err-bg)",
                    borderColor: "var(--alert-err-border)",
                    color: "var(--alert-err-text)",
                  }}
                  className="rounded-xl border px-3.5 py-2.5 text-xs"
                >
                  {error}
                </div>
              )}

              <div className="flex items-center justify-end gap-2.5 pt-2">
                <button
                  type="button"
                  onClick={onClose}
                  className="rounded-xl border border-[var(--border-subtle)] px-4 py-2 text-xs font-medium text-[var(--text-secondary)] transition hover:border-[var(--border-strong)] hover:text-[var(--text-main)]"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={submitting}
                  className="rg-cta-primary rounded-xl px-4 py-2 text-xs font-semibold disabled:opacity-60"
                >
                  {submitting ? "Starting Review..." : "Start Review"}
                </button>
              </div>
            </form>
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  );
}
