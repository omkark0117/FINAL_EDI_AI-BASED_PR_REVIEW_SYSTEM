import { useState } from "react";
import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import {
  Check,
  ChevronDown,
  ChevronUp,
  Code2,
  Copy,
  ExternalLink,
  FileCode2,
  Lightbulb,
  MessageSquarePlus,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { ApiClientError, dashboardApi } from "../api/client";
import type { EnrichedFinding, RebuttalSubmissionResponse } from "../types/dashboard";
import { SeverityBadge, formatDateTime } from "./Badges";

interface FindingCardProps {
  finding: EnrichedFinding;
  showRepoMeta?: boolean;
  runId?: string;
}

const ACCENT_BY_SEVERITY: Record<string, string> = {
  CRITICAL: "var(--accent-red)",
  HIGH: "var(--accent-orange)",
  MEDIUM: "var(--accent-amber)",
  LOW: "var(--accent-emerald)",
  INFO: "var(--accent-teal)",
};

export function FindingCard({ finding, showRepoMeta = true, runId }: FindingCardProps) {
  const prefersReducedMotion = useReducedMotion();
  const [expanded, setExpanded] = useState(false);
  const [showTech, setShowTech] = useState(false);
  const [copied, setCopied] = useState(false);
  const [rebuttalOpen, setRebuttalOpen] = useState(false);
  const [rebuttalText, setRebuttalText] = useState("");
  const [submittingRebuttal, setSubmittingRebuttal] = useState(false);
  const [rebuttalRes, setRebuttalRes] = useState<RebuttalSubmissionResponse | null>(null);
  const [rebuttalErr, setRebuttalErr] = useState<string | null>(null);

  const effectiveRunId = runId ?? finding.run_id;

  const handleSubmitRebuttal = async () => {
    if (!effectiveRunId || !rebuttalText.trim()) return;
    setSubmittingRebuttal(true);
    setRebuttalErr(null);
    setRebuttalRes(null);
    try {
      const res = await dashboardApi.submitRebuttal({
        run_id: effectiveRunId,
        finding_fingerprint: finding.technical.fingerprint ?? finding.id,
        rebuttal_text: rebuttalText.trim(),
      });
      setRebuttalRes(res);
    } catch (err) {
      setRebuttalErr(
        err instanceof ApiClientError ? err.message : "Failed to distill rebuttal invariant.",
      );
    } finally {
      setSubmittingRebuttal(false);
    }
  };

  const sevKey = finding.severity.toUpperCase();
  const barColor = ACCENT_BY_SEVERITY[sevKey] ?? ACCENT_BY_SEVERITY.INFO;
  const snippetText = finding.evidence || finding.technical.raw_message || "";
  const contextLines = finding.context_lines ?? [];
  const lineRange =
    finding.line_end > finding.line_start
      ? `${finding.file}:${finding.line_start}-${finding.line_end}`
      : `${finding.file}:${finding.line_start}`;
  const domainKey = finding.domain ?? "security";
  const domainLabel =
    finding.domain_label ||
    (domainKey === "security"
      ? "Security"
      : domainKey === "correctness"
        ? "Correctness & Bugs"
        : "General Code Quality");
  const domainTone =
    domainKey === "security"
      ? {
          bg: "var(--tone-coral-bg)",
          border: "var(--tone-coral-border)",
          text: "var(--tone-coral-text)",
        }
      : domainKey === "correctness"
        ? {
            bg: "var(--tone-amber-bg)",
            border: "var(--tone-amber-border)",
            text: "var(--tone-amber-text)",
          }
        : {
            bg: "var(--tone-teal-bg)",
            border: "var(--tone-teal-border)",
            text: "var(--tone-teal-text)",
          };
  const problemDesc = finding.problem_description || finding.explanation;
  const technicalImpact = finding.technical_impact || finding.why_it_matters;

  const handleCopy = async () => {
    const codeText =
      contextLines.length > 0
        ? contextLines.map((l) => `${l.line}: ${l.code}`).join("\n")
        : snippetText || finding.title;
    const textToCopy = `${lineRange} [${finding.technical.rule_id}]\n${codeText}`;
    try {
      await navigator.clipboard.writeText(textToCopy);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard API unavailable in restricted contexts
    }
  };

  return (
    <div
      style={{ borderLeftWidth: "4px", borderLeftColor: barColor }}
      className="rg-card overflow-hidden"
    >
      <button
        type="button"
        onClick={() => setExpanded((v) => !v)}
        aria-expanded={expanded}
        className="flex w-full items-start justify-between gap-4 p-4 text-left transition hover:bg-[var(--bg-hover)] sm:p-5"
      >
        <div className="min-w-0 flex-1 space-y-1.5">
          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={finding.severity} />
            <span
              style={{
                backgroundColor: domainTone.bg,
                borderColor: domainTone.border,
                color: domainTone.text,
              }}
              className="rounded-md border px-2 py-0.5 text-[11px] font-semibold"
            >
              {domainLabel}
            </span>
            <span
              style={{
                backgroundColor: "var(--bg-card-elevated)",
                borderColor: "var(--border-subtle)",
                color: "var(--text-secondary)",
              }}
              className="rounded-md border px-2 py-0.5 text-[11px] font-semibold"
            >
              {finding.classification}
            </span>
            <span
              style={{ color: "var(--tone-violet-text)" }}
              className="text-xs font-medium"
            >
              {finding.category_label}
            </span>
            {finding.technical.rule_id && (
              <code className="rounded bg-[var(--bg-main)] px-1.5 py-0.5 text-[11px] text-[var(--text-muted)]">
                {finding.technical.rule_id}
              </code>
            )}
          </div>

          <h4 className="text-sm font-semibold text-[var(--text-main)] sm:text-base">
            {finding.title}
          </h4>

          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-[var(--text-secondary)]">
            <span
              style={{
                backgroundColor: "var(--tone-teal-bg)",
                borderColor: "var(--tone-teal-border)",
                color: "var(--tone-teal-text)",
              }}
              className="inline-flex items-center gap-1 rounded-md border px-2 py-0.5 font-mono text-[11px] font-medium"
            >
              <FileCode2 className="h-3 w-3 shrink-0" />
              {lineRange}
            </span>
            {showRepoMeta && finding.repo && (
              <span className="font-medium text-[var(--text-muted)]">
                {finding.repo}#{finding.pr_number}
              </span>
            )}
            {finding.reviewed_at && (
              <span className="text-[var(--text-muted)]">{formatDateTime(finding.reviewed_at)}</span>
            )}
          </div>
        </div>

        <span
          style={{
            backgroundColor: "var(--bg-card-elevated)",
            color: "var(--text-secondary)",
          }}
          className="mt-1 shrink-0 rounded-lg border border-[var(--border-subtle)] p-1.5"
        >
          {expanded ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
        </span>
      </button>

      <AnimatePresence initial={false}>
        {expanded && (
          <motion.div
            initial={prefersReducedMotion ? false : { opacity: 0, height: 0 }}
            animate={{ opacity: 1, height: "auto" }}
            exit={prefersReducedMotion ? undefined : { opacity: 0, height: 0 }}
            transition={{ duration: 0.18 }}
            className="overflow-hidden border-t border-[var(--border-subtle)] bg-[var(--bg-card-elevated)]/45"
          >
            <div className="space-y-4 p-4 sm:p-5">
              {/* Level 2: Proper Explanation & Technical Impact */}
              <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                <div className="space-y-1">
                  <div className="text-xs font-semibold uppercase tracking-wider text-[var(--tone-violet-text)]">
                    Problem Description
                  </div>
                  <p className="text-sm leading-relaxed text-[var(--text-main)]">
                    {problemDesc}
                  </p>
                </div>
                <div className="space-y-1">
                  <div className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-[var(--tone-coral-text)]">
                    <ShieldAlert className="h-3.5 w-3.5 text-[var(--accent-coral)]" />
                    Why It Matters & Technical Impact
                  </div>
                  <p className="text-sm leading-relaxed text-[var(--text-main)]">
                    {technicalImpact}
                  </p>
                </div>
              </div>

              {(contextLines.length > 0 || snippetText) && (
                <div
                  style={{
                    backgroundColor: "var(--bg-code)",
                    borderColor: "var(--border-subtle)",
                  }}
                  className="rounded-xl border p-3.5"
                >
                  <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                    <span className="text-[11px] font-semibold uppercase tracking-wider text-[var(--tone-teal-text)]">
                      Highlighted Code Context ({lineRange})
                    </span>
                    <div className="flex items-center gap-2">
                      {finding.github_url && (
                        <a
                          href={finding.github_url}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-card)] px-2.5 py-1 text-[11px] font-medium text-[var(--tone-violet-text)] transition hover:border-[var(--border-strong)]"
                        >
                          View on GitHub
                          <ExternalLink className="h-3 w-3" />
                        </a>
                      )}
                      <button
                        type="button"
                        onClick={() => void handleCopy()}
                        className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-card)] px-2.5 py-1 text-[11px] font-medium text-[var(--text-secondary)] transition hover:border-[var(--border-strong)] hover:text-[var(--text-main)]"
                      >
                        {copied ? (
                          <>
                            <Check className="h-3 w-3 text-[var(--accent-emerald)]" />
                            Copied
                          </>
                        ) : (
                          <>
                            <Copy className="h-3 w-3" />
                            Copy Snippet
                          </>
                        )}
                      </button>
                    </div>
                  </div>
                  {contextLines.length > 0 ? (
                    <div className="overflow-x-auto rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-main)] font-mono text-xs leading-relaxed">
                      {contextLines.map((row) => (
                        <div
                          key={row.line}
                          style={
                            row.highlight
                              ? {
                                  backgroundColor: "var(--tone-coral-bg)",
                                  borderLeft: "3px solid var(--accent-coral)",
                                }
                              : { borderLeft: "3px solid transparent" }
                          }
                          className="flex items-baseline gap-3 px-2.5 py-0.5"
                        >
                          <span className="w-10 shrink-0 select-none text-right text-[11px] text-[var(--text-muted)]">
                            {row.line}
                          </span>
                          <span className="whitespace-pre text-[var(--text-main)]">
                            {row.code || " "}
                          </span>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <pre className="overflow-x-auto whitespace-pre-wrap break-words font-mono text-xs leading-relaxed text-[var(--text-main)]">
                      {snippetText}
                    </pre>
                  )}
                  {snippetText && contextLines.length > 0 && (
                    <div className="mt-2 text-[11px] text-[var(--text-secondary)]">
                      <span className="font-semibold text-[var(--text-main)]">Evidence:</span>{" "}
                      <code className="break-all">{snippetText}</code>
                    </div>
                  )}
                </div>
              )}

              {/* Level 3: Recommended Solution */}
              <div
                style={{
                  backgroundColor: "var(--tone-emerald-bg)",
                  borderColor: "var(--tone-emerald-border)",
                }}
                className="rounded-xl border p-3.5"
              >
                <div className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-[var(--tone-emerald-text)]">
                  <Lightbulb className="h-3.5 w-3.5 text-[var(--accent-emerald)]" />
                  Recommended Solution
                </div>
                <p className="mt-1 text-sm text-[var(--text-main)]">
                  {finding.suggested_correction}
                </p>
              </div>

              {finding.related_invariant && (
                <div
                  style={{
                    backgroundColor: "var(--tone-teal-bg)",
                    borderColor: "var(--tone-teal-border)",
                  }}
                  className="flex flex-wrap items-center gap-2 rounded-xl border px-3.5 py-2 text-xs text-[var(--tone-teal-text)]"
                >
                  <ShieldCheck className="h-3.5 w-3.5 shrink-0" />
                  <span className="font-semibold">
                    Related RID Invariant ({finding.related_invariant.invariant_id} ·{" "}
                    {finding.related_invariant.status}):
                  </span>
                  <span>{finding.related_invariant.rule_summary}</span>
                </div>
              )}

              <div className="space-y-3">
                <div className="flex flex-wrap items-center gap-4">
                  <button
                    type="button"
                    onClick={() => setShowTech((v) => !v)}
                    className="inline-flex items-center gap-1.5 text-xs font-semibold text-[var(--tone-violet-text)] transition hover:opacity-85"
                  >
                    <Code2 className="h-3.5 w-3.5" />
                    {showTech ? "Hide Developer Details" : "Show Developer Details"}
                  </button>

                  {effectiveRunId && (
                    <button
                      type="button"
                      onClick={() => setRebuttalOpen((v) => !v)}
                      className="inline-flex items-center gap-1.5 text-xs font-semibold text-[var(--tone-teal-text)] transition hover:opacity-85"
                    >
                      <MessageSquarePlus className="h-3.5 w-3.5" />
                      {rebuttalOpen ? "Close Rebuttal" : "Report False Positive (RID)"}
                    </button>
                  )}
                </div>

                {rebuttalOpen && effectiveRunId && (
                  <div className="space-y-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-main)] p-3.5 text-xs">
                    <div className="font-semibold text-[var(--text-main)]">
                      Distill Project Invariant from Rebuttal
                    </div>
                    <p className="text-[11px] text-[var(--text-muted)]">
                      Explain the project-specific safety guard or rule proving this finding is a
                      false positive. Security invariants require explicit developer approval in
                      Settings before enforcement.
                    </p>
                    <textarea
                      rows={2}
                      value={rebuttalText}
                      onChange={(e) => setRebuttalText(e.target.value)}
                      placeholder="e.g. Safe here because subprocess runs fixed args with shell=False..."
                      className="w-full rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-card)] px-3 py-2 text-xs text-[var(--text-main)] focus:outline-none"
                    />
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        disabled={submittingRebuttal || rebuttalText.trim().length < 12}
                        onClick={() => void handleSubmitRebuttal()}
                        className="rounded-lg bg-[var(--accent-teal)] px-3 py-1.5 text-[11px] font-semibold text-white hover:opacity-90 disabled:opacity-60"
                      >
                        {submittingRebuttal ? "Distilling..." : "Submit Rebuttal"}
                      </button>
                    </div>
                    {rebuttalErr && (
                      <div className="rounded-lg border border-[var(--tone-red-border)] bg-[var(--tone-red-bg)] px-3 py-2 text-[11px] text-[var(--tone-red-text)]">
                        {rebuttalErr}
                      </div>
                    )}
                    {rebuttalRes?.invariant && (
                      <div className="rounded-lg border border-[var(--tone-emerald-border)] bg-[var(--tone-emerald-bg)] px-3 py-2 text-[11px] text-[var(--tone-emerald-text)]">
                        Distilled invariant <code>{rebuttalRes.invariant.invariant_id}</code> (
                        <strong>{rebuttalRes.invariant.status}</strong>):{" "}
                        {rebuttalRes.invariant.extracted_rule}
                      </div>
                    )}
                  </div>
                )}

                {showTech && (
                  <div className="mt-2.5 grid grid-cols-1 gap-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-main)] p-3.5 text-xs text-[var(--text-secondary)] sm:grid-cols-2 lg:grid-cols-3">
                    <div>
                      <span className="font-semibold text-[var(--text-main)]">Finding ID:</span>{" "}
                      <code className="break-all">{finding.id.slice(0, 18)}</code>
                    </div>
                    <div>
                      <span className="font-semibold text-[var(--text-main)]">Rule ID:</span>{" "}
                      <code>{finding.technical.rule_id || "—"}</code>
                    </div>
                    <div>
                      <span className="font-semibold text-[var(--text-main)]">Source:</span>{" "}
                      {finding.technical.source}
                    </div>
                    <div>
                      <span className="font-semibold text-[var(--text-main)]">Review Stage:</span>{" "}
                      <code>{finding.stage ?? finding.technical.stage ?? "static"}</code>
                    </div>
                    <div>
                      <span className="font-semibold text-[var(--text-main)]">Validation:</span>{" "}
                      {finding.validation_status ?? finding.technical.validation_status ?? "validated"}
                    </div>
                    <div>
                      <span className="font-semibold text-[var(--text-main)]">CWE:</span>{" "}
                      {finding.technical.cwe || "Not specified"}
                    </div>
                    <div>
                      <span className="font-semibold text-[var(--text-main)]">Confidence:</span>{" "}
                      {typeof finding.technical.confidence === "number"
                        ? `${Math.round(finding.technical.confidence * 100)}%`
                        : "Not scored"}
                    </div>
                  </div>
                )}
              </div>
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}
