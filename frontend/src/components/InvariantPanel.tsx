import { useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  History,
  RefreshCw,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { ApiClientError, dashboardApi } from "../api/client";
import type { ProjectInvariantItem } from "../types/dashboard";
import { StatusBadge, formatDateTime } from "./Badges";

function verificationTone(
  verStatus: string,
): "success" | "warning" | "danger" | "info" {
  const up = verStatus.toUpperCase();
  if (up === "VERIFIED") return "success";
  if (up === "INCONCLUSIVE") return "warning";
  if (up === "REJECTED") return "danger";
  return "info";
}

function lifecycleLabel(inv: ProjectInvariantItem): {
  label: string;
  tone: "success" | "warning" | "danger" | "info";
} {
  if (inv.revalidation_required) {
    return { label: "Revalidation Required", tone: "warning" };
  }
  switch (inv.status) {
    case "active":
      return { label: "Active & Approved", tone: "success" };
    case "pending_approval":
      return { label: "Pending Approval", tone: "warning" };
    case "revoked":
      return { label: "Revoked", tone: "danger" };
    case "expired":
      return { label: "Expired", tone: "danger" };
    default:
      return { label: "Rejected", tone: "danger" };
  }
}

export function InvariantPanel() {
  const [items, setItems] = useState<ProjectInvariantItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [expandedHistory, setExpandedHistory] = useState<Record<string, boolean>>({});

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await dashboardApi.listInvariants();
      setItems(res.items);
    } catch (err) {
      setError(
        err instanceof ApiClientError ? err.message : "Failed to load project invariants.",
      );
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const handleDecision = async (invariantId: string, approve: boolean) => {
    setBusyId(invariantId);
    setError(null);
    try {
      if (approve) {
        await dashboardApi.approveInvariant(invariantId, {
          reviewer: "dashboard-developer",
        });
      } else {
        await dashboardApi.rejectInvariant(invariantId, {
          reviewer: "dashboard-developer",
        });
      }
      await load();
    } catch (err) {
      await load();
      setError(
        err instanceof ApiClientError ? err.message : "Failed to update invariant status.",
      );
    } finally {
      setBusyId(null);
    }
  };

  return (
    <section
      style={{ borderTopWidth: "3px", borderTopColor: "var(--accent-violet)" }}
      className="rg-card space-y-4 p-5"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="flex items-center gap-2 text-sm font-bold text-[var(--text-main)]">
            <ShieldCheck className="h-4 w-4 text-[var(--accent-violet)]" />
            Evidence-Verified Project Invariants (EVPI)
          </h3>
          <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
            Inspect evidence verification outcomes, developer approval state, and revalidation
            history across Python, C, C++, and Java. Approval never substitutes for source-code
            verification.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void load()}
          disabled={loading}
          className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-main)] px-3 py-1.5 text-xs font-semibold text-[var(--text-secondary)] hover:text-[var(--text-main)]"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
          Refresh
        </button>
      </div>

      {error && (
        <div
          style={{
            backgroundColor: "var(--tone-red-bg)",
            borderColor: "var(--tone-red-border)",
            color: "var(--tone-red-text)",
          }}
          className="rounded-xl border px-3.5 py-2.5 text-xs"
        >
          {error}
        </div>
      )}

      {!loading && items.length === 0 ? (
        <p className="text-xs text-[var(--text-muted)]">
          No project invariants distilled yet. Submit a false-positive rebuttal on any finding in a
          review report or reply directly on GitHub PR review comments.
        </p>
      ) : (
        <div className="space-y-3">
          {items.map((inv) => {
            const life = lifecycleLabel(inv);
            const rawStatus = (
              inv.verification_status ??
              inv.verification.verification_status ??
              inv.verification.evidence_verification?.verification_status ??
              (inv.verification.passed && !inv.verification.rejected_reason ? "VERIFIED" : "REJECTED")
            ).toUpperCase();
            const verStatus = !inv.verification.passed && rawStatus === "VERIFIED" ? "REJECTED" : rawStatus;
            const verTone = verificationTone(verStatus);
            const evMeta = inv.verification.evidence_verification;
            const failureReason =
              evMeta?.failure_reason ||
              evMeta?.unsupported_reason ||
              inv.verification.rejected_reason;
            const locations = inv.evidence_locations?.length
              ? inv.evidence_locations
              : evMeta?.evidence_locations ?? [];
            const langLabel = (inv.language || evMeta?.language || "unknown").toUpperCase();
            const showHist = Boolean(expandedHistory[inv.invariant_id]);
            const suppressions = inv.recent_suppressions ?? [];
            const auditEvents = inv.audit_history ?? [];
            const busy = busyId === inv.invariant_id;
            const canApprove = inv.verification.passed && verStatus.toUpperCase() === "VERIFIED";

            return (
              <div
                key={inv.invariant_id}
                className="space-y-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-main)] p-4 text-xs"
              >
                {/* Basic Info Header */}
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <StatusBadge label={life.label} tone={life.tone} />
                    <StatusBadge label={`Evidence: ${verStatus}`} tone={verTone} />
                    <span className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-card)] px-2 py-0.5 font-mono text-[10px] font-bold text-[var(--text-secondary)]">
                      {langLabel}
                    </span>
                    <span className="font-mono text-[11px] font-semibold text-[var(--text-main)]">
                      {inv.repo}
                    </span>
                    <span className="font-mono text-[11px] text-[var(--text-muted)]">
                      {inv.invariant_id} · PR #{inv.source_pr_number} · Score{" "}
                      {Math.round(inv.verification.faithfulness_score * 100)}%
                    </span>
                  </div>
                  <span className="text-[11px] text-[var(--text-muted)]">
                    Suppressed: <strong>{inv.suppression_count}</strong>
                  </span>
                </div>

                {/* Revalidation failure alert if code changed */}
                {inv.revalidation_required && (
                  <div
                    style={{
                      backgroundColor: "var(--tone-amber-bg)",
                      borderColor: "var(--tone-amber-border)",
                      color: "var(--tone-amber-text)",
                    }}
                    className="flex items-start gap-2 rounded-lg border px-3 py-2 text-[11px]"
                  >
                    <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                    <div>
                      <strong>Revalidation failed (finding retained fail-open):</strong>{" "}
                      {inv.invalidation_reason || "Required code guard changed in a newer PR."}
                    </div>
                  </div>
                )}

                {/* Extracted Rule & Rebuttal */}
                <div className="font-semibold text-[var(--text-main)]">{inv.extracted_rule}</div>
                <p className="text-[11px] text-[var(--text-secondary)]">
                  Developer rebuttal ({inv.source_author}): &ldquo;{inv.rationale}&rdquo;
                </p>

                {/* Scope & Verification Method Metadata */}
                <div className="flex flex-wrap gap-x-3 gap-y-1 font-mono text-[11px] text-[var(--text-muted)]">
                  <span>rules={inv.scope.rule_ids.join(", ")}</span>
                  <span>paths={inv.scope.path_patterns.join(", ")}</span>
                  {(inv.scope.symbol_pattern || evMeta?.enclosing_symbol) && (
                    <span>symbol={inv.scope.symbol_pattern || evMeta?.enclosing_symbol}</span>
                  )}
                  {inv.scope.predicate_type && <span>predicate={inv.scope.predicate_type}</span>}
                  {evMeta?.verification_method && (
                    <span>
                      method={evMeta.verification_method} ({inv.verifier_version || evMeta.verifier_version})
                    </span>
                  )}
                  {inv.source_finding_id && (
                    <span>finding={inv.source_finding_id.slice(0, 12)}</span>
                  )}
                </div>

                {/* Source Evidence Snippets */}
                {locations.length > 0 && (
                  <div className="space-y-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-card)] p-2.5">
                    <div className="text-[11px] font-semibold text-[var(--text-secondary)]">
                      Supporting Code Evidence ({locations.length})
                    </div>
                    {locations.slice(0, 3).map((loc, idx) => (
                      <div key={`${loc.file_path}:${loc.line_start}:${idx}`} className="text-[11px]">
                        <div className="font-mono text-[var(--text-muted)]">
                          {loc.file_path}:{loc.line_start}
                          {loc.line_end > loc.line_start ? `-${loc.line_end}` : ""}
                          {loc.symbol ? ` (${loc.symbol})` : ""}
                        </div>
                        {loc.snippet && (
                          <pre className="mt-0.5 overflow-x-auto rounded bg-[var(--bg-main)] px-2 py-1 font-mono text-[10px] text-[var(--text-main)]">
                            {loc.snippet}
                          </pre>
                        )}
                      </div>
                    ))}
                  </div>
                )}

                {failureReason && (
                  <div
                    style={{
                      backgroundColor: "var(--tone-red-bg)",
                      borderColor: "var(--tone-red-border)",
                      color: "var(--tone-red-text)",
                    }}
                    className="rounded-lg border px-3 py-2 text-[11px]"
                  >
                    <strong>Verification failure:</strong> {failureReason}
                  </div>
                )}

                {/* Lifecycle Timestamps */}
                <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-[var(--text-muted)]">
                  <span>Created: {formatDateTime(inv.created_at)}</span>
                  {inv.approved_at && (
                    <span>
                      Approved by {inv.approved_by || "developer"}: {formatDateTime(inv.approved_at)}
                    </span>
                  )}
                  {inv.last_validated_at && (
                    <span>Last Validated: {formatDateTime(inv.last_validated_at)}</span>
                  )}
                  {inv.expires_at && <span>Expires: {formatDateTime(inv.expires_at)}</span>}
                  {inv.source_commit_sha && (
                    <span className="font-mono">SHA: {inv.source_commit_sha.slice(0, 8)}</span>
                  )}
                </div>

                {/* Actions + History Toggle */}
                <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                  <div className="flex flex-wrap items-center gap-2">
                    {inv.status !== "active" && (
                      <button
                        type="button"
                        disabled={busy || !canApprove}
                        title={
                          canApprove
                            ? "Approve verified invariant"
                            : "Only VERIFIED invariants can be approved"
                        }
                        onClick={() => void handleDecision(inv.invariant_id, true)}
                        className="inline-flex items-center gap-1 rounded-lg bg-[var(--accent-emerald)] px-3 py-1 text-[11px] font-semibold text-white hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-50"
                      >
                        <CheckCircle2 className="h-3.5 w-3.5" />
                        Approve Invariant
                      </button>
                    )}
                    {inv.status !== "rejected" &&
                      inv.status !== "revoked" &&
                      inv.status !== "expired" && (
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => void handleDecision(inv.invariant_id, false)}
                          className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-card)] px-3 py-1 text-[11px] font-semibold text-[var(--tone-red-text)] hover:opacity-85 disabled:opacity-60"
                        >
                          <XCircle className="h-3.5 w-3.5" />
                          {inv.status === "active" ? "Revoke" : "Reject"}
                        </button>
                      )}
                  </div>

                  {(suppressions.length > 0 || auditEvents.length > 0) && (
                    <button
                      type="button"
                      onClick={() =>
                        setExpandedHistory((prev) => ({
                          ...prev,
                          [inv.invariant_id]: !showHist,
                        }))
                      }
                      className="inline-flex items-center gap-1 text-[11px] font-semibold text-[var(--text-secondary)] hover:text-[var(--text-main)]"
                    >
                      <History className="h-3.5 w-3.5" />
                      History ({suppressions.length} suppressions · {auditEvents.length} events)
                      {showHist ? (
                        <ChevronUp className="h-3.5 w-3.5" />
                      ) : (
                        <ChevronDown className="h-3.5 w-3.5" />
                      )}
                    </button>
                  )}
                </div>

                {/* Expandable Suppression & Audit History */}
                {showHist && (
                  <div className="space-y-2 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-card)] p-3 text-[11px]">
                    {suppressions.length > 0 && (
                      <div>
                        <div className="font-semibold text-[var(--text-main)]">
                          Verified Suppressions
                        </div>
                        <ul className="mt-1 space-y-1 text-[var(--text-secondary)]">
                          {suppressions.map((s, idx) => (
                            <li key={`${s.finding_fingerprint}:${idx}`} className="font-mono">
                              PR #{s.pr_number} · {s.rule_id} @ {s.file_path}:{s.line_start} [
                              {s.verification_status || "VERIFIED"}]
                              {s.source_commit_sha ? ` (${s.source_commit_sha.slice(0, 8)})` : ""} —{" "}
                              {s.reason}
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}
                    {auditEvents.length > 0 && (
                      <div>
                        <div className="font-semibold text-[var(--text-main)]">Audit Log</div>
                        <ul className="mt-1 space-y-1 text-[var(--text-secondary)]">
                          {auditEvents.map((ev, idx) => (
                            <li key={`${ev.event_type}:${idx}`}>
                              <span className="font-mono font-semibold">[{ev.event_type}]</span>{" "}
                              by {ev.actor} ({formatDateTime(ev.recorded_at)}): {ev.detail}
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}
