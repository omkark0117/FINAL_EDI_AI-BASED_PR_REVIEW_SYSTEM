import { useEffect, useState } from "react";
import { AlertTriangle, Flame, ShieldAlert, ShieldCheck, Sparkles } from "lucide-react";
import { ApiClientError, dashboardApi } from "../api/client";
import { CircuitShieldLoader } from "../components/CircuitShieldLoader";
import { FindingCard } from "../components/FindingCard";
import { EmptyState, ErrorBanner } from "../components/StateBlocks";
import type { EnrichedFinding } from "../types/dashboard";

const SEVERITY_FILTERS = [
  {
    value: "all",
    label: "All Severities",
    bg: "var(--tone-violet-bg)",
    border: "var(--tone-violet-border)",
    text: "var(--tone-violet-text)",
    Icon: Sparkles,
  },
  {
    value: "CRITICAL",
    label: "Critical",
    bg: "var(--tone-red-bg)",
    border: "var(--tone-red-border)",
    text: "var(--tone-red-text)",
    Icon: Flame,
  },
  {
    value: "HIGH",
    label: "High",
    bg: "var(--tone-orange-bg)",
    border: "var(--tone-orange-border)",
    text: "var(--tone-orange-text)",
    Icon: ShieldAlert,
  },
  {
    value: "MEDIUM",
    label: "Medium",
    bg: "var(--tone-amber-bg)",
    border: "var(--tone-amber-border)",
    text: "var(--tone-amber-text)",
    Icon: AlertTriangle,
  },
  {
    value: "LOW",
    label: "Low",
    bg: "var(--tone-emerald-bg)",
    border: "var(--tone-emerald-border)",
    text: "var(--tone-emerald-text)",
    Icon: ShieldCheck,
  },
] as const;

export function FindingsPage({
  searchQuery,
  initialSeverity = "all",
}: {
  searchQuery: string;
  initialSeverity?: string;
}) {
  const [severity, setSeverity] = useState(initialSeverity || "all");
  const [category, setCategory] = useState("all");
  const [domain, setDomain] = useState("all");
  const [items, setItems] = useState<EnrichedFinding[]>([]);
  const [categories, setCategories] = useState<{ value: string; label: string; count: number }[]>(
    [],
  );
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setSeverity(initialSeverity || "all");
  }, [initialSeverity]);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await dashboardApi.getFindings({
        severity,
        category,
        domain,
        q: searchQuery,
      });
      if (res.error) setError(res.error);
      setItems(res.items);
      setCategories(res.categories);
    } catch (err) {
      setError(
        err instanceof ApiClientError
          ? err.message
          : "Unable to load security findings.",
      );
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, [severity, category, domain, searchQuery]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-[var(--text-main)]">Security Findings</h2>
          <p className="mt-1 text-sm text-[var(--text-secondary)]">
            Clear explanations, impacted locations, and remediation guidance from recent reviews.
          </p>
        </div>
        {!loading && (
          <span
            style={{
              backgroundColor: "var(--tone-coral-bg)",
              borderColor: "var(--tone-coral-border)",
              color: "var(--tone-coral-text)",
            }}
            className="rounded-full border px-3 py-1 text-xs font-semibold"
          >
            {items.length} {items.length === 1 ? "Finding" : "Findings"} Shown
          </span>
        )}
      </div>

      {/* Filters bar */}
      <div className="rg-card flex flex-wrap items-center justify-between gap-3 p-3.5">
        <div className="flex flex-wrap items-center gap-2">
          {SEVERITY_FILTERS.map((opt) => {
            const active = severity === opt.value;
            const Icon = opt.Icon;
            return (
              <button
                key={opt.value}
                type="button"
                onClick={() => setSeverity(opt.value)}
                style={
                  active
                    ? {
                        backgroundColor: opt.bg,
                        borderColor: opt.border,
                        color: opt.text,
                      }
                    : undefined
                }
                className={`inline-flex items-center gap-1.5 rounded-xl border px-3.5 py-1.5 text-xs font-semibold transition ${
                  active
                    ? "shadow-xs"
                    : "border-[var(--border-subtle)] text-[var(--text-secondary)] hover:border-[var(--border-strong)] hover:text-[var(--text-main)]"
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                {opt.label}
              </button>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Filter findings by domain"
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
            className="rg-input px-3 py-1.5 text-xs font-medium"
          >
            <option value="all">All Domains</option>
            <option value="security">Security</option>
            <option value="correctness">Correctness & Bugs</option>
            <option value="code_quality">General Code Quality</option>
          </select>
          <select
            aria-label="Filter findings by category"
            value={category}
            onChange={(e) => setCategory(e.target.value)}
            className="rg-input px-3 py-1.5 text-xs font-medium"
          >
            <option value="all">All Categories</option>
            {categories.map((c) => (
              <option key={c.value} value={c.value}>
                {c.label} ({c.count})
              </option>
            ))}
          </select>
        </div>
      </div>

      {error && <ErrorBanner message={error} onRetry={load} />}

      {loading ? (
        <CircuitShieldLoader compact title="Loading Security Findings" rotateMessages={false} />
      ) : items.length === 0 ? (
        <EmptyState
          title="No security findings match these filters"
          description="Clean reviews and filtered views with zero matching issues appear here."
        />
      ) : (
        <div className="space-y-3">
          {items.map((finding, idx) => (
            <FindingCard key={`${finding.id}-${idx}`} finding={finding} />
          ))}
        </div>
      )}
    </div>
  );
}
