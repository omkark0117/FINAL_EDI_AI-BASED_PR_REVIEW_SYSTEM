import { useEffect, useState } from "react";
import {
  ChevronDown,
  ChevronUp,
  Cpu,
  Database,
  GitBranch,
  RefreshCw,
  Server,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { ApiClientError, dashboardApi } from "../api/client";
import { StatusBadge, formatDateTime } from "../components/Badges";
import { CircuitShieldLoader } from "../components/CircuitShieldLoader";
import { ErrorBanner } from "../components/StateBlocks";
import type { SystemComponentStatus, SystemStatusResponse } from "../types/dashboard";

const COMPONENT_META: Record<
  keyof SystemStatusResponse["components"],
  {
    Icon: React.ComponentType<{ className?: string }>;
    iconBg: string;
    iconBorder: string;
    iconColor: string;
    topBorder: string;
  }
> = {
  backend: {
    Icon: Server,
    iconBg: "var(--tone-teal-bg)",
    iconBorder: "var(--tone-teal-border)",
    iconColor: "var(--accent-teal)",
    topBorder: "var(--accent-teal)",
  },
  github: {
    Icon: GitBranch,
    iconBg: "var(--tone-emerald-bg)",
    iconBorder: "var(--tone-emerald-border)",
    iconColor: "var(--accent-emerald)",
    topBorder: "var(--accent-emerald)",
  },
  ollama: {
    Icon: Cpu,
    iconBg: "var(--tone-violet-bg)",
    iconBorder: "var(--tone-violet-border)",
    iconColor: "var(--accent-violet)",
    topBorder: "var(--accent-violet)",
  },
  model: {
    Icon: Sparkles,
    iconBg: "var(--tone-magenta-bg)",
    iconBorder: "var(--tone-magenta-border)",
    iconColor: "var(--accent-magenta)",
    topBorder: "var(--accent-magenta)",
  },
  database: {
    Icon: Database,
    iconBg: "var(--tone-amber-bg)",
    iconBorder: "var(--tone-amber-border)",
    iconColor: "var(--accent-amber)",
    topBorder: "var(--accent-amber)",
  },
  review_engine: {
    Icon: ShieldCheck,
    iconBg: "var(--tone-emerald-bg)",
    iconBorder: "var(--tone-emerald-border)",
    iconColor: "var(--accent-emerald)",
    topBorder: "var(--accent-teal)",
  },
};

export function SystemStatusPage() {
  const [data, setData] = useState<SystemStatusResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [showTech, setShowTech] = useState(false);

  const loadStatus = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await dashboardApi.getStatus();
      setData(res);
    } catch (err) {
      setError(
        err instanceof ApiClientError
          ? err.message
          : "Unable to verify system status right now.",
      );
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadStatus();
  }, []);

  if (loading && !data) {
    return <CircuitShieldLoader title="Checking System Components" rotateMessages={false} />;
  }

  const componentList: { key: keyof SystemStatusResponse["components"]; item: SystemComponentStatus }[] =
    data
      ? [
          { key: "backend", item: data.components.backend },
          { key: "github", item: data.components.github },
          { key: "ollama", item: data.components.ollama },
          { key: "model", item: data.components.model },
          { key: "database", item: data.components.database },
          { key: "review_engine", item: data.components.review_engine },
        ]
      : [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-[var(--text-main)]">System Status</h2>
          <p className="mt-1 text-sm text-[var(--text-secondary)]">
            Live operational health across the review service, GitHub integration, and local AI
            engine.
          </p>
        </div>

        <button
          type="button"
          onClick={loadStatus}
          disabled={loading}
          className="inline-flex items-center gap-2 rounded-xl border border-[var(--tone-violet-border)] bg-[var(--tone-violet-bg)] px-3.5 py-2 text-xs font-semibold text-[var(--tone-violet-text)] transition hover:opacity-85 disabled:opacity-60"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
          Refresh Status
        </button>
      </div>

      {error && <ErrorBanner message={error} onRetry={loadStatus} />}

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
        {componentList.map(({ key, item }) => {
          const meta = COMPONENT_META[key];
          const Icon = meta.Icon;
          return (
            <div
              key={key}
              style={{ borderTopWidth: "3px", borderTopColor: meta.topBorder }}
              className="rg-card flex flex-col justify-between p-5"
            >
              <div className="flex items-start justify-between gap-3">
                <div className="flex items-center gap-3">
                  <div
                    style={{
                      backgroundColor: meta.iconBg,
                      borderColor: meta.iconBorder,
                      color: meta.iconColor,
                    }}
                    className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border"
                  >
                    <Icon className="h-4 w-4" />
                  </div>
                  <h3 className="text-sm font-bold text-[var(--text-main)]">{item.name}</h3>
                </div>
                <StatusBadge label={item.status} tone={item.tone} />
              </div>
              <p className="mt-3 text-xs leading-relaxed text-[var(--text-secondary)]">
                {item.detail}
              </p>
            </div>
          );
        })}
      </div>

      {data && (
        <section className="rg-card overflow-hidden">
          <button
            type="button"
            onClick={() => setShowTech((v) => !v)}
            className="flex w-full items-center justify-between px-5 py-3.5 text-left text-xs font-semibold text-[var(--text-secondary)] transition hover:bg-[var(--bg-hover)] hover:text-[var(--text-main)]"
          >
            <span>Advanced System Diagnostics</span>
            {showTech ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
          </button>

          {showTech && (
            <div className="space-y-4 border-t border-[var(--border-subtle)] p-5 text-xs text-[var(--text-secondary)]">
              <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
                <div className="rg-card-soft p-3">
                  <span className="block font-semibold text-[var(--text-main)]">Available RAM</span>
                  <span className="mt-1 block text-sm font-bold text-[var(--tone-teal-text)]">
                    {data.technical.memory_available_gib} / {data.technical.memory_total_gib} GiB
                  </span>
                </div>
                <div className="rg-card-soft p-3">
                  <span className="block font-semibold text-[var(--text-main)]">CPU Load</span>
                  <span className="mt-1 block text-sm font-bold text-[var(--tone-violet-text)]">
                    {data.technical.cpu_percent}%
                  </span>
                </div>
                <div className="rg-card-soft p-3">
                  <span className="block font-semibold text-[var(--text-main)]">Worker Queue</span>
                  <span className="mt-1 block text-sm font-bold text-[var(--tone-emerald-text)]">
                    {data.technical.queue.queue_depth} / {data.technical.queue.queue_maxsize}
                  </span>
                </div>
                <div className="rg-card-soft p-3">
                  <span className="block font-semibold text-[var(--text-main)]">Routing Policy</span>
                  <span className="mt-1 block text-sm font-bold text-[var(--tone-amber-text)]">
                    {data.technical.policy.status} ({data.technical.policy.sample_count}/
                    {data.technical.policy.min_samples_required})
                  </span>
                </div>
              </div>

              {data.technical.recent_errors.length > 0 && (
                <div>
                  <h4 className="mb-2 font-semibold text-[var(--text-main)]">
                    Recent Sanitized Notices
                  </h4>
                  <div className="space-y-1.5">
                    {data.technical.recent_errors.map((errItem, idx) => (
                      <div
                        key={`${errItem.id}-${idx}`}
                        className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-main)] px-3 py-2"
                      >
                        <span>
                          <strong className="text-[var(--text-main)]">
                            {errItem.repo}#{errItem.pr_number}
                          </strong>{" "}
                          · {errItem.detail}
                        </span>
                        <span className="text-[var(--text-muted)]">
                          {formatDateTime(errItem.timestamp)}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </section>
      )}
    </div>
  );
}
