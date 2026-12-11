import { useEffect, useState } from "react";
import { motion, useReducedMotion } from "framer-motion";
import {
  AlertOctagon,
  ArrowRight,
  CheckCircle2,
  GitPullRequest,
  PlusCircle,
  ShieldAlert,
} from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { OverviewResponse } from "../types/dashboard";
import { StatusBadge, formatDateTime } from "../components/Badges";
import { CircuitShieldLoader } from "../components/CircuitShieldLoader";
import { EmptyState, ErrorBanner, SkeletonCards, SkeletonCharts } from "../components/StateBlocks";

const SEVERITY_COLORS: Record<string, string> = {
  CRITICAL: "#f87171",
  HIGH: "#fb923c",
  MEDIUM: "#fbbf24",
  LOW: "#34d399",
  INFO: "#2dd4bf",
};

const OTHER_CAT_COLORS = ["#2dd4bf", "#a3e635", "#a78bfa", "#fbbf24"];

function colorForCategory(category: string, label: string, idx: number): string {
  const txt = `${category} ${label}`.toLowerCase();
  if (txt.includes("sql")) return "#fb7185";
  if (txt.includes("command")) return "#fb923c";
  if (txt.includes("secret") || txt.includes("credential")) return "#e879f9";
  if (txt.includes("deserial")) return "#a78bfa";
  return OTHER_CAT_COLORS[idx % OTHER_CAT_COLORS.length];
}

function useAnimatedCount(target: number, reducedMotion: boolean | null): number {
  const [val, setVal] = useState(target);

  useEffect(() => {
    if (reducedMotion || target <= 0) {
      setVal(target);
      return;
    }
    let raf = 0;
    const start = performance.now();
    const duration = 520;
    const tick = (now: number) => {
      const progress = Math.min(1, (now - start) / duration);
      const eased = 1 - (1 - progress) ** 3;
      setVal(Math.round(target * eased));
      if (progress < 1) {
        raf = window.requestAnimationFrame(tick);
      }
    };
    raf = window.requestAnimationFrame(tick);
    return () => window.cancelAnimationFrame(raf);
  }, [target, reducedMotion]);

  return val;
}

const TOOLTIP_STYLE: React.CSSProperties = {
  backgroundColor: "var(--tooltip-bg)",
  border: "1px solid var(--tooltip-border)",
  borderRadius: "12px",
  color: "var(--tooltip-text)",
  fontSize: "12px",
  boxShadow: "0 10px 25px rgba(0, 0, 0, 0.28)",
};

interface OverviewPageProps {
  data: OverviewResponse | null;
  loading: boolean;
  error: string | null;
  onRetry: () => void;
  onOpenReviewModal: () => void;
  onSelectRun: (runId: string) => void;
  onNavigatePullRequests: () => void;
  onFilterFindingsBySeverity: (severity: string) => void;
}

export function OverviewPage({
  data,
  loading,
  error,
  onRetry,
  onOpenReviewModal,
  onSelectRun,
  onNavigatePullRequests,
  onFilterFindingsBySeverity,
}: OverviewPageProps) {
  const prefersReducedMotion = useReducedMotion();
  const [activeSlice, setActiveSlice] = useState<string | null>(null);

  const stats = data?.stats;
  const prsCount = useAnimatedCount(stats?.total_prs_reviewed ?? 0, prefersReducedMotion);
  const issuesCount = useAnimatedCount(stats?.security_issues_detected ?? 0, prefersReducedMotion);
  const criticalCount = useAnimatedCount(stats?.critical_issues ?? 0, prefersReducedMotion);
  const completedCount = useAnimatedCount(stats?.reviews_completed ?? 0, prefersReducedMotion);

  if (loading && !data) {
    return (
      <div className="space-y-6">
        <CircuitShieldLoader title="Loading ReflexiGuard Workspace" />
        <SkeletonCards />
        <SkeletonCharts />
      </div>
    );
  }

  const sevData = (data?.severity_distribution ?? []).filter((d) => d.value > 0);
  const sevTotal = sevData.reduce((acc, item) => acc + item.value, 0);
  const timeline = data?.reviews_over_time ?? [];
  const categories = data?.finding_categories ?? [];
  const recentRuns = data?.recent_runs ?? [];

  const kpiCards = [
    {
      title: "Total Pull Requests Reviewed",
      value: prsCount,
      subtitle: `Across ${stats?.total_runs ?? 0} total review runs`,
      accentColor: "var(--accent-violet)",
      iconBg: "var(--tone-violet-bg)",
      iconBorder: "var(--tone-violet-border)",
      valueColor: "var(--tone-violet-text)",
      Icon: GitPullRequest,
    },
    {
      title: "Security Issues Detected",
      value: issuesCount,
      subtitle: "Validated across analyzed pull requests",
      accentColor: "var(--accent-coral)",
      iconBg: "var(--tone-coral-bg)",
      iconBorder: "var(--tone-coral-border)",
      valueColor: "var(--tone-coral-text)",
      Icon: ShieldAlert,
    },
    {
      title: "Critical Issues",
      value: criticalCount,
      subtitle: "High-priority risks requiring attention",
      accentColor: "var(--accent-orange)",
      iconBg: "var(--tone-red-bg)",
      iconBorder: "var(--tone-red-border)",
      valueColor: "var(--tone-red-text)",
      Icon: AlertOctagon,
    },
    {
      title: "Reviews Completed",
      value: completedCount,
      subtitle: `${stats?.partial_reviews ?? 0} partial · ${stats?.failed_reviews ?? 0} failed`,
      accentColor: "var(--accent-emerald)",
      iconBg: "var(--tone-emerald-bg)",
      iconBorder: "var(--tone-emerald-border)",
      valueColor: "var(--tone-emerald-text)",
      Icon: CheckCircle2,
    },
  ];

  return (
    <div className="space-y-6">
      {error && <ErrorBanner message={error} onRetry={onRetry} />}
      {data && !data.db_available && data.error && (
        <ErrorBanner message={data.error} onRetry={onRetry} />
      )}

      {/* Direct landing header + review CTA */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold tracking-tight text-[var(--text-main)]">
            Security Overview
          </h2>
          <p className="mt-0.5 text-sm text-[var(--text-secondary)]">
            Pull request review activity, severity breakdown, and recent security runs.
          </p>
        </div>
        <button
          type="button"
          onClick={onOpenReviewModal}
          className="rg-cta-primary inline-flex items-center gap-2 rounded-xl px-5 py-2.5 text-sm font-semibold"
        >
          <PlusCircle className="h-4 w-4" />
          Review a Pull Request
        </button>
      </div>

      {/* Summary KPI cards — Violet, Coral, Orange-Red, Emerald */}
      <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {kpiCards.map((card, idx) => {
          const Icon = card.Icon;
          return (
            <motion.div
              key={card.title}
              initial={prefersReducedMotion ? false : { opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.24, delay: prefersReducedMotion ? 0 : idx * 0.05 }}
              whileHover={prefersReducedMotion ? undefined : { y: -2 }}
              style={{ borderTopWidth: "3px", borderTopColor: card.accentColor }}
              className="rg-card group p-5"
            >
              <div className="flex items-center justify-between gap-3">
                <span className="text-xs font-semibold text-[var(--text-secondary)]">
                  {card.title}
                </span>
                <div
                  style={{
                    backgroundColor: card.iconBg,
                    borderColor: card.iconBorder,
                    color: card.accentColor,
                  }}
                  className="flex h-8 w-8 shrink-0 items-center justify-center rounded-xl border transition-transform duration-150 group-hover:scale-110"
                >
                  <Icon className="h-4 w-4" />
                </div>
              </div>
              <div
                style={{ color: card.valueColor }}
                className="mt-3 text-3xl font-bold tracking-tight"
              >
                {card.value}
              </div>
              <p className="mt-1.5 text-xs text-[var(--text-muted)]">{card.subtitle}</p>
            </motion.div>
          );
        })}
      </section>

      {/* Analytics charts */}
      <section className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        {/* A. Security Findings Distribution Donut */}
        <div className="rg-card p-5">
          <div className="mb-3 flex flex-wrap items-start justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-[var(--text-main)]">
                Security Findings Distribution
              </h3>
              <p className="text-xs text-[var(--text-muted)]">
                Click any severity slice or pill to open matching findings
              </p>
            </div>
            {sevTotal > 0 && (
              <span
                style={{
                  backgroundColor: "var(--tone-coral-bg)",
                  borderColor: "var(--tone-coral-border)",
                  color: "var(--tone-coral-text)",
                }}
                className="rounded-full border px-2.5 py-0.5 text-[11px] font-semibold"
              >
                {sevTotal} Total
              </span>
            )}
          </div>
          {sevData.length === 0 ? (
            <div className="flex h-56 items-center justify-center text-xs text-[var(--text-muted)]">
              No findings recorded yet. Chart will appear after reviews detect findings.
            </div>
          ) : (
            <div className="relative h-56 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={sevData}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="50%"
                    innerRadius={56}
                    outerRadius={84}
                    paddingAngle={3}
                    onMouseEnter={(_, index) => setActiveSlice(sevData[index]?.key ?? null)}
                    onMouseLeave={() => setActiveSlice(null)}
                    onClick={(entry: { key?: string }) => {
                      if (entry?.key) onFilterFindingsBySeverity(entry.key);
                    }}
                    className="cursor-pointer outline-none"
                  >
                    {sevData.map((entry) => {
                      const dimmed = activeSlice !== null && activeSlice !== entry.key;
                      return (
                        <Cell
                          key={entry.key}
                          fill={SEVERITY_COLORS[entry.key] ?? "#a78bfa"}
                          fillOpacity={dimmed ? 0.45 : 1}
                          stroke="var(--bg-card)"
                          strokeWidth={2}
                        />
                      );
                    })}
                  </Pie>
                  <Tooltip
                    contentStyle={TOOLTIP_STYLE}
                    formatter={(value: number, name: string) => {
                      const pct = sevTotal > 0 ? Math.round((value / sevTotal) * 100) : 0;
                      return [`${value} (${pct}%)`, name];
                    }}
                  />
                </PieChart>
              </ResponsiveContainer>
              {/* Center readout */}
              <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center text-center">
                <span className="text-2xl font-bold text-[var(--text-main)]">{sevTotal}</span>
                <span className="text-[11px] font-medium text-[var(--text-muted)]">Findings</span>
              </div>
            </div>
          )}
          {sevData.length > 0 && (
            <div className="mt-2 flex flex-wrap justify-center gap-2 text-xs">
              {sevData.map((d) => {
                const pct = sevTotal > 0 ? Math.round((d.value / sevTotal) * 100) : 0;
                return (
                  <button
                    key={d.key}
                    type="button"
                    onClick={() => onFilterFindingsBySeverity(d.key)}
                    onMouseEnter={() => setActiveSlice(d.key)}
                    onMouseLeave={() => setActiveSlice(null)}
                    style={{
                      backgroundColor: "var(--bg-card-elevated)",
                      borderColor:
                        activeSlice === d.key
                          ? (SEVERITY_COLORS[d.key] ?? "var(--border-strong)")
                          : "var(--border-subtle)",
                    }}
                    className="inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs transition hover:scale-105"
                  >
                    <span
                      className="h-2.5 w-2.5 rounded-full"
                      style={{ backgroundColor: SEVERITY_COLORS[d.key] ?? "#a78bfa" }}
                    />
                    <span className="text-[var(--text-secondary)]">
                      {d.name}: <strong className="text-[var(--text-main)]">{d.value}</strong>{" "}
                      <span className="text-[var(--text-muted)]">({pct}%)</span>
                    </span>
                  </button>
                );
              })}
            </div>
          )}
        </div>

        {/* B. Review Activity (Emerald / Teal / Violet) */}
        <div className="rg-card p-5">
          <div className="mb-3">
            <h3 className="text-sm font-semibold text-[var(--text-main)]">Review Activity</h3>
            <p className="text-xs text-[var(--text-muted)]">
              Pull request reviews completed by date
            </p>
          </div>
          {timeline.length === 0 ? (
            <div className="flex h-60 items-center justify-center text-xs text-[var(--text-muted)]">
              Review activity history will populate as pull requests are analyzed.
            </div>
          ) : (
            <div className="h-60 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={timeline} margin={{ top: 10, right: 12, left: -18, bottom: 0 }}>
                  <defs>
                    <linearGradient id="rg-area-emerald-violet" x1="0" y1="0" x2="1" y2="1">
                      <stop offset="0%" stopColor="#34d399" stopOpacity={0.38} />
                      <stop offset="55%" stopColor="#2dd4bf" stopOpacity={0.22} />
                      <stop offset="100%" stopColor="#a78bfa" stopOpacity={0.04} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--chart-grid)" />
                  <XAxis
                    dataKey="date"
                    tick={{ fill: "var(--chart-axis)", fontSize: 11 }}
                    stroke="var(--border-subtle)"
                  />
                  <YAxis
                    allowDecimals={false}
                    tick={{ fill: "var(--chart-axis)", fontSize: 11 }}
                    stroke="var(--border-subtle)"
                  />
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                  <Area
                    type="monotone"
                    dataKey="reviews"
                    name="Reviews"
                    stroke="#34d399"
                    strokeWidth={2.5}
                    dot={{ r: 3.5, fill: "#a78bfa", stroke: "#34d399", strokeWidth: 1.5 }}
                    activeDot={{ r: 5.5, fill: "#2dd4bf", stroke: "#ffffff", strokeWidth: 2 }}
                    fill="url(#rg-area-emerald-violet)"
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        {/* C. Security Trend */}
        <div className="rg-card p-5">
          <div className="mb-3 flex flex-wrap items-start justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-[var(--text-main)]">Security Trend</h3>
              <p className="text-xs text-[var(--text-muted)]">
                Total findings versus critical &amp; high-priority risks over time
              </p>
            </div>
            {timeline.length === 1 && (
              <span
                style={{
                  backgroundColor: "var(--tone-amber-bg)",
                  borderColor: "var(--tone-amber-border)",
                  color: "var(--tone-amber-text)",
                }}
                className="rounded-full border px-2.5 py-0.5 text-[11px] font-medium"
              >
                Single-day baseline
              </span>
            )}
          </div>
          {timeline.length === 0 ? (
            <div className="flex h-60 items-center justify-center text-xs text-[var(--text-muted)]">
              Security issue trends will appear once review history is available.
            </div>
          ) : (
            <div className="h-60 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={timeline} margin={{ top: 10, right: 12, left: -18, bottom: 0 }}>
                  <defs>
                    <linearGradient id="rg-trend-teal" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#2dd4bf" stopOpacity={0.34} />
                      <stop offset="95%" stopColor="#2dd4bf" stopOpacity={0.02} />
                    </linearGradient>
                    <linearGradient id="rg-trend-coral" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#fb7185" stopOpacity={0.34} />
                      <stop offset="95%" stopColor="#f87171" stopOpacity={0.02} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--chart-grid)" />
                  <XAxis
                    dataKey="date"
                    tick={{ fill: "var(--chart-axis)", fontSize: 11 }}
                    stroke="var(--border-subtle)"
                  />
                  <YAxis
                    allowDecimals={false}
                    tick={{ fill: "var(--chart-axis)", fontSize: 11 }}
                    stroke="var(--border-subtle)"
                  />
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                  <Area
                    type="monotone"
                    dataKey="issues"
                    name="Total Issues"
                    stroke="#2dd4bf"
                    fill="url(#rg-trend-teal)"
                    strokeWidth={2.4}
                    dot={{ r: 3.5, fill: "#2dd4bf" }}
                  />
                  <Area
                    type="monotone"
                    dataKey="critical_high"
                    name="Critical & High"
                    stroke="#fb7185"
                    fill="url(#rg-trend-coral)"
                    strokeWidth={2.4}
                    dot={{ r: 3.5, fill: "#f87171" }}
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        {/* D. Finding Categories */}
        <div className="rg-card p-5">
          <div className="mb-3">
            <h3 className="text-sm font-semibold text-[var(--text-main)]">Finding Categories</h3>
            <p className="text-xs text-[var(--text-muted)]">
              Distribution across security and code-quality categories
            </p>
          </div>
          {categories.length === 0 ? (
            <div className="flex h-60 items-center justify-center text-xs text-[var(--text-muted)]">
              No category data available yet.
            </div>
          ) : (
            <div className="h-60 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={categories}
                  layout="vertical"
                  margin={{ top: 4, right: 18, left: 16, bottom: 0 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--chart-grid)" />
                  <XAxis
                    type="number"
                    allowDecimals={false}
                    tick={{ fill: "var(--chart-axis)", fontSize: 11 }}
                    stroke="var(--border-subtle)"
                  />
                  <YAxis
                    type="category"
                    dataKey="label"
                    width={126}
                    tick={{ fill: "var(--chart-axis)", fontSize: 11 }}
                    stroke="var(--border-subtle)"
                  />
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                  <Bar dataKey="count" name="Findings" radius={[0, 8, 8, 0]}>
                    {categories.map((cat, idx) => (
                      <Cell
                        key={cat.category}
                        fill={colorForCategory(cat.category, cat.label, idx)}
                      />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </section>

      {/* Recent Activity table */}
      <section className="rg-card overflow-hidden">
        <div className="flex items-center justify-between border-b border-[var(--border-subtle)] px-5 py-4">
          <div>
            <h3 className="text-sm font-semibold text-[var(--text-main)]">Recent Activity</h3>
            <p className="text-xs text-[var(--text-muted)]">
              Select any pull request review to inspect detected issues and remediation guidance
            </p>
          </div>
          <button
            type="button"
            onClick={onNavigatePullRequests}
            className="inline-flex items-center gap-1 rounded-lg border border-[var(--tone-violet-border)] bg-[var(--tone-violet-bg)] px-3 py-1.5 text-xs font-semibold text-[var(--tone-violet-text)] transition hover:opacity-85"
          >
            View All
            <ArrowRight className="h-3.5 w-3.5" />
          </button>
        </div>

        {recentRuns.length === 0 ? (
          <div className="p-6">
            <EmptyState
              title="No pull request reviews yet"
              description="Submit a GitHub pull request above or send a webhook delivery to see live security review reports."
              action={
                <button
                  type="button"
                  onClick={onOpenReviewModal}
                  className="rg-cta-primary rounded-xl px-4 py-2 text-xs font-semibold"
                >
                  Review a Pull Request
                </button>
              }
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-[var(--border-subtle)] bg-[var(--bg-card-elevated)]/40 text-xs uppercase text-[var(--text-muted)]">
                <tr>
                  <th className="px-5 py-3 font-semibold">Repository</th>
                  <th className="px-5 py-3 font-semibold">Pull Request</th>
                  <th className="px-5 py-3 font-semibold">Review Date</th>
                  <th className="px-5 py-3 font-semibold">Issues</th>
                  <th className="px-5 py-3 font-semibold">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-subtle)]">
                {recentRuns.map((run) => (
                  <tr
                    key={run.run_id}
                    onClick={() => onSelectRun(run.run_id)}
                    className="cursor-pointer transition hover:bg-[var(--bg-hover)]"
                  >
                    <td className="px-5 py-3.5 font-semibold text-[var(--text-main)]">{run.repo}</td>
                    <td className="px-5 py-3.5">
                      <span
                        style={{
                          backgroundColor: "var(--tone-teal-bg)",
                          borderColor: "var(--tone-teal-border)",
                          color: "var(--tone-teal-text)",
                        }}
                        className="inline-flex rounded-md border px-2 py-0.5 font-mono text-xs font-semibold"
                      >
                        #{run.pr_number}
                      </span>
                    </td>
                    <td className="px-5 py-3.5 text-xs text-[var(--text-secondary)]">
                      {formatDateTime(run.started_at)}
                    </td>
                    <td className="px-5 py-3.5 text-xs font-bold text-[var(--text-main)]">
                      {run.findings_count}
                    </td>
                    <td className="px-5 py-3.5">
                      <StatusBadge label={run.friendly_status} tone={run.tone} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
