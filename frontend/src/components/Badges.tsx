import {
  AlertTriangle,
  CheckCircle2,
  Flame,
  Info,
  Loader2,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react";

export function formatDateTime(ts: number | null | undefined): string {
  if (!ts || ts <= 0) return "—";
  try {
    return new Intl.DateTimeFormat(undefined, {
      month: "short",
      day: "numeric",
      year: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    }).format(new Date(ts * 1000));
  } catch {
    return "—";
  }
}

export function SeverityBadge({ severity }: { severity: string }) {
  const up = severity.toUpperCase();
  const tokenMap: Record<
    string,
    {
      bg: string;
      border: string;
      text: string;
      label: string;
      Icon: React.ComponentType<{ className?: string }>;
    }
  > = {
    CRITICAL: {
      bg: "var(--tone-red-bg)",
      border: "var(--tone-red-border)",
      text: "var(--tone-red-text)",
      label: "Critical",
      Icon: Flame,
    },
    HIGH: {
      bg: "var(--tone-orange-bg)",
      border: "var(--tone-orange-border)",
      text: "var(--tone-orange-text)",
      label: "High",
      Icon: ShieldAlert,
    },
    MEDIUM: {
      bg: "var(--tone-amber-bg)",
      border: "var(--tone-amber-border)",
      text: "var(--tone-amber-text)",
      label: "Medium",
      Icon: AlertTriangle,
    },
    LOW: {
      bg: "var(--tone-emerald-bg)",
      border: "var(--tone-emerald-border)",
      text: "var(--tone-emerald-text)",
      label: "Low",
      Icon: ShieldCheck,
    },
    INFO: {
      bg: "var(--tone-teal-bg)",
      border: "var(--tone-teal-border)",
      text: "var(--tone-teal-text)",
      label: "Info",
      Icon: Info,
    },
  };
  const cfg = tokenMap[up] ?? tokenMap.INFO;
  const Icon = cfg.Icon;

  return (
    <span
      style={{
        backgroundColor: cfg.bg,
        borderColor: cfg.border,
        color: cfg.text,
      }}
      className="inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-semibold"
    >
      <Icon className="h-3 w-3 shrink-0" />
      {cfg.label}
    </span>
  );
}

export function StatusBadge({
  label,
  tone = "info",
}: {
  label: string;
  tone?: "success" | "warning" | "danger" | "info";
}) {
  const isActiveProgress =
    tone === "info" &&
    /progress|checking|running|queued|analyzing|scanning/i.test(label);
  const map: Record<
    string,
    {
      bg: string;
      border: string;
      text: string;
      dot: string;
      Icon: React.ComponentType<{ className?: string }>;
      spin?: boolean;
    }
  > = {
    success: {
      bg: "var(--tone-emerald-bg)",
      border: "var(--tone-emerald-border)",
      text: "var(--tone-emerald-text)",
      dot: "var(--accent-emerald)",
      Icon: CheckCircle2,
    },
    warning: {
      bg: "var(--tone-amber-bg)",
      border: "var(--tone-amber-border)",
      text: "var(--tone-amber-text)",
      dot: "var(--accent-amber)",
      Icon: AlertTriangle,
    },
    danger: {
      bg: "var(--tone-red-bg)",
      border: "var(--tone-red-border)",
      text: "var(--tone-red-text)",
      dot: "var(--accent-red)",
      Icon: XCircle,
    },
    info: {
      bg: "var(--tone-violet-bg)",
      border: "var(--tone-violet-border)",
      text: "var(--tone-violet-text)",
      dot: "var(--accent-violet)",
      Icon: isActiveProgress ? Loader2 : Info,
      spin: isActiveProgress,
    },
  };
  const cfg = map[tone] ?? map.info;
  const Icon = cfg.Icon;

  return (
    <span
      style={{
        backgroundColor: cfg.bg,
        borderColor: cfg.border,
        color: cfg.text,
      }}
      className="inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-semibold"
    >
      <Icon className={`h-3 w-3 shrink-0 ${cfg.spin ? "animate-spin" : ""}`} />
      {label}
    </span>
  );
}
