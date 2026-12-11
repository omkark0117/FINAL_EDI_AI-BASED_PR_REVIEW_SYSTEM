import { AlertTriangle, RefreshCw, ShieldCheck } from "lucide-react";

export function SkeletonCards({ count = 4 }: { count?: number }) {
  return (
    <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
      {Array.from({ length: count }).map((_, idx) => (
        <div
          key={idx}
          className="rg-card h-28 animate-pulse p-5"
          aria-hidden="true"
        >
          <div
            style={{ backgroundColor: "var(--skeleton-base)" }}
            className="h-3 w-28 rounded"
          />
          <div
            style={{ backgroundColor: "var(--skeleton-base)" }}
            className="mt-4 h-7 w-16 rounded"
          />
          <div
            style={{ backgroundColor: "var(--skeleton-mid)" }}
            className="mt-3 h-2.5 w-36 rounded"
          />
        </div>
      ))}
    </div>
  );
}

export function SkeletonCharts() {
  return (
    <div className="grid grid-cols-1 gap-5 lg:grid-cols-2" aria-hidden="true">
      <div className="rg-card h-72 animate-pulse p-5">
        <div
          style={{ backgroundColor: "var(--skeleton-base)" }}
          className="h-4 w-44 rounded"
        />
        <div
          style={{ backgroundColor: "var(--skeleton-mid)" }}
          className="mt-6 h-52 rounded-xl"
        />
      </div>
      <div className="rg-card h-72 animate-pulse p-5">
        <div
          style={{ backgroundColor: "var(--skeleton-base)" }}
          className="h-4 w-44 rounded"
        />
        <div
          style={{ backgroundColor: "var(--skeleton-mid)" }}
          className="mt-6 h-52 rounded-xl"
        />
      </div>
    </div>
  );
}

export function ErrorBanner({
  message,
  onRetry,
}: {
  message: string;
  onRetry?: () => void;
}) {
  return (
    <div
      role="alert"
      style={{
        backgroundColor: "var(--alert-err-bg)",
        borderColor: "var(--alert-err-border)",
        color: "var(--alert-err-text)",
      }}
      className="flex flex-wrap items-center justify-between gap-3 rounded-xl border px-4 py-3 text-sm"
    >
      <div className="flex items-center gap-2.5">
        <AlertTriangle className="h-4 w-4 shrink-0" />
        <span>{message}</span>
      </div>
      {onRetry && (
        <button
          type="button"
          onClick={onRetry}
          className="inline-flex items-center gap-1.5 rounded-lg border border-current/30 px-3 py-1.5 text-xs font-semibold transition hover:opacity-85"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Try Again
        </button>
      )}
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="rg-card flex flex-col items-center justify-center px-6 py-12 text-center">
      <div
        style={{
          backgroundColor: "var(--tone-emerald-bg)",
          borderColor: "var(--tone-emerald-border)",
          color: "var(--accent-emerald)",
        }}
        className="mb-4 flex h-12 w-12 items-center justify-center rounded-2xl border"
      >
        <ShieldCheck className="h-6 w-6" />
      </div>
      <h3 className="text-base font-semibold text-[var(--text-main)]">{title}</h3>
      <p className="mt-1.5 max-w-md text-sm text-[var(--text-muted)]">{description}</p>
      {action && <div className="mt-5">{action}</div>}
    </div>
  );
}
