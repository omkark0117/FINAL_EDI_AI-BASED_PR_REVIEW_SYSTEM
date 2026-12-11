import { Menu, Moon, Search, Sparkles, Sun } from "lucide-react";
import { StatusBadge } from "./Badges";

interface TopBarProps {
  pageTitle: string;
  searchQuery: string;
  onSearchChange: (val: string) => void;
  showSearch: boolean;
  backendOk: boolean;
  backendChecking: boolean;
  llmStatus: "Operational" | "Unavailable" | "Checking" | "Attention Required";
  theme: "dark" | "light";
  onToggleTheme: () => void;
  onOpenMobileMenu: () => void;
}

export function TopBar({
  pageTitle,
  searchQuery,
  onSearchChange,
  showSearch,
  backendOk,
  backendChecking,
  llmStatus,
  theme,
  onToggleTheme,
  onOpenMobileMenu,
}: TopBarProps) {
  const backendTone = backendChecking ? "info" : backendOk ? "success" : "danger";
  const backendLabel = backendChecking
    ? "Backend: Checking"
    : backendOk
      ? "Backend: Online"
      : "Backend: Offline";

  const llmTone =
    llmStatus === "Operational"
      ? "success"
      : llmStatus === "Attention Required"
        ? "warning"
        : llmStatus === "Checking"
          ? "info"
          : "danger";
  const llmLabel =
    llmStatus === "Operational"
      ? "AI Engine: Ready"
      : llmStatus === "Attention Required"
        ? "AI Engine: Attention"
        : llmStatus === "Checking"
          ? "AI Engine: Checking"
          : "AI Engine: Offline";

  return (
    <header
      style={{ backgroundColor: "color-mix(in srgb, var(--bg-main) 88%, transparent)" }}
      className="sticky top-0 z-10 flex h-16 items-center justify-between gap-3 border-b border-[var(--border-subtle)] px-4 backdrop-blur-md sm:px-6"
    >
      <div className="flex min-w-0 items-center gap-3">
        <button
          type="button"
          onClick={onOpenMobileMenu}
          aria-label="Open navigation menu"
          className="inline-flex rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-card)] p-2 text-[var(--text-secondary)] transition hover:border-[var(--border-strong)] hover:text-[var(--text-main)] lg:hidden"
        >
          <Menu className="h-4 w-4" />
        </button>
        <div className="flex min-w-0 items-center gap-2.5">
          <h1 className="truncate text-base font-bold tracking-tight text-[var(--text-main)] sm:text-lg">
            {pageTitle}
          </h1>
          <span
            style={{
              backgroundColor: "var(--tone-violet-bg)",
              borderColor: "var(--tone-violet-border)",
              color: "var(--tone-violet-text)",
            }}
            className="hidden items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-semibold xl:inline-flex"
          >
            <Sparkles className="h-3 w-3" />
            Command Center
          </span>
        </div>
      </div>

      <div className="flex items-center gap-2.5 sm:gap-3">
        {showSearch && (
          <div className="relative hidden md:block">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--accent-violet)]" />
            <input
              type="search"
              value={searchQuery}
              onChange={(e) => onSearchChange(e.target.value)}
              placeholder="Search repository, file, issue..."
              aria-label="Search reviews and findings"
              className="rg-input w-56 py-1.5 pl-8 pr-3 text-xs placeholder:text-[var(--text-muted)] lg:w-64"
            />
          </div>
        )}

        <div className="hidden items-center gap-2 sm:flex">
          <StatusBadge label={backendLabel} tone={backendTone} />
          <StatusBadge label={llmLabel} tone={llmTone} />
        </div>

        <button
          type="button"
          onClick={onToggleTheme}
          aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
          title={theme === "dark" ? "Switch to warm light theme" : "Switch to dark plum theme"}
          className="inline-flex h-9 w-9 items-center justify-center rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-card)] text-[var(--accent-amber)] transition hover:scale-105 hover:border-[var(--border-strong)]"
        >
          {theme === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4 text-[var(--accent-violet)]" />}
        </button>
      </div>
    </header>
  );
}
