import { motion, useReducedMotion } from "framer-motion";
import {
  Activity,
  ChevronLeft,
  ChevronRight,
  GitPullRequest,
  History,
  LayoutDashboard,
  Settings,
  Shield,
  ShieldAlert,
  X,
} from "lucide-react";

export type NavPage =
  | "overview"
  | "pull-requests"
  | "findings"
  | "history"
  | "status"
  | "settings";

const MENU_ITEMS: {
  id: NavPage;
  label: string;
  accentColor: string;
  activeBg: string;
  activeBorder: string;
  activeText: string;
  icon: React.ComponentType<{ className?: string }>;
}[] = [
  {
    id: "overview",
    label: "Overview",
    accentColor: "var(--accent-violet)",
    activeBg: "var(--tone-violet-bg)",
    activeBorder: "var(--tone-violet-border)",
    activeText: "var(--tone-violet-text)",
    icon: LayoutDashboard,
  },
  {
    id: "pull-requests",
    label: "Pull Requests",
    accentColor: "var(--accent-teal)",
    activeBg: "var(--tone-teal-bg)",
    activeBorder: "var(--tone-teal-border)",
    activeText: "var(--tone-teal-text)",
    icon: GitPullRequest,
  },
  {
    id: "findings",
    label: "Security Findings",
    accentColor: "var(--accent-coral)",
    activeBg: "var(--tone-coral-bg)",
    activeBorder: "var(--tone-coral-border)",
    activeText: "var(--tone-coral-text)",
    icon: ShieldAlert,
  },
  {
    id: "history",
    label: "Review History",
    accentColor: "var(--accent-magenta)",
    activeBg: "var(--tone-magenta-bg)",
    activeBorder: "var(--tone-magenta-border)",
    activeText: "var(--tone-magenta-text)",
    icon: History,
  },
  {
    id: "status",
    label: "System Status",
    accentColor: "var(--accent-emerald)",
    activeBg: "var(--tone-emerald-bg)",
    activeBorder: "var(--tone-emerald-border)",
    activeText: "var(--tone-emerald-text)",
    icon: Activity,
  },
  {
    id: "settings",
    label: "Settings",
    accentColor: "var(--accent-amber)",
    activeBg: "var(--tone-amber-bg)",
    activeBorder: "var(--tone-amber-border)",
    activeText: "var(--tone-amber-text)",
    icon: Settings,
  },
];

interface SidebarProps {
  activePage: NavPage;
  collapsed: boolean;
  mobileOpen: boolean;
  onNavigate: (page: NavPage) => void;
  onToggleCollapse: () => void;
  onCloseMobile: () => void;
}

export function Sidebar({
  activePage,
  collapsed,
  mobileOpen,
  onNavigate,
  onToggleCollapse,
  onCloseMobile,
}: SidebarProps) {
  const prefersReducedMotion = useReducedMotion();
  const widthClass = collapsed ? "w-[76px]" : "w-64";

  const navContent = (isMobile: boolean) => (
    <div className="flex h-full flex-col border-r border-[var(--border-subtle)] bg-[var(--bg-sidebar)]">
      {/* Brand header */}
      <div className="flex h-16 items-center justify-between border-b border-[var(--border-subtle)] px-4">
        <button
          type="button"
          onClick={() => {
            onNavigate("overview");
            if (isMobile) onCloseMobile();
          }}
          className="flex items-center gap-2.5 text-left focus:outline-none"
        >
          <div className="relative flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-gradient-to-br from-violet-500 via-fuchsia-500 to-emerald-400 text-white shadow-md shadow-violet-950/35">
            <Shield className="h-5 w-5" />
          </div>
          {(!collapsed || isMobile) && (
            <div className="min-w-0">
              <div className="truncate text-sm font-bold tracking-tight text-[var(--text-main)]">
                ReflexiGuard
              </div>
              <div className="truncate text-[11px] font-medium text-[var(--tone-violet-text)]">
                AI PR Security Reviewer
              </div>
            </div>
          )}
        </button>

        {isMobile ? (
          <button
            type="button"
            onClick={onCloseMobile}
            aria-label="Close navigation menu"
            className="rounded-lg p-1.5 text-[var(--text-muted)] transition hover:bg-[var(--bg-hover)] hover:text-[var(--text-main)]"
          >
            <X className="h-5 w-5" />
          </button>
        ) : (
          <button
            type="button"
            onClick={onToggleCollapse}
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            className="hidden lg:inline-flex rounded-lg p-1.5 text-[var(--text-muted)] transition hover:bg-[var(--bg-hover)] hover:text-[var(--text-main)]"
          >
            {collapsed ? (
              <ChevronRight className="h-4 w-4" />
            ) : (
              <ChevronLeft className="h-4 w-4" />
            )}
          </button>
        )}
      </div>

      {/* Navigation items */}
      <nav aria-label="Dashboard navigation" className="flex-1 space-y-1.5 p-3">
        {MENU_ITEMS.map((item) => {
          const Icon = item.icon;
          const active = activePage === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => {
                onNavigate(item.id);
                if (isMobile) onCloseMobile();
              }}
              aria-current={active ? "page" : undefined}
              title={collapsed && !isMobile ? item.label : undefined}
              style={
                active
                  ? {
                      color: item.activeText,
                      borderColor: item.activeBorder,
                    }
                  : undefined
              }
              className={`group relative flex w-full items-center gap-3 rounded-xl border px-3 py-2.5 text-sm font-medium transition-colors ${
                active
                  ? "font-semibold"
                  : "border-transparent text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-main)]"
              }`}
            >
              {active && (
                <motion.span
                  layoutId={isMobile ? "rg-mobile-nav-pill" : "rg-desktop-nav-pill"}
                  transition={
                    prefersReducedMotion
                      ? { duration: 0.01 }
                      : { type: "spring", stiffness: 380, damping: 32 }
                  }
                  style={{ backgroundColor: item.activeBg }}
                  className="pointer-events-none absolute inset-0 rounded-xl"
                />
              )}
              <span
                style={{ color: active ? item.accentColor : undefined }}
                className="relative z-10 flex shrink-0 items-center justify-center transition-transform duration-150 group-hover:scale-110"
              >
                <Icon className="h-4 w-4" />
              </span>
              {(!collapsed || isMobile) && (
                <span className="relative z-10 truncate">{item.label}</span>
              )}
            </button>
          );
        })}
      </nav>

      {(!collapsed || isMobile) && (
        <div className="border-t border-[var(--border-subtle)] px-4 py-3">
          <div className="flex items-center gap-2 text-[11px] font-medium text-[var(--text-muted)]">
            <span
              style={{ backgroundColor: "var(--accent-emerald)" }}
              className="h-2 w-2 rounded-full"
            />
            <span>Local-First Security Engine</span>
          </div>
        </div>
      )}
    </div>
  );

  return (
    <>
      {/* Desktop sidebar */}
      <aside className={`hidden shrink-0 transition-all duration-200 lg:block ${widthClass}`}>
        <div className={`fixed inset-y-0 left-0 z-20 transition-all duration-200 ${widthClass}`}>
          {navContent(false)}
        </div>
      </aside>

      {/* Mobile slide-over drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden" role="dialog" aria-modal="true">
          <div
            className="fixed inset-0 bg-[#111019]/75 backdrop-blur-xs"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <div className="relative z-10 w-64 max-w-[85vw]">{navContent(true)}</div>
        </div>
      )}
    </>
  );
}
