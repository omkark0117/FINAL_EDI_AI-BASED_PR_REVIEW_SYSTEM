import { useEffect, useState } from "react";
import { Lock, Moon, Palette, Sun } from "lucide-react";
import { dashboardApi } from "../api/client";
import { GitHubConnectCard } from "../components/GitHubConnectCard";
import { GitHubRepoPicker } from "../components/GitHubRepoPicker";
import { InvariantPanel } from "../components/InvariantPanel";
import type { ServerSettingsSnapshot, UserPreferences } from "../types/dashboard";

interface SettingsPageProps {
  prefs: UserPreferences;
  onUpdatePrefs: (patch: Partial<UserPreferences>) => void;
  githubAuthVersion?: number;
  onGitHubAuthChanged?: () => void;
  onSelectPrForReview?: (repo: string, prNumber: number) => void;
}

export function SettingsPage({
  prefs,
  onUpdatePrefs,
  githubAuthVersion = 0,
  onGitHubAuthChanged,
  onSelectPrForReview,
}: SettingsPageProps) {
  const [serverSnapshot, setServerSnapshot] = useState<ServerSettingsSnapshot | null>(null);
  const [selectedRepo, setSelectedRepo] = useState("");
  const [selectedPr, setSelectedPr] = useState("");

  useEffect(() => {
    dashboardApi
      .getSettings()
      .then(setServerSnapshot)
      .catch(() => setServerSnapshot(null));
  }, [githubAuthVersion]);

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold text-[var(--text-main)]">Settings</h2>
        <p className="mt-1 text-sm text-[var(--text-secondary)]">
          Customize your dashboard workspace appearance, defaults, and GitHub account token.
        </p>
      </div>

      {/* Interactive GitHub Account / Token Switcher */}
      <GitHubConnectCard
        externalSyncKey={githubAuthVersion}
        onAuthChanged={() => onGitHubAuthChanged?.()}
      />

      {/* Live Connected Account Repository Browser */}
      <section
        style={{ borderTopWidth: "3px", borderTopColor: "var(--accent-teal)" }}
        className="rg-card space-y-3 p-5"
      >
        <div>
          <h3 className="text-sm font-bold text-[var(--text-main)]">
            Connected GitHub Repositories &amp; Open Pull Requests
          </h3>
          <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
            Browse repositories accessible to your connected session, filter public or private
            repositories, and pick an open pull request to review.
          </p>
        </div>

        <GitHubRepoPicker
          mode="browser"
          repoValue={selectedRepo}
          prValue={selectedPr}
          onRepoChange={setSelectedRepo}
          onPrChange={setSelectedPr}
          authSyncKey={githubAuthVersion}
          onAuthChanged={() => onGitHubAuthChanged?.()}
          onLaunchReview={onSelectPrForReview}
        />
      </section>

      {/* Phase 3 RID: Distilled Project Invariants Review & Approval */}
      <InvariantPanel />

      {/* Browser-persisted UI settings */}
      <section
        style={{ borderTopWidth: "3px", borderTopColor: "var(--accent-amber)" }}
        className="rg-card divide-y divide-[var(--border-subtle)]"
      >
        {/* Theme */}
        <div className="flex flex-wrap items-center justify-between gap-4 p-5">
          <div>
            <h3 className="flex items-center gap-2 text-sm font-bold text-[var(--text-main)]">
              <Palette className="h-4 w-4 text-[var(--accent-violet)]" />
              Theme Preference
            </h3>
            <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
              Choose between the charcoal-plum dark center and warm ivory light theme.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              onClick={() => onUpdatePrefs({ theme: "dark" })}
              style={
                prefs.theme === "dark"
                  ? {
                      backgroundColor: "var(--tone-violet-bg)",
                      borderColor: "var(--tone-violet-border)",
                      color: "var(--tone-violet-text)",
                    }
                  : undefined
              }
              className={`inline-flex items-center gap-2 rounded-xl border px-3.5 py-2 text-xs font-semibold transition ${
                prefs.theme === "dark"
                  ? "shadow-xs"
                  : "border-[var(--border-subtle)] text-[var(--text-secondary)] hover:border-[var(--border-strong)] hover:text-[var(--text-main)]"
              }`}
            >
              <span className="h-3 w-3 rounded-full border border-violet-300 bg-[#111019]" />
              <Moon className="h-3.5 w-3.5" />
              Dark Charcoal Plum
            </button>
            <button
              type="button"
              onClick={() => onUpdatePrefs({ theme: "light" })}
              style={
                prefs.theme === "light"
                  ? {
                      backgroundColor: "var(--tone-amber-bg)",
                      borderColor: "var(--tone-amber-border)",
                      color: "var(--tone-amber-text)",
                    }
                  : undefined
              }
              className={`inline-flex items-center gap-2 rounded-xl border px-3.5 py-2 text-xs font-semibold transition ${
                prefs.theme === "light"
                  ? "shadow-xs"
                  : "border-[var(--border-subtle)] text-[var(--text-secondary)] hover:border-[var(--border-strong)] hover:text-[var(--text-main)]"
              }`}
            >
              <span className="h-3 w-3 rounded-full border border-amber-500 bg-[#F5F1E9]" />
              <Sun className="h-3.5 w-3.5" />
              Warm Light Mode
            </button>
          </div>
        </div>

        {/* Auto refresh interval */}
        <div className="flex flex-wrap items-center justify-between gap-4 p-5">
          <div>
            <h3 className="text-sm font-bold text-[var(--text-main)]">
              Dashboard Refresh Interval
            </h3>
            <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
              How frequently Overview telemetry refreshes automatically.
            </p>
          </div>
          <select
            aria-label="Dashboard refresh interval"
            value={prefs.refreshIntervalSec}
            onChange={(e) =>
              onUpdatePrefs({
                refreshIntervalSec: Number(e.target.value) as UserPreferences["refreshIntervalSec"],
              })
            }
            className="rg-input px-3 py-2 text-xs font-medium"
          >
            <option value={0}>Manual Only</option>
            <option value={15}>Every 15 seconds</option>
            <option value={30}>Every 30 seconds</option>
            <option value={60}>Every 60 seconds</option>
          </select>
        </div>

        {/* Default Review Depth */}
        <div className="flex flex-wrap items-center justify-between gap-4 p-5">
          <div>
            <h3 className="text-sm font-bold text-[var(--text-main)]">Default Review Depth</h3>
            <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
              Pre-selected analysis depth when starting a new pull request review.
            </p>
          </div>
          <select
            aria-label="Default review depth"
            value={prefs.defaultDepth}
            onChange={(e) =>
              onUpdatePrefs({
                defaultDepth: e.target.value as UserPreferences["defaultDepth"],
              })
            }
            className="rg-input px-3 py-2 text-xs font-medium"
          >
            <option value="auto">Automatic Review</option>
            <option value="A1">Quick Review</option>
            <option value="A2">Standard Review</option>
            <option value="A3">Deep AI Review</option>
          </select>
        </div>

        {/* Browser Completion Notices */}
        <div className="flex flex-wrap items-center justify-between gap-4 p-5">
          <div>
            <h3 className="text-sm font-bold text-[var(--text-main)]">
              Review Completion Banner
            </h3>
            <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
              Display an interactive notification banner when a submitted review finishes.
            </p>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={prefs.completionAlerts}
            onClick={() => onUpdatePrefs({ completionAlerts: !prefs.completionAlerts })}
            style={
              prefs.completionAlerts
                ? {
                    backgroundColor: "var(--tone-emerald-bg)",
                    borderColor: "var(--tone-emerald-border)",
                    color: "var(--tone-emerald-text)",
                  }
                : undefined
            }
            className={`rounded-full border px-4 py-1.5 text-xs font-semibold transition ${
              prefs.completionAlerts
                ? ""
                : "border-[var(--border-subtle)] bg-[var(--bg-card-elevated)] text-[var(--text-secondary)]"
            }`}
          >
            {prefs.completionAlerts ? "Enabled" : "Disabled"}
          </button>
        </div>
      </section>

      {/* Read-only Server Defaults */}
      {serverSnapshot && (
        <section
          style={{ borderTopWidth: "3px", borderTopColor: "var(--accent-emerald)" }}
          className="rg-card p-5"
        >
          <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-[var(--tone-emerald-text)]">
            <Lock className="h-3.5 w-3.5 text-[var(--accent-emerald)]" />
            Server Safety &amp; Engine Configuration (Read-Only)
          </div>
          <div className="mt-4 grid grid-cols-1 gap-4 text-xs sm:grid-cols-3">
            <div className="rg-card-soft p-3.5">
              <span className="block text-[var(--text-muted)]">Configured AI Model</span>
              <strong className="mt-1 block text-sm text-[var(--tone-violet-text)]">
                {serverSnapshot.selected_model}
              </strong>
            </div>
            <div className="rg-card-soft p-3.5">
              <span className="block text-[var(--text-muted)]">GitHub Publishing Mode</span>
              <strong className="mt-1 block text-sm text-[var(--tone-teal-text)]">
                {serverSnapshot.preview_only_mode ? "Dry-Run Preview Only" : "Live PR Comments"}
              </strong>
            </div>
            <div className="rg-card-soft p-3.5">
              <span className="block text-[var(--text-muted)]">Review Queue Capacity</span>
              <strong className="mt-1 block text-sm text-[var(--tone-emerald-text)]">
                Up to {serverSnapshot.queue_capacity} queued reviews
              </strong>
            </div>
          </div>
        </section>
      )}
    </div>
  );
}
