import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Eye,
  EyeOff,
  KeyRound,
  LogOut,
  RefreshCw,
  ShieldCheck,
} from "lucide-react";
import { ApiClientError, dashboardApi } from "../api/client";
import type { GitHubAuthSummary } from "../types/dashboard";

interface GitHubConnectCardProps {
  compact?: boolean;
  externalSyncKey?: number;
  onAuthChanged?: (summary: GitHubAuthSummary) => void;
}

type ConnectionPhase = "checking" | "disconnected" | "connecting" | "connected";

export function GitHubConnectCard({
  compact = false,
  externalSyncKey = 0,
  onAuthChanged,
}: GitHubConnectCardProps) {
  const [summary, setSummary] = useState<GitHubAuthSummary | null>(null);
  const [phase, setPhase] = useState<ConnectionPhase>("checking");
  const [formOpen, setFormOpen] = useState(true);
  const [tokenInput, setTokenInput] = useState("");
  const [showToken, setShowToken] = useState(false);
  const [clearing, setClearing] = useState(false);
  const [message, setMessage] = useState<{ text: string; tone: "success" | "warning" | "error" } | null>(
    null,
  );

  const applySummary = useCallback((next: GitHubAuthSummary) => {
    const isSessionActive = Boolean(next.session_connected ?? next.source === "custom");
    setSummary(next);
    if (isSessionActive) {
      setPhase("connected");
      setFormOpen(false);
    } else {
      setPhase("disconnected");
      setFormOpen(true);
    }
  }, []);

  const loadSnapshot = useCallback(async () => {
    try {
      const snap = await dashboardApi.getSettings();
      const next: GitHubAuthSummary = {
        configured: snap.github_auth_configured,
        source: snap.github_token_source ?? (snap.github_auth_configured ? "environment" : "none"),
        account_login: snap.github_account_login ?? null,
        session_connected: snap.github_session_connected ?? snap.github_token_source === "custom",
        server_auth_configured: snap.server_auth_configured,
        server_auth_source: snap.server_auth_source,
      };
      applySummary(next);
    } catch {
      setPhase((prev) => (prev === "checking" ? "disconnected" : prev));
    }
  }, [applySummary]);

  useEffect(() => {
    void loadSnapshot();
  }, [loadSnapshot, externalSyncKey]);

  const handleSave = async (e?: React.SyntheticEvent) => {
    e?.preventDefault();
    e?.stopPropagation();
    const cleaned = tokenInput.trim();
    if (!cleaned) {
      setMessage({ text: "Enter a GitHub personal access token first.", tone: "error" });
      return;
    }
    setPhase("connecting");
    setMessage(null);
    try {
      const next = await dashboardApi.setGitHubToken(cleaned);
      setTokenInput("");
      setShowToken(false);
      applySummary(next);
      setMessage({
        text: next.account_login
          ? `Connected GitHub account @${next.account_login}. Your accessible repositories are loading below.`
          : "GitHub token verified and connected for this browser session.",
        tone: "success",
      });
      onAuthChanged?.(next);
    } catch (err) {
      const isAlreadyConnected = Boolean(summary?.session_connected ?? summary?.source === "custom");
      setPhase(isAlreadyConnected ? "connected" : "disconnected");
      if (err instanceof ApiClientError) {
        const isTransient =
          err.status === 429 ||
          err.status === 502 ||
          err.status === 504 ||
          err.status === 0 ||
          err.errorCode === "GITHUB_RATE_LIMIT" ||
          err.errorCode === "GITHUB_TIMEOUT" ||
          err.errorCode === "NETWORK_UNAVAILABLE";
        setMessage({
          text: err.message,
          tone: isTransient ? "warning" : "error",
        });
      } else {
        setMessage({
          text: "Could not verify that GitHub token due to an unexpected error.",
          tone: "error",
        });
      }
    }
  };

  const handleClear = async () => {
    setClearing(true);
    setMessage(null);
    try {
      const next = await dashboardApi.clearGitHubToken();
      setTokenInput("");
      setShowToken(false);
      applySummary(next);
      setMessage({
        text: next.server_auth_configured
          ? "Browser session disconnected. Server default credentials remain available for automated reviews."
          : "GitHub browser session disconnected.",
        tone: "success",
      });
      onAuthChanged?.(next);
    } catch (err) {
      setMessage({
        text:
          err instanceof ApiClientError
            ? err.message
            : "Unable to clear GitHub session token.",
        tone: "error",
      });
    } finally {
      setClearing(false);
    }
  };

  const isSessionConnected = phase === "connected";
  const isConnecting = phase === "connecting";
  const serverOnly = !isSessionConnected && Boolean(summary?.server_auth_configured);

  const badgeText =
    phase === "checking"
      ? "Checking Session..."
      : isConnecting
        ? "Verifying Token..."
        : isSessionConnected && summary?.account_login
          ? `Connected as @${summary.account_login}`
          : isSessionConnected
            ? "Connected"
            : serverOnly
              ? "Not Connected (Server Default Active)"
              : "Not Connected";

  return (
    <div
      style={
        compact
          ? {
              backgroundColor: "var(--bg-card-elevated)",
              borderColor: isSessionConnected
                ? "var(--tone-emerald-border)"
                : "var(--border-subtle)",
            }
          : {
              borderTopWidth: "3px",
              borderTopColor: isSessionConnected
                ? "var(--accent-emerald)"
                : "var(--accent-amber)",
            }
      }
      className={compact ? "rounded-xl border p-4" : "rg-card p-5"}
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex items-start gap-2.5">
          <div
            style={{
              backgroundColor: isSessionConnected
                ? "var(--tone-emerald-bg)"
                : "var(--tone-amber-bg)",
              borderColor: isSessionConnected
                ? "var(--tone-emerald-border)"
                : "var(--tone-amber-border)",
              color: isSessionConnected ? "var(--accent-emerald)" : "var(--accent-amber)",
            }}
            className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border"
          >
            <KeyRound className="h-4 w-4" />
          </div>
          <div>
            <h3 className="text-sm font-bold text-[var(--text-main)]">
              GitHub Account &amp; Personal Access Token
            </h3>
            <p className="mt-0.5 text-xs text-[var(--text-secondary)]">
              {isSessionConnected
                ? "Authenticated in an isolated HttpOnly browser session. Token is held strictly in server memory and never written to disk or browser storage."
                : "Enter a classic or fine-grained GitHub PAT with read permissions (Metadata: Read, Pull requests: Read, Contents: Read — no write scopes required)."}
            </p>
          </div>
        </div>

        <span
          data-testid="github-connection-status"
          style={
            isSessionConnected
              ? {
                  backgroundColor: "var(--tone-emerald-bg)",
                  borderColor: "var(--tone-emerald-border)",
                  color: "var(--tone-emerald-text)",
                }
              : {
                  backgroundColor: "var(--tone-amber-bg)",
                  borderColor: "var(--tone-amber-border)",
                  color: "var(--tone-amber-text)",
                }
          }
          className="inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-semibold"
        >
          {isSessionConnected ? (
            <ShieldCheck className="h-3.5 w-3.5" />
          ) : (
            <AlertTriangle className="h-3.5 w-3.5" />
          )}
          {badgeText}
        </span>
      </div>

      {isSessionConnected && (
        <div className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[var(--tone-emerald-border)] bg-[var(--tone-emerald-bg)]/45 px-3.5 py-2.5 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <CheckCircle2 className="h-4 w-4 shrink-0 text-[var(--accent-emerald)]" />
            <span className="font-semibold text-[var(--text-main)]">
              {summary?.account_login
                ? `Active GitHub Session: @${summary.account_login}`
                : "Active GitHub Session"}
            </span>
            <span className="text-[var(--text-secondary)]">
              • Persists across page refreshes until disconnected or inactive timeout
            </span>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setFormOpen((v) => !v)}
              className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-card)] px-2.5 py-1 text-[11px] font-semibold text-[var(--text-secondary)] transition hover:border-[var(--border-strong)] hover:text-[var(--text-main)]"
            >
              {formOpen ? "Cancel Switch" : "Switch Account"}
            </button>
            <button
              type="button"
              onClick={() => void handleClear()}
              disabled={clearing}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-card)] px-2.5 py-1 text-[11px] font-semibold text-[var(--text-secondary)] transition hover:border-[var(--tone-red-border)] hover:text-[var(--tone-red-text)] disabled:opacity-60"
            >
              <LogOut className="h-3 w-3" />
              {clearing ? "Disconnecting..." : "Disconnect"}
            </button>
          </div>
        </div>
      )}

      {(!isSessionConnected || formOpen) && (
        <div
          role="group"
          aria-label="Connect GitHub account"
          className="mt-4 flex flex-col gap-2.5 sm:flex-row sm:items-center"
        >
          <div className="relative flex-1">
            <input
              type={showToken ? "text" : "password"}
              value={tokenInput}
              onChange={(e) => setTokenInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault();
                  e.stopPropagation();
                  void handleSave(e);
                }
              }}
              placeholder="Paste GitHub token (ghp_... or github_pat_...)"
              aria-label="GitHub personal access token"
              autoComplete="off"
              spellCheck={false}
              className="rg-input w-full py-2 pl-3 pr-9 font-mono text-xs"
            />
            <button
              type="button"
              onClick={() => setShowToken((v) => !v)}
              aria-label={showToken ? "Hide GitHub token" : "Show GitHub token"}
              className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[var(--text-muted)] hover:text-[var(--text-main)]"
            >
              {showToken ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
            </button>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            <button
              type="button"
              onClick={(e) => void handleSave(e)}
              disabled={isConnecting}
              className="rg-cta-primary inline-flex items-center gap-1.5 rounded-xl px-4 py-2 text-xs font-semibold disabled:opacity-60"
            >
              {isConnecting ? (
                <RefreshCw className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <CheckCircle2 className="h-3.5 w-3.5" />
              )}
              {isConnecting ? "Verifying..." : "Connect Account"}
            </button>
          </div>
        </div>
      )}

      {message && (
        <div
          role={message.tone === "error" ? "alert" : "status"}
          style={
            message.tone === "error"
              ? {
                  backgroundColor: "var(--alert-err-bg)",
                  borderColor: "var(--alert-err-border)",
                  color: "var(--alert-err-text)",
                }
              : message.tone === "warning"
                ? {
                    backgroundColor: "var(--alert-warn-bg)",
                    borderColor: "var(--alert-warn-border)",
                    color: "var(--alert-warn-text)",
                  }
                : {
                    backgroundColor: "var(--alert-ok-bg)",
                    borderColor: "var(--alert-ok-border)",
                    color: "var(--alert-ok-text)",
                  }
          }
          className="mt-3 rounded-xl border px-3.5 py-2 text-xs font-medium"
        >
          {message.text}
        </div>
      )}
    </div>
  );
}
