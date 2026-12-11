import { useCallback, useEffect, useState } from "react";
import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import { AlertTriangle, CheckCircle2, X, XCircle } from "lucide-react";
import { ApiClientError, dashboardApi } from "./api/client";
import { ReviewModal } from "./components/ReviewModal";
import { Sidebar, type NavPage } from "./components/Sidebar";
import { TopBar } from "./components/TopBar";
import { usePreferences } from "./hooks/useSettings";
import { FindingsPage } from "./pages/FindingsPage";
import { OverviewPage } from "./pages/OverviewPage";
import { PullRequestsPage } from "./pages/PullRequestsPage";
import { ReviewDetailsPage } from "./pages/ReviewDetailsPage";
import { SettingsPage } from "./pages/SettingsPage";
import { SystemStatusPage } from "./pages/SystemStatusPage";
import type { ManualReviewJob, OverviewResponse } from "./types/dashboard";

function parseInitialRoute(): { page: NavPage; selectedRunId: string | null } {
  const path = window.location.pathname;
  if (path.startsWith("/dashboard/reviews/")) {
    const rid = decodeURIComponent(path.slice("/dashboard/reviews/".length));
    return { page: "history", selectedRunId: rid || null };
  }
  if (path === "/dashboard/pull-requests") return { page: "pull-requests", selectedRunId: null };
  if (path === "/dashboard/findings") return { page: "findings", selectedRunId: null };
  if (path === "/dashboard/history") return { page: "history", selectedRunId: null };
  if (path === "/dashboard/status" || path === "/dashboard/health") {
    return { page: "status", selectedRunId: null };
  }
  if (path === "/dashboard/settings") return { page: "settings", selectedRunId: null };
  return { page: "overview", selectedRunId: null };
}

const PAGE_TITLES: Record<NavPage, string> = {
  overview: "Overview",
  "pull-requests": "Pull Requests",
  findings: "Security Findings",
  history: "Review History",
  status: "System Status",
  settings: "Settings",
};

export function App() {
  const prefersReducedMotion = useReducedMotion();
  const { prefs, updatePrefs } = usePreferences();

  const initial = parseInitialRoute();
  const [activePage, setActivePage] = useState<NavPage>(initial.page);
  const [selectedRunId, setSelectedRunId] = useState<string | null>(initial.selectedRunId);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [findingsSeverityFilter, setFindingsSeverityFilter] = useState("all");
  const [reviewModalOpen, setReviewModalOpen] = useState(false);

  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [overviewLoading, setOverviewLoading] = useState(true);
  const [overviewError, setOverviewError] = useState<string | null>(null);

  const [backendOk, setBackendOk] = useState(true);
  const [backendChecking, setBackendChecking] = useState(true);
  const [llmStatus, setLlmStatus] = useState<
    "Operational" | "Unavailable" | "Checking" | "Attention Required"
  >("Checking");

  const [activeJob, setActiveJob] = useState<ManualReviewJob | null>(null);
  const [githubAuthVersion, setGithubAuthVersion] = useState(0);
  const [prefillReviewTarget, setPrefillReviewTarget] = useState<{
    repo: string;
    prNumber: number;
  } | null>(null);
  const [toastMsg, setToastMsg] = useState<{
    text: string;
    detail?: string | null;
    tone: "success" | "warning" | "error";
    runId: string | null;
  } | null>(null);

  const refreshHeaderAndOverview = useCallback(async () => {
    setOverviewError(null);
    try {
      const [ov, st] = await Promise.all([
        dashboardApi.getOverview(),
        dashboardApi.getStatus(),
      ]);
      setOverview(ov);
      setBackendOk(true);
      const aiStat = st.components.ollama.status;
      if (
        aiStat === "Operational" ||
        aiStat === "Unavailable" ||
        aiStat === "Attention Required"
      ) {
        setLlmStatus(aiStat);
      } else {
        setLlmStatus("Unavailable");
      }
    } catch (err) {
      setBackendOk(false);
      setLlmStatus("Unavailable");
      setOverviewError(
        err instanceof ApiClientError
          ? err.message
          : "Cannot connect to ReflexiGuard backend service.",
      );
    } finally {
      setOverviewLoading(false);
      setBackendChecking(false);
    }
  }, []);

  useEffect(() => {
    void refreshHeaderAndOverview();
  }, [refreshHeaderAndOverview]);

  useEffect(() => {
    if (prefs.refreshIntervalSec <= 0) return;
    const id = window.setInterval(() => {
      void refreshHeaderAndOverview();
    }, prefs.refreshIntervalSec * 1000);
    return () => window.clearInterval(id);
  }, [prefs.refreshIntervalSec, refreshHeaderAndOverview]);

  // Poll active manual review job while queued/running
  useEffect(() => {
    if (!activeJob || (activeJob.status !== "queued" && activeJob.status !== "running")) return;
    const id = window.setInterval(async () => {
      try {
        const updated = await dashboardApi.getJobStatus(activeJob.job_id);
        setActiveJob(updated);
        if (updated.status !== "queued" && updated.status !== "running") {
          void refreshHeaderAndOverview();
          if (prefs.completionAlerts || updated.status === "failed") {
            const isFail = updated.status === "failed";
            const isPartial = updated.status === "partial";
            setToastMsg({
              text: isFail
                ? `Review of ${updated.repo}#${updated.pr_number} did not complete.`
                : isPartial
                  ? `Review of ${updated.repo}#${updated.pr_number} finished with partial coverage.`
                  : `Review of ${updated.repo}#${updated.pr_number} completed.`,
              detail: isFail ? (updated.friendly_error || updated.error) : null,
              tone: isFail ? "error" : isPartial ? "warning" : "success",
              runId: updated.run_id,
            });
          }
        }
      } catch {
        // Ignore transient poll errors
      }
    }, 2000);
    return () => window.clearInterval(id);
  }, [activeJob, prefs.completionAlerts, refreshHeaderAndOverview]);

  useEffect(() => {
    const onPop = () => {
      const next = parseInitialRoute();
      setActivePage(next.page);
      setSelectedRunId(next.selectedRunId);
    };
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);

  useEffect(() => {
    document.title = "ReflexiGuard";
  }, [activePage, selectedRunId]);

  const navigateTo = (page: NavPage) => {
    setActivePage(page);
    setSelectedRunId(null);
    const routeMap: Record<NavPage, string> = {
      overview: "/dashboard",
      "pull-requests": "/dashboard/pull-requests",
      findings: "/dashboard/findings",
      history: "/dashboard/history",
      status: "/dashboard/status",
      settings: "/dashboard/settings",
    };
    window.history.pushState({}, "", routeMap[page]);
  };

  const openRunDetail = (runId: string) => {
    setSelectedRunId(runId);
    window.history.pushState({}, "", `/dashboard/reviews/${encodeURIComponent(runId)}`);
  };

  const handleJobSubmitted = (job: ManualReviewJob) => {
    setActiveJob(job);
    navigateTo("pull-requests");
  };

  const handleGitHubAuthChanged = useCallback(() => {
    setGithubAuthVersion((v) => v + 1);
    void refreshHeaderAndOverview();
  }, [refreshHeaderAndOverview]);

  const handleSelectPrForReview = (repo: string, prNumber: number) => {
    setPrefillReviewTarget({ repo, prNumber });
    navigateTo("pull-requests");
  };

  const currentTitle = selectedRunId ? "Review Details" : PAGE_TITLES[activePage];
  const showSearch =
    !selectedRunId &&
    (activePage === "pull-requests" || activePage === "findings" || activePage === "history");

  return (
    <div className="rg-ambient-shell flex min-h-screen bg-[var(--bg-main)] text-[var(--text-main)]">
      <Sidebar
        activePage={activePage}
        collapsed={sidebarCollapsed}
        mobileOpen={mobileMenuOpen}
        onNavigate={navigateTo}
        onToggleCollapse={() => setSidebarCollapsed((c) => !c)}
        onCloseMobile={() => setMobileMenuOpen(false)}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        <TopBar
          pageTitle={currentTitle}
          searchQuery={searchQuery}
          onSearchChange={setSearchQuery}
          showSearch={showSearch}
          backendOk={backendOk}
          backendChecking={backendChecking}
          llmStatus={llmStatus}
          theme={prefs.theme}
          onToggleTheme={() =>
            updatePrefs({ theme: prefs.theme === "dark" ? "light" : "dark" })
          }
          onOpenMobileMenu={() => setMobileMenuOpen(true)}
        />

        <main className="mx-auto w-full max-w-7xl flex-1 p-4 sm:p-6 lg:p-8">
          {toastMsg && (
            <div
              role={toastMsg.tone === "error" ? "alert" : "status"}
              style={{
                backgroundColor:
                  toastMsg.tone === "error"
                    ? "var(--alert-err-bg)"
                    : toastMsg.tone === "warning"
                      ? "var(--alert-warn-bg)"
                      : "var(--alert-ok-bg)",
                borderColor:
                  toastMsg.tone === "error"
                    ? "var(--alert-err-border)"
                    : toastMsg.tone === "warning"
                      ? "var(--alert-warn-border)"
                      : "var(--alert-ok-border)",
                color:
                  toastMsg.tone === "error"
                    ? "var(--alert-err-text)"
                    : toastMsg.tone === "warning"
                      ? "var(--alert-warn-text)"
                      : "var(--alert-ok-text)",
              }}
              className="mb-5 flex flex-wrap items-start justify-between gap-3 rounded-xl border px-4 py-3 text-xs"
            >
              <div className="flex items-start gap-2.5">
                {toastMsg.tone === "error" ? (
                  <XCircle className="mt-0.5 h-4 w-4 shrink-0" />
                ) : toastMsg.tone === "warning" ? (
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                ) : (
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
                )}
                <div>
                  <div className="font-semibold">{toastMsg.text}</div>
                  {toastMsg.detail && <div className="mt-0.5 opacity-90">{toastMsg.detail}</div>}
                </div>
              </div>
              <div className="flex items-center gap-3">
                {toastMsg.runId && (
                  <button
                    type="button"
                    onClick={() => {
                      const rid = toastMsg.runId!;
                      setToastMsg(null);
                      openRunDetail(rid);
                    }}
                    className="font-semibold underline hover:opacity-80"
                  >
                    Open Report
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => setToastMsg(null)}
                  aria-label="Dismiss notification"
                  className="opacity-75 hover:opacity-100"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
            </div>
          )}

          <AnimatePresence mode="wait">
            <motion.div
              key={selectedRunId ? `detail-${selectedRunId}` : activePage}
              initial={prefersReducedMotion ? false : { opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              exit={prefersReducedMotion ? undefined : { opacity: 0, y: -4 }}
              transition={{ duration: 0.16 }}
            >
              {selectedRunId ? (
                <ReviewDetailsPage
                  runId={selectedRunId}
                  onBack={() => navigateTo(activePage)}
                />
              ) : activePage === "overview" ? (
                <OverviewPage
                  data={overview}
                  loading={overviewLoading}
                  error={overviewError}
                  onRetry={() => void refreshHeaderAndOverview()}
                  onOpenReviewModal={() => setReviewModalOpen(true)}
                  onSelectRun={openRunDetail}
                  onNavigatePullRequests={() => navigateTo("pull-requests")}
                  onFilterFindingsBySeverity={(sev) => {
                    setFindingsSeverityFilter(sev);
                    navigateTo("findings");
                  }}
                />
              ) : activePage === "pull-requests" ? (
                <PullRequestsPage
                  defaultDepth={prefs.defaultDepth}
                  searchQuery={searchQuery}
                  activeJob={activeJob}
                  onJobUpdated={setActiveJob}
                  onSelectRun={openRunDetail}
                  githubAuthVersion={githubAuthVersion}
                  onGitHubAuthChanged={handleGitHubAuthChanged}
                  prefillTarget={prefillReviewTarget}
                  onPrefillConsumed={() => setPrefillReviewTarget(null)}
                />
              ) : activePage === "findings" ? (
                <FindingsPage
                  searchQuery={searchQuery}
                  initialSeverity={findingsSeverityFilter}
                />
              ) : activePage === "history" ? (
                <PullRequestsPage
                  title="Review History"
                  subtitle="Complete chronological log of analyzed pull requests and audit reports."
                  showNewReviewForm={false}
                  defaultDepth={prefs.defaultDepth}
                  searchQuery={searchQuery}
                  activeJob={activeJob}
                  onJobUpdated={setActiveJob}
                  onSelectRun={openRunDetail}
                />
              ) : activePage === "status" ? (
                <SystemStatusPage />
              ) : (
                <SettingsPage
                  prefs={prefs}
                  onUpdatePrefs={updatePrefs}
                  githubAuthVersion={githubAuthVersion}
                  onGitHubAuthChanged={handleGitHubAuthChanged}
                  onSelectPrForReview={handleSelectPrForReview}
                />
              )}
            </motion.div>
          </AnimatePresence>
        </main>
      </div>

      <ReviewModal
        open={reviewModalOpen}
        defaultDepth={prefs.defaultDepth}
        githubAuthVersion={githubAuthVersion}
        onGitHubAuthChanged={handleGitHubAuthChanged}
        onClose={() => setReviewModalOpen(false)}
        onSubmitted={handleJobSubmitted}
      />
    </div>
  );
}
export default App;
