export type ReviewStatusCode = "COMPLETE" | "PARTIAL" | "FAILED" | "IN_PROGRESS" | string;

export interface ReviewSummaryItem {
  run_id: string;
  repo: string;
  pr_number: number;
  head_sha: string;
  branch_display: string;
  status: ReviewStatusCode;
  friendly_status: string;
  headline: string;
  tone: "success" | "warning" | "danger" | "info";
  depth_code: string;
  depth_label: string;
  findings_count: number;
  critical_count: number;
  high_count: number;
  severity_counts: Record<string, number>;
  escalated_to_human: boolean;
  started_at: number;
  finished_at: number | null;
  duration_sec: number;
  limitations: string[];
  category_selection?: CategorySelectionInfo | null;
}

export interface OverviewResponse {
  db_available: boolean;
  error: string | null;
  stats: {
    total_prs_reviewed: number;
    total_runs: number;
    security_issues_detected: number;
    critical_issues: number;
    reviews_completed: number;
    partial_reviews: number;
    failed_reviews: number;
    in_progress_reviews: number;
  };
  severity_distribution: {
    key: string;
    name: string;
    value: number;
  }[];
  finding_categories: {
    category: string;
    label: string;
    count: number;
  }[];
  reviews_over_time: {
    date: string;
    reviews: number;
    issues: number;
    critical_high: number;
  }[];
  recent_runs: ReviewSummaryItem[];
  queue_status: {
    running: boolean;
    queue_depth: number;
    queue_maxsize: number;
    active_reviews: number;
    worker_count: number;
    scheduler_queue_depth: number;
    github_auth_configured?: boolean;
  };
}

export interface FindingContextLine {
  line: number;
  code: string;
  highlight: boolean;
}

export interface RelatedInvariantInfo {
  invariant_id: string;
  rule_summary: string;
  status: string;
}

export interface FindingTechnicalDetails {
  rule_id: string;
  raw_message: string;
  source: string;
  stage?: string;
  validation_status?: string;
  confidence: number | null;
  cwe: string | null;
  fingerprint: string | null;
}

export interface EnrichedFinding {
  id: string;
  title: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO" | string;
  classification: string;
  domain?: "security" | "correctness" | "code_quality" | string;
  domain_label?: string;
  category: string;
  category_label: string;
  file: string;
  line_start: number;
  line_end: number;
  explanation: string;
  problem_description?: string;
  why_it_matters: string;
  technical_impact?: string;
  suggested_correction: string;
  evidence?: string;
  context_lines?: FindingContextLine[];
  github_url?: string | null;
  stage?: string;
  validation_status?: string;
  related_invariant?: RelatedInvariantInfo | null;
  run_id?: string;
  repo?: string;
  pr_number?: number;
  reviewed_at?: number;
  technical: FindingTechnicalDetails;
}

export interface CategoryDecisionItem {
  category: string;
  label: string;
  status: "selected" | "complete" | "partial" | "deferred" | "unavailable" | string;
  priority_score: number;
  configured_priority: number;
  depth: string;
  estimated_cost_sec: number;
  finding_count: number;
  is_clean: boolean;
  reasons: string[];
}

export interface CategorySelectionInfo {
  pressure_level: string;
  budget_remaining_sec: number;
  available_ram_gib: number | null;
  estimated_llm_cost_sec: number;
  pr_files_count: number;
  pr_changed_lines: number;
  include_llm_deep: boolean;
  include_llm_testing: boolean;
  selected_categories: string[];
  deferred_categories: string[];
  unavailable_categories: string[];
  summary_reasons: string[];
  categories: CategoryDecisionItem[];
}

export type GitHubReviewEvent = "COMMENT" | "APPROVE" | "REQUEST_CHANGES";

export interface PublishStatus {
  pr_url: string | null;
  reviewed_head_sha: string;
  published_inline: number;
  failed_inline: number;
  skipped_duplicate: number;
  summary_only_count: number;
  summary_action: string;
  review_event: GitHubReviewEvent | string;
  review_action: string;
  review_id: number | null;
  review_url: string | null;
  published_at?: number | null;
  dry_run?: boolean;
  error_code?: string | null;
  error_detail?: string | null;
  published_review_events?: string[];
}

export interface PublishReviewResponse extends PublishStatus {
  dry_run: boolean;
  run_id: string;
  repo: string;
  pr_number: number;
  summary_body?: string;
}

export interface RunDetailResponse {
  review: ReviewSummaryItem;
  findings: EnrichedFinding[];
  files_reviewed: {
    path: string;
    status: string;
    language?: string;
    skip_reason?: string | null;
  }[];
  category_selection?: CategorySelectionInfo | null;
  publish_status?: PublishStatus;
  escalation: {
    escalated: boolean;
    attempted: boolean;
    succeeded: boolean;
    reasons: string[];
    errors: string[];
  };
  technical: {
    partial_reasons: string[];
    arm_distribution: Record<string, number>;
    timings: Record<string, number>;
    decisions: {
      unit_id: string;
      chosen_arm: string;
      voi: number | null;
      estimated_cost_sec: number | null;
      hard_rule_hits: string[];
      rationale: string;
    }[];
    metrics: {
      name: string;
      value: number;
    }[];
    suppressed_by_invariants?: number;
    invariant_suppressions?: {
      invariant_id: string;
      invariant_title: string;
      finding_fingerprint: string;
      rule_id: string;
      file_path: string;
      line_start: number;
      reason: string;
      verification_status?: string;
      code_fingerprint?: string;
      source_commit_sha?: string | null;
    }[];
    invariant_revalidation_failures?: {
      invariant_id: string;
      invariant_title: string;
      finding_fingerprint: string;
      rule_id: string;
      file_path: string;
      line_start: number;
      verification_status: string;
      reason: string;
      code_fingerprint?: string;
      source_commit_sha?: string | null;
    }[];
  };
}

export interface EvidenceLocationItem {
  file_path: string;
  line_start: number;
  line_end: number;
  symbol?: string | null;
  snippet?: string;
}

export interface EvidenceVerificationSummary {
  verification_status: "VERIFIED" | "REJECTED" | "INCONCLUSIVE" | "UNSUPPORTED" | string;
  language: string;
  rule_type: string;
  enclosing_symbol?: string | null;
  evidence_locations?: EvidenceLocationItem[];
  evidence_explanation?: string;
  verification_method?: string;
  confidence?: number | null;
  failure_reason?: string | null;
  unsupported_reason?: string | null;
  source_commit_sha?: string | null;
  code_fingerprint?: string;
  verifier_version?: string;
}

export interface InvariantAuditEvent {
  id?: number;
  invariant_id: string;
  repo: string;
  pr_number: number;
  event_type: string;
  actor: string;
  verification_status?: string;
  code_fingerprint?: string;
  commit_sha?: string | null;
  detail: string;
  recorded_at: number;
}

export interface InvariantSuppressionEvent {
  id?: number;
  run_id: string;
  repo: string;
  pr_number: number;
  invariant_id: string;
  finding_fingerprint: string;
  rule_id: string;
  file_path: string;
  line_start: number;
  reason: string;
  verification_status?: string;
  code_fingerprint?: string;
  source_commit_sha?: string | null;
  recorded_at: number;
}

export interface ProjectInvariantItem {
  invariant_id: string;
  repo: string;
  title: string;
  rationale: string;
  extracted_rule: string;
  source_rebuttal_id: string;
  source_finding_fingerprint: string;
  source_finding_id?: string | null;
  source_pr_number: number;
  source_author: string;
  language?: string;
  category?: string;
  status: "pending_approval" | "active" | "rejected" | "revoked" | "expired" | string;
  approved_by?: string | null;
  approved_at?: number | null;
  expires_at?: number | null;
  last_validated_at?: number | null;
  revalidation_required?: boolean;
  invalidation_reason?: string | null;
  evidence_locations?: EvidenceLocationItem[];
  evidence_fingerprint?: string;
  source_commit_sha?: string | null;
  verifier_version?: string;
  verification_status?: "VERIFIED" | "REJECTED" | "INCONCLUSIVE" | "UNSUPPORTED" | string;
  suppression_count: number;
  created_at: number;
  updated_at: number;
  recent_suppressions?: InvariantSuppressionEvent[];
  audit_history?: InvariantAuditEvent[];
  scope: {
    repo: string;
    rule_ids: string[];
    path_patterns: string[];
    languages?: string[];
    categories?: string[];
    symbol_pattern?: string | null;
    predicate_type?: string | null;
    code_substring?: string | null;
    required_guard_pattern?: string | null;
    severity_ceiling?: string;
  };
  verification: {
    passed: boolean;
    faithfulness_score: number;
    scope_safe: boolean;
    evidence_grounded: boolean;
    self_consistent: boolean;
    requires_human_approval: boolean;
    reasons: string[];
    rejected_reason?: string | null;
    verification_status?: "VERIFIED" | "REJECTED" | "INCONCLUSIVE" | "UNSUPPORTED" | string;
    evidence_verification?: EvidenceVerificationSummary | null;
  };
}

export interface RebuttalSubmissionResponse {
  accepted: boolean;
  invariant: ProjectInvariantItem | null;
  verification: ProjectInvariantItem["verification"];
}

export interface FindingsResponse {
  items: EnrichedFinding[];
  total: number;
  categories: {
    value: string;
    label: string;
    count: number;
  }[];
  domains?: {
    security: number;
    correctness?: number;
    code_quality: number;
  };
  error: string | null;
}

export interface ManualReviewJob {
  job_id: string;
  repo: string;
  pr_number: number;
  depth: string;
  status: "queued" | "running" | "completed" | "partial" | "failed" | "superseded" | string;
  step: string;
  run_id: string | null;
  error: string | null;
  friendly_error?: string | null;
  created_at: number;
  updated_at: number;
}

export interface RunsListResponse {
  items: ReviewSummaryItem[];
  active_jobs: ManualReviewJob[];
  error: string | null;
}

export interface SystemComponentStatus {
  name: string;
  status: "Operational" | "Unavailable" | "Checking" | "Attention Required" | string;
  tone: "success" | "warning" | "danger" | "info";
  detail: string;
  label?: string;
  schema_version?: number | null;
  runs_count?: number;
  deliveries_count?: number;
  installed_models?: string[];
  resident_models?: string[];
}

export interface SystemStatusResponse {
  components: {
    backend: SystemComponentStatus;
    github: SystemComponentStatus;
    ollama: SystemComponentStatus;
    model: SystemComponentStatus;
    database: SystemComponentStatus;
    review_engine: SystemComponentStatus;
  };
  technical: {
    memory_available_gib: number;
    memory_total_gib: number;
    cpu_percent: number;
    swap_used_gib: number;
    queue: OverviewResponse["queue_status"];
    policy: {
      status: string;
      version: string;
      sample_count: number;
      min_samples_required: number;
    };
    recent_errors: {
      kind: string;
      id: string;
      repo: string;
      pr_number: number;
      status: string;
      detail: string;
      timestamp: number;
    }[];
  };
}

export interface ServerSettingsSnapshot {
  default_review_depth: string;
  selected_model: string;
  preview_only_mode: boolean;
  github_auth_configured: boolean;
  github_token_source?: "custom" | "environment" | "factory" | "none" | string;
  github_account_login?: string | null;
  github_session_connected?: boolean;
  server_auth_configured?: boolean;
  server_auth_source?: string;
  queue_capacity: number;
}

export interface GitHubAuthSummary {
  configured: boolean;
  source: "custom" | "environment" | "factory" | "none" | string;
  account_login: string | null;
  session_connected?: boolean;
  server_auth_configured?: boolean;
  server_auth_source?: string;
}

export interface GitHubRepoSummary {
  full_name: string;
  name?: string;
  owner?: string;
  private: boolean;
  default_branch: string;
  description?: string | null;
  language?: string | null;
  updated_at: string;
}

export interface GitHubReposResponse {
  account_login: string | null;
  repos: GitHubRepoSummary[];
  permission_notice?: string | null;
}

export interface GitHubPullSummary {
  number: number;
  title: string;
  branch: string;
  base_branch?: string;
  state: string;
  draft?: boolean;
  updated_at?: string;
}

export interface UserPreferences {
  theme: "dark" | "light";
  refreshIntervalSec: 0 | 15 | 30 | 60;
  defaultDepth: "A1" | "A2" | "A3" | "auto";
  completionAlerts: boolean;
}
