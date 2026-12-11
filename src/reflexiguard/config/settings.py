"""Central configuration schema validated via pydantic-settings.

Loads defaults -> optional ``reflexiguard.toml`` -> ``REFLEXIGUARD_*`` env vars.
Invalid or missing required configuration fails fast.
"""

from __future__ import annotations

import os
from contextvars import ContextVar
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr, model_validator
from pydantic_settings import (
    BaseSettings,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
    TomlConfigSettingsSource,
)

from reflexiguard.config.timeouts import TimeoutProfile

_CUSTOM_TOML_PATH: ContextVar[Path | None] = ContextVar("_CUSTOM_TOML_PATH", default=None)


def _default_db_path() -> Path:
    local_app_data = os.environ.get("LOCALAPPDATA")
    base = Path(local_app_data) if local_app_data else Path.home() / ".local" / "share"
    return base / "reflexiguard" / "reflexiguard.db"


class ResourceSettings(BaseModel):
    """Hardware watermarks and concurrency pools (calibrated from ADR-001)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    ram_low_gib: float = Field(default=1.50, gt=0.1, le=64.0)
    ram_critical_gib: float = Field(default=0.95, gt=0.1, le=32.0)
    llm_admission_headroom_gib: float = Field(default=0.50, ge=0.1, le=16.0)
    ollama_rss_soft_cap_mib: float = Field(default=3200.0, gt=256.0, le=65536.0)
    cpu_high_percent: float = Field(default=85.0, ge=10.0, le=100.0)
    cpu_high_duration_sec: float = Field(default=5.0, ge=1.0, le=60.0)
    sample_interval_sec: float = Field(default=1.5, ge=0.5, le=10.0)

    scanner_max_workers: int = Field(default=2, ge=1, le=8)
    scanner_workers_during_llm: int = Field(default=1, ge=1, le=4)
    llm_slots: int = Field(default=1, ge=1, le=2)
    llm_queue_maxsize: int = Field(default=4, ge=1, le=32)
    github_max_concurrency: int = Field(default=4, ge=1, le=16)

    @model_validator(mode="after")
    def _validate_watermarks(self) -> ResourceSettings:
        if self.ram_critical_gib >= self.ram_low_gib:
            raise ValueError("ram_critical_gib must be strictly less than ram_low_gib.")
        if self.scanner_workers_during_llm > self.scanner_max_workers:
            raise ValueError("scanner_workers_during_llm must be <= scanner_max_workers.")
        return self


class LLMSettings(BaseModel):
    """Local Ollama (or future hosted) Reviewer-LLM settings."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    provider: str = Field(default="ollama", min_length=1, max_length=64)
    base_url: str = Field(default="http://localhost:11434", min_length=1)
    model: str = Field(default="qwen2.5-coder:3b", min_length=1, max_length=128)
    deep_model: str | None = Field(default=None, max_length=128)
    default_review_depth: Literal["A0", "A1", "A2", "A3"] = "A1"
    one_resident_model_only: bool = True
    allow_model_swap: bool = False
    num_ctx: int = Field(default=4096, ge=1024, le=32768)
    num_predict: int = Field(default=300, ge=32, le=2048)
    a3_num_predict: int = Field(default=500, ge=64, le=2048)
    truncation_retry_enabled: bool = True
    truncation_max_retries: int = Field(default=1, ge=0, le=1)
    truncation_retry_num_predict: int = Field(default=600, ge=64, le=1024)
    num_thread: int = Field(default=8, ge=1, le=32)
    temperature: float = Field(default=0.0, ge=0.0, le=1.0)
    seed: int = Field(default=42, ge=0)
    keep_alive: str = Field(default="10m", min_length=1, max_length=32)
    manage_server: bool = False

    # Conservative sustained fallback rates from ADR-001 (used before SQLite calibration)
    prompt_rate_tps_fallback: float = Field(default=35.0, gt=0.1)
    gen_rate_tps_fallback: float = Field(default=7.5, gt=0.1)
    load_p95_sec_fallback: float = Field(default=7.6, ge=0.0)
    expected_model_ram_gib: float = Field(default=2.15, gt=0.1)
    deep_model_ram_gib: float = Field(default=4.80, gt=0.1)

    @model_validator(mode="after")
    def _validate_ctx(self) -> LLMSettings:
        if (
            self.num_predict >= self.num_ctx
            or self.a3_num_predict >= self.num_ctx
            or self.truncation_retry_num_predict >= self.num_ctx
        ):
            raise ValueError(
                "num_predict, a3_num_predict, and truncation_retry_num_predict "
                "must be strictly smaller than num_ctx."
            )
        return self


class BudgetSettings(BaseModel):
    """Per-PR and daily compute budgets, penalties, and incremental PR size caps."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    per_pr_cost_cap_sec: float = Field(default=480.0, gt=0.0)
    per_day_cost_cap_sec: float = Field(default=3600.0, gt=0.0)
    memory_pressure_penalty_per_gib: float = Field(default=5.0, ge=0.0)
    dollar_penalty_weight: float = Field(default=10.0, ge=0.0)
    max_files_per_pr: int = Field(default=50, ge=1, le=500)
    max_bytes_per_file: int = Field(default=500_000, ge=1024, le=10_000_000)
    max_diff_bytes: int = Field(default=1_000_000, ge=1024, le=20_000_000)
    max_findings_per_unit: int = Field(default=3, ge=1, le=20)
    a2_prompt_token_cap: int = Field(default=1200, ge=256, le=8192)
    a3_prompt_token_cap: int = Field(default=3000, ge=512, le=16384)
    enable_clang_tidy: bool = False


class StorageSettings(BaseModel):
    """SQLite WAL storage, TTL, and privacy caps."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    db_path: Path = Field(default_factory=_default_db_path)
    cache_ttl_hours: int = Field(default=168, ge=1, le=8760)
    max_evidence_chars: int = Field(default=200, ge=50, le=500)
    retrieval_max_passages: int = Field(default=3, ge=1, le=10)
    retrieval_max_tokens: int = Field(default=400, ge=64, le=2000)


class GitHubSettings(BaseModel):
    """GitHub API and human escalation settings."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    api_url: str = Field(default="https://api.github.com", min_length=1)
    escalation_label: str = Field(default="needs-human-review", min_length=1)
    codeowners_fallback: tuple[str, ...] = ()
    per_run_api_budget: int = Field(default=100, ge=5, le=2000)
    webhook_secret: SecretStr | None = None
    webhook_secret_env: str = Field(default="GITHUB_WEBHOOK_SECRET", min_length=1)
    review_posting_mode: Literal["comment_only", "policy_auto", "manual_only"] = "comment_only"
    allow_auto_approve: bool = False
    block_on_severities: tuple[str, ...] = ("CRITICAL", "HIGH")
    block_on_escalation: bool = False

    def resolve_webhook_secret(self) -> str | None:
        """Return configured webhook secret from SecretStr or environment variable."""
        if self.webhook_secret is not None:
            val = self.webhook_secret.get_secret_value().strip()
            return val or None
        raw = os.environ.get(self.webhook_secret_env, "").strip()
        return raw or None


class ServerSettings(BaseModel):
    """Local FastAPI webhook receiver and read-only dashboard server configuration."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    host: str = Field(default="127.0.0.1", min_length=1)
    port: int = Field(default=8080, ge=1, le=65535)
    max_webhook_bytes: int = Field(default=1_048_576, ge=1024, le=10_485_760)
    webhook_dry_run: bool = False
    skip_draft_prs: bool = True
    review_queue_maxsize: int = Field(default=8, ge=1, le=100)
    review_concurrency: int = Field(default=1, ge=1, le=4)


class ShipSettings(BaseModel):
    """Push gate settings for scripts/ship.py."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    target_branch: str = Field(default="v2/dev", min_length=1)
    open_pr: bool = False
    coverage_min_overall: float = Field(default=80.0, ge=0.0, le=100.0)
    coverage_min_critical: float = Field(default=90.0, ge=0.0, le=100.0)


class CategoryPrioritySettings(BaseModel):
    """User-configured relative priorities (0-100) for review category selection."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    # Security stays bounded >= 50 so deterministic security checks are never suppressed.
    security: int = Field(default=100, ge=50, le=100)
    bug: int = Field(default=85, ge=0, le=100)
    performance: int = Field(default=70, ge=0, le=100)
    maintainability: int = Field(default=60, ge=0, le=100)
    code_quality: int = Field(default=55, ge=0, le=100)
    testing: int = Field(default=45, ge=0, le=100)


class PolicySettings(BaseModel):
    """Cost-aware VOI escalation policy configuration."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    mode: Literal["manual", "auto"] = "auto"
    params_path: Path | None = None
    lambda_shadow_price: float = Field(default=0.04, ge=0.0, le=10.0)
    cold_start_min_samples: int = Field(default=200, ge=200, le=100_000)
    max_review_depth: Literal["A1", "A2", "A3"] = "A3"
    uncertain_prob_low: float = Field(default=0.35, ge=0.0, le=1.0)
    uncertain_prob_high: float = Field(default=0.65, ge=0.0, le=1.0)
    exploration_epsilon: float = Field(default=0.0, ge=0.0, le=0.25)
    category_priorities: CategoryPrioritySettings = Field(default_factory=CategoryPrioritySettings)

    @model_validator(mode="after")
    def _validate_uncertainty_band(self) -> PolicySettings:
        if self.uncertain_prob_low > self.uncertain_prob_high:
            raise ValueError("uncertain_prob_low must be <= uncertain_prob_high.")
        if self.uncertain_prob_high - self.uncertain_prob_low < 0.05:
            raise ValueError(
                "Uncertainty band (uncertain_prob_high - uncertain_prob_low) must be >= 0.05."
            )
        return self


class Settings(BaseSettings):
    """Root application settings loaded from TOML + REFLEXIGUARD_* overrides."""

    model_config = SettingsConfigDict(
        frozen=True,
        extra="forbid",
        env_prefix="REFLEXIGUARD_",
        env_nested_delimiter="__",
        toml_file="reflexiguard.toml",
    )

    timeouts: TimeoutProfile = Field(default_factory=TimeoutProfile)
    resources: ResourceSettings = Field(default_factory=ResourceSettings)
    llm: LLMSettings = Field(default_factory=LLMSettings)
    budget: BudgetSettings = Field(default_factory=BudgetSettings)
    storage: StorageSettings = Field(default_factory=StorageSettings)
    github: GitHubSettings = Field(default_factory=GitHubSettings)
    server: ServerSettings = Field(default_factory=ServerSettings)
    ship: ShipSettings = Field(default_factory=ShipSettings)
    policy: PolicySettings = Field(default_factory=PolicySettings)

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        custom_toml = _CUSTOM_TOML_PATH.get()
        toml_source = (
            TomlConfigSettingsSource(settings_cls, toml_file=custom_toml)
            if custom_toml is not None
            else TomlConfigSettingsSource(settings_cls)
        )
        return (
            init_settings,
            env_settings,
            dotenv_settings,
            toml_source,
            file_secret_settings,
        )

    @classmethod
    def from_toml(cls, path: Path, **overrides: Any) -> Settings:
        """Load settings explicitly from a given TOML file path, failing fast if missing."""
        if not path.is_file():
            raise FileNotFoundError(f"Configuration TOML file not found: {path}")
        token = _CUSTOM_TOML_PATH.set(path)
        try:
            return cls(**overrides)
        finally:
            _CUSTOM_TOML_PATH.reset(token)
