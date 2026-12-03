"""Phase 1 unit tests for Settings and TimeoutProfile (ADR-001 defaults)."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from reflexiguard.config.settings import ResourceSettings, Settings
from reflexiguard.config.timeouts import TimeoutProfile


@pytest.mark.unit
def test_timeout_profile_adr001_defaults() -> None:
    tp = TimeoutProfile()
    assert tp.github_http_sec == 15.0
    assert tp.scanner_default_sec == 30.0
    assert tp.llm_stall_sec == 20.0
    assert tp.review_deadline_for_arm("A1") == 60.0
    assert tp.review_deadline_for_arm("A2") == 180.0
    assert tp.review_deadline_for_arm("A3") == 480.0
    assert tp.scanner_timeout("bandit") == 30.0


@pytest.mark.unit
def test_timeout_profile_rejects_inconsistent_bounds() -> None:
    with pytest.raises(ValidationError):
        TimeoutProfile(llm_load_sec=30.0, llm_ttft_max_sec=20.0)
    with pytest.raises(ValidationError):
        TimeoutProfile(review_deadline_a1_sec=200.0, review_deadline_a2_sec=100.0)
    with pytest.raises(ValueError):
        TimeoutProfile().review_deadline_for_arm("A9")


@pytest.mark.unit
def test_settings_env_override_and_toml_loading(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    toml_file = tmp_path / "reflexiguard.toml"
    toml_file.write_text(
        '[llm]\nmodel = "qwen2.5-coder:1.5b"\nnum_thread = 4\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("REFLEXIGUARD_LLM__NUM_THREAD", "8")
    settings = Settings.from_toml(toml_file)
    assert settings.llm.model == "qwen2.5-coder:1.5b"
    assert settings.llm.num_thread == 8
    assert settings.resources.ram_low_gib == 1.50
    assert settings.resources.ram_critical_gib == 0.95
    assert settings.ship.target_branch == "v2/dev"


@pytest.mark.unit
def test_resource_settings_rejects_inverted_watermarks() -> None:
    with pytest.raises(ValidationError):
        ResourceSettings(ram_low_gib=1.0, ram_critical_gib=1.5)
    with pytest.raises(FileNotFoundError):
        Settings.from_toml(Path("nonexistent_reflexiguard_config.toml"))
