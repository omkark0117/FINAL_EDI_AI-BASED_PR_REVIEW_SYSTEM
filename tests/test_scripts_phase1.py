"""Phase 1 tests for handoff generator, hook installer, and guarded ship gate."""

from __future__ import annotations

from pathlib import Path

import pytest
from scripts import install_hooks, make_handoff, ship


@pytest.mark.unit
def test_make_handoff_collects_adrs() -> None:
    adrs = make_handoff.collect_adrs()
    names = {a["file"] for a in adrs}
    assert "ADR-001-hardware-envelope.md" in names
    assert "ADR-002-external-v1-reference.md" in names
    assert "ADR-003-architecture-and-contracts.md" in names
    assert "ADR-004-benchmark-v0-and-replay.md" in names
    assert "ADR-005-dependencies-and-push-gate.md" in names


@pytest.mark.unit
def test_ship_conventional_commit_validation_and_branch() -> None:
    assert ship.check_commit_message("feat(phase1): add contracts and benchmark v0").passed
    assert not ship.check_commit_message("wip stuff").passed
    assert not ship.check_commit_message(None).passed
    assert ship.check_branch().passed


@pytest.mark.unit
def test_tracked_pre_push_hook_matches_installed_and_installs(tmp_path: Path) -> None:
    tracked = Path("scripts/hooks/pre-push")
    installed = Path(".git/hooks/pre-push")
    assert tracked.is_file()
    assert installed.is_file()
    assert tracked.read_text(encoding="utf-8") == installed.read_text(encoding="utf-8")

    fake_repo = tmp_path / "repo"
    (fake_repo / "scripts" / "hooks").mkdir(parents=True)
    (fake_repo / ".git").mkdir()
    (fake_repo / "scripts" / "hooks" / "pre-push").write_text(
        tracked.read_text(encoding="utf-8"), encoding="utf-8"
    )
    copied = install_hooks.install_hooks(repo_root=fake_repo)
    assert len(copied) == 1
    assert copied[0].read_text(encoding="utf-8") == tracked.read_text(encoding="utf-8")


@pytest.mark.unit
def test_ship_gate9_self_review_parses_findings(monkeypatch: pytest.MonkeyPatch) -> None:
    def _fake_ok(cmd: list[str]) -> tuple[int, str]:
        return 0, '{"status": "COMPLETE", "findings": []}'

    monkeypatch.setattr(ship, "_run_cmd", _fake_ok)
    ok = ship.check_self_review_a1()
    assert ok.passed

    def _fake_high(cmd: list[str]) -> tuple[int, str]:
        return (
            1,
            '{"status": "COMPLETE", "findings": [{"severity": "high", '
            '"file": "src/a.py", "line_start": 4, "rule_id": "BANDIT:B307", '
            '"evidence": "eval(x)", "message": "Avoid eval"}]}',
        )

    monkeypatch.setattr(ship, "_run_cmd", _fake_high)
    fail = ship.check_self_review_a1()
    assert not fail.passed
    assert "BANDIT:B307" in fail.detail
