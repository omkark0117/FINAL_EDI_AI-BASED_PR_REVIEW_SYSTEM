"""Incremental A0/A1 static analysis pipeline with per-file SQLite caching."""

from __future__ import annotations

import shutil
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from reflexiguard.analysis.incremental import (
    FileClassification,
    compute_content_sha256,
)
from reflexiguard.analysis.parsing import parse_source_units
from reflexiguard.analysis.scanners import (
    DeterministicScanner,
    ScannerContext,
    ScannerRunResult,
    ScannerStatus,
    run_scanners_parallel,
)
from reflexiguard.analysis.scanners.bandit_scanner import BanditScanner
from reflexiguard.analysis.scanners.c_cpp_scanner import CCppStaticScanner
from reflexiguard.analysis.scanners.clang_tidy_scanner import ClangTidyScanner
from reflexiguard.analysis.scanners.cppcheck_scanner import CppcheckScanner
from reflexiguard.analysis.scanners.deps_scanner import DependencyScanner
from reflexiguard.analysis.scanners.java_scanner import JavaStaticScanner
from reflexiguard.analysis.scanners.radon_scanner import RadonScanner
from reflexiguard.analysis.scanners.ruff_scanner import RuffScanner
from reflexiguard.analysis.scanners.secrets_scanner import SecretsScanner
from reflexiguard.analysis.symbols import SymbolIndex
from reflexiguard.cache.keys import CacheKeyComponents, build_cache_key, sha256_text
from reflexiguard.cache.store import SQLiteStore
from reflexiguard.config.settings import Settings
from reflexiguard.core.deadline import Deadline
from reflexiguard.core.models import (
    Arm,
    ChangedFile,
    ChangedUnit,
    Finding,
    ReviewStatus,
    SkippedTask,
    StageResult,
)
from reflexiguard.resources.manager import ResourceManager
from reflexiguard.validation.dedupe import deduplicate_findings
from reflexiguard.validation.findings import ValidatedFindingsResult, validate_findings


@dataclass(frozen=True, slots=True)
class StaticPipelineOutput:
    """Aggregated output from the deterministic A0/A1 static review pipeline."""

    scan_results: tuple[ScannerRunResult, ...]
    raw_findings: tuple[Finding, ...]
    validated: ValidatedFindingsResult
    deduped_findings: tuple[Finding, ...]
    inline_candidates: tuple[Finding, ...]
    stage_results: tuple[StageResult, ...]
    skipped_tasks: tuple[SkippedTask, ...]
    partial_reasons: tuple[str, ...]
    cache_hits: int
    cache_misses: int
    units_by_file: dict[str, list[ChangedUnit]]


def build_default_scanners(
    *,
    complexity_threshold: int = 10,
    enable_clang_tidy: bool = False,
) -> list[DeterministicScanner]:
    """Instantiate the multi-language deterministic scanner suite (Python, C, C++, Java)."""
    scanners: list[DeterministicScanner] = [
        RuffScanner(),
        BanditScanner(),
        SecretsScanner(),
        RadonScanner(complexity_threshold=complexity_threshold),
        CCppStaticScanner(complexity_threshold=complexity_threshold),
        CppcheckScanner(),
        JavaStaticScanner(complexity_threshold=complexity_threshold),
        DependencyScanner(),
    ]
    if enable_clang_tidy or shutil.which("clang-tidy") is not None:
        scanners.append(ClangTidyScanner())
    return scanners


def build_static_cache_key(
    *,
    content_hash: str,
    dep_context_hash: str,
    scanner_name: str,
    scanner_version: str,
    ruleset_version: str,
    repo_policy_hash: str = "default",
) -> str:
    """Build deterministic cache key for one (file, scanner) or manifest entry."""
    return build_cache_key(
        CacheKeyComponents(
            content_hash=content_hash,
            dep_context_hash=dep_context_hash,
            analyzer_name_version=f"{scanner_name}:{scanner_version}",
            ruleset_version=ruleset_version,
            prompt_version="static",
            model_id_digest="none",
            model_params_hash="none",
            repo_policy_hash=repo_policy_hash,
        )
    )


def _deserialize_cached_findings(payload: dict[str, Any]) -> list[Finding]:
    raw_list = payload.get("findings")
    if not isinstance(raw_list, list):
        return []
    findings: list[Finding] = []
    for item in raw_list:
        if isinstance(item, dict):
            parsed = Finding.model_validate(item)
            restored = parsed.model_copy(
                update={"trace": parsed.trace.model_copy(update={"cache_hit": True})}
            )
            findings.append(restored)
    return findings


def _scanner_applies_to_file(scanner_name: str, entry: FileClassification) -> bool:
    if entry.skip_reason is not None:
        return False
    lang = entry.file.language.lower()
    if scanner_name in {"ruff", "bandit", "radon"}:
        return entry.should_scan_code and lang == "python"
    if scanner_name in {"ccpp-static", "cppcheck", "clang-tidy"}:
        return entry.should_scan_code and lang in {"c", "cpp"}
    if scanner_name == "java-static":
        return entry.should_scan_code and lang == "java"
    if scanner_name == "detect-secrets":
        return entry.should_scan_code
    if scanner_name == "pip-audit":
        return entry.should_scan_deps
    return entry.should_scan_code


class StaticAnalysisPipeline:
    """Executes incremental Tree-sitter parsing, A0/A1 scanners, cache, validation & dedupe."""

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        store: SQLiteStore | None = None,
        resources: ResourceManager | None = None,
        symbol_index: SymbolIndex | None = None,
        scanners: Sequence[DeterministicScanner] | None = None,
        repo_policy_hash: str = "default",
    ) -> None:
        self._settings = settings or Settings()
        self._store = store
        self._resources = resources
        self._symbol_index = symbol_index
        self._scanners: list[DeterministicScanner] = (
            list(scanners)
            if scanners is not None
            else build_default_scanners(enable_clang_tidy=self._settings.budget.enable_clang_tidy)
        )
        self._repo_policy_hash = repo_policy_hash

    def _prepare_file_contexts(
        self,
        *,
        repo_slug: str,
        head_sha: str,
        classifications: Sequence[FileClassification],
        file_bytes_by_path: Mapping[str, bytes],
        patches_by_path: Mapping[str, str] | None,
        skipped_tasks: list[SkippedTask],
    ) -> tuple[
        dict[str, list[str]],
        dict[str, str],
        dict[str, ChangedFile],
        dict[str, list[ChangedUnit]],
        str,
    ]:
        file_lines_by_path: dict[str, list[str]] = {}
        content_hashes: dict[str, str] = {}
        changed_files_map: dict[str, ChangedFile] = {}
        units_by_file: dict[str, list[ChangedUnit]] = {}
        dep_hashes: list[str] = []

        for entry in classifications:
            path = entry.file.path
            changed_files_map[path] = entry.file
            if entry.skip_reason is not None:
                skipped_tasks.append(SkippedTask(task=f"file:{path}", reason=entry.skip_reason))
                continue
            raw_bytes = file_bytes_by_path.get(path)
            if raw_bytes is None:
                skipped_tasks.append(SkippedTask(task=f"file:{path}", reason="content_unavailable"))
                continue

            chash = entry.file.content_sha256 or compute_content_sha256(raw_bytes)
            content_hashes[path] = chash
            if entry.is_dependency_manifest:
                dep_hashes.append(f"{path}:{chash}")

            text = raw_bytes.decode("utf-8-sig", errors="replace").replace("\r\n", "\n")
            file_lines_by_path[path] = text.split("\n")

            patch_text = (patches_by_path or {}).get(path, "")
            units = parse_source_units(
                path,
                raw_bytes,
                language=entry.file.language,
                changed_lines=entry.file.added_lines,
                patch_text=patch_text,
            )
            units_by_file[path] = units
            if self._symbol_index is not None:
                self._symbol_index.upsert_units(path, units)
            if self._store is not None:
                ast_hash = units[0].ast_sha256 if units else None
                self._store.upsert_file_hash(
                    repo=repo_slug,
                    head_sha=head_sha,
                    path=path,
                    content_sha256=chash,
                    ast_sha256=ast_hash,
                )

        dep_context_hash = sha256_text("|".join(sorted(dep_hashes))) if dep_hashes else "no-deps"
        return (
            file_lines_by_path,
            content_hashes,
            changed_files_map,
            units_by_file,
            dep_context_hash,
        )

    def _lookup_cached_findings(
        self,
        *,
        active_classifications: Sequence[FileClassification],
        content_hashes: Mapping[str, str],
        dep_context_hash: str,
    ) -> tuple[
        int,
        int,
        list[Finding],
        dict[str, list[str]],
        dict[tuple[str, str], str],
    ]:
        cache_hits = 0
        cache_misses = 0
        cached_findings: list[Finding] = []
        uncached_by_scanner: dict[str, list[str]] = {}
        cache_keys_by_pair: dict[tuple[str, str], str] = {}

        for scanner in self._scanners:
            applicable = [
                c.file.path
                for c in active_classifications
                if _scanner_applies_to_file(scanner.name, c)
            ]
            if not applicable:
                continue

            missed_files: list[str] = []
            for path in applicable:
                eff_dep_hash = dep_context_hash if scanner.name == "pip-audit" else "none"
                ckey = build_static_cache_key(
                    content_hash=content_hashes[path],
                    dep_context_hash=eff_dep_hash,
                    scanner_name=scanner.name,
                    scanner_version=scanner.version,
                    ruleset_version=scanner.ruleset_version,
                    repo_policy_hash=self._repo_policy_hash,
                )
                cache_keys_by_pair[(scanner.name, path)] = ckey
                cached_payload = (
                    self._store.get_scan_result(ckey) if self._store is not None else None
                )
                if cached_payload is not None:
                    cache_hits += 1
                    cached_findings.extend(_deserialize_cached_findings(cached_payload))
                else:
                    cache_misses += 1
                    missed_files.append(path)
            if missed_files:
                uncached_by_scanner[scanner.name] = missed_files

        return (
            cache_hits,
            cache_misses,
            cached_findings,
            uncached_by_scanner,
            cache_keys_by_pair,
        )

    def _record_scanner_outcome(
        self,
        *,
        res: ScannerRunResult,
        arm: Arm,
        uncached_by_scanner: Mapping[str, list[str]],
        cache_keys_by_pair: Mapping[tuple[str, str], str],
        units_by_file: Mapping[str, list[ChangedUnit]],
        ttl_sec: float,
        stage_results: list[StageResult],
        skipped_tasks: list[SkippedTask],
        partial_reasons: list[str],
    ) -> None:
        stage_status = ReviewStatus.COMPLETE
        if res.status in (ScannerStatus.PARTIAL, ScannerStatus.TIMEOUT, ScannerStatus.FAILED):
            stage_status = ReviewStatus.PARTIAL
            suffix = f" ({res.reason})" if res.reason else ""
            partial_reasons.append(f"scanner:{res.scanner}:{res.status.value}{suffix}")
        elif res.status == ScannerStatus.SKIPPED:
            skipped_tasks.append(
                SkippedTask(task=f"scanner:{res.scanner}", reason=res.reason or "skipped")
            )
        elif res.status == ScannerStatus.UNSUPPORTED:
            stage_status = ReviewStatus.PARTIAL
            suffix = f" ({res.reason})" if res.reason else ""
            partial_reasons.append(f"scanner:{res.scanner}:UNSUPPORTED{suffix}")

        stage_results.append(
            StageResult(
                name=f"scanner:{res.scanner}",
                arm=arm,
                status=stage_status,
                duration_sec=res.scan.duration_sec,
                timed_out=res.scan.timed_out,
                reason=res.reason or res.scan.error,
            )
        )

        if self._store is None or res.status != ScannerStatus.SUCCESS:
            return
        findings_by_file: dict[str, list[dict[str, Any]]] = {
            p: [] for p in uncached_by_scanner.get(res.scanner, [])
        }
        for finding in res.scan.findings:
            findings_by_file.setdefault(finding.file, []).append(finding.model_dump(mode="json"))
        for path, flist in findings_by_file.items():
            stored_key = cache_keys_by_pair.get((res.scanner, path))
            if stored_key is None:
                continue
            units_for_file = units_by_file.get(path, [])
            uid = units_for_file[0].unit_id if units_for_file else path
            self._store.put_scan_result(
                cache_key=stored_key,
                unit_id=uid,
                scanner=res.scanner,
                result_payload={"findings": flist},
                ttl_sec=ttl_sec,
            )

    async def _run_uncached_scanners(
        self,
        *,
        arm: Arm,
        workdir: Path,
        active_classifications: Sequence[FileClassification],
        target_files: tuple[str, ...],
        uncached_by_scanner: Mapping[str, list[str]],
        cache_keys_by_pair: Mapping[tuple[str, str], str],
        units_by_file: Mapping[str, list[ChangedUnit]],
        deadline: Deadline | None,
        stage_results: list[StageResult],
        skipped_tasks: list[SkippedTask],
        partial_reasons: list[str],
    ) -> tuple[list[ScannerRunResult], list[Finding]]:
        if arm == Arm.A0_REUSE:
            if uncached_by_scanner:
                reason = "arm_a0_reuse_cache_miss"
                partial_reasons.append(reason)
                for sname, paths in uncached_by_scanner.items():
                    skipped_tasks.append(
                        SkippedTask(
                            task=f"scanner:{sname}", reason=f"{reason} ({len(paths)} files)"
                        )
                    )
            return [], []

        scanners_to_run = [s for s in self._scanners if s.name in uncached_by_scanner]
        if not scanners_to_run:
            return [], []

        tasks_scanners: list[DeterministicScanner] = [
            _ScopedScannerAdapter(scanner, tuple(uncached_by_scanner[scanner.name]))
            for scanner in scanners_to_run
        ]
        max_workers = self._settings.resources.scanner_max_workers
        if self._resources is not None:
            self._resources.sample_once()
            max_workers = min(max_workers, self._resources.recommended_scanner_workers())
        scan_results = await run_scanners_parallel(
            tasks_scanners,
            ScannerContext(
                workdir=workdir,
                target_files=target_files,
                classifications=tuple(active_classifications),
                deadline=deadline,
                timeouts=self._settings.timeouts,
                resources=self._resources,
            ),
            max_workers=max_workers,
        )

        fresh_findings: list[Finding] = []
        ttl_sec = float(self._settings.storage.cache_ttl_hours * 3600)
        for res in scan_results:
            fresh_findings.extend(res.scan.findings)
            self._record_scanner_outcome(
                res=res,
                arm=arm,
                uncached_by_scanner=uncached_by_scanner,
                cache_keys_by_pair=cache_keys_by_pair,
                units_by_file=units_by_file,
                ttl_sec=ttl_sec,
                stage_results=stage_results,
                skipped_tasks=skipped_tasks,
                partial_reasons=partial_reasons,
            )
        return scan_results, fresh_findings

    async def run(
        self,
        *,
        repo_slug: str,
        head_sha: str,
        workdir: Path,
        classifications: Sequence[FileClassification],
        file_bytes_by_path: Mapping[str, bytes],
        patches_by_path: Mapping[str, str] | None = None,
        arm: Arm = Arm.A1_STATIC,
        deadline: Deadline | None = None,
    ) -> StaticPipelineOutput:
        """Run static pipeline over materialized workdir files."""
        stage_results: list[StageResult] = []
        skipped_tasks: list[SkippedTask] = []
        partial_reasons: list[str] = []

        parse_start = time.monotonic()
        (
            file_lines_by_path,
            content_hashes,
            changed_files_map,
            units_by_file,
            dep_context_hash,
        ) = self._prepare_file_contexts(
            repo_slug=repo_slug,
            head_sha=head_sha,
            classifications=classifications,
            file_bytes_by_path=file_bytes_by_path,
            patches_by_path=patches_by_path,
            skipped_tasks=skipped_tasks,
        )
        stage_results.append(
            StageResult(
                name="tree_sitter_parse",
                arm=arm,
                status=ReviewStatus.COMPLETE,
                duration_sec=max(0.0, time.monotonic() - parse_start),
            )
        )

        active_classifications = [c for c in classifications if c.file.path in file_bytes_by_path]
        (
            cache_hits,
            cache_misses,
            cached_findings,
            uncached_by_scanner,
            cache_keys_by_pair,
        ) = self._lookup_cached_findings(
            active_classifications=active_classifications,
            content_hashes=content_hashes,
            dep_context_hash=dep_context_hash,
        )

        scan_results, fresh_findings = await self._run_uncached_scanners(
            arm=arm,
            workdir=workdir,
            active_classifications=active_classifications,
            target_files=tuple(file_bytes_by_path.keys()),
            uncached_by_scanner=uncached_by_scanner,
            cache_keys_by_pair=cache_keys_by_pair,
            units_by_file=units_by_file,
            deadline=deadline,
            stage_results=stage_results,
            skipped_tasks=skipped_tasks,
            partial_reasons=partial_reasons,
        )

        val_start = time.monotonic()
        raw_findings = [*cached_findings, *fresh_findings]
        validated = validate_findings(
            raw_findings,
            file_lines_by_path=file_lines_by_path,
            changed_files=changed_files_map,
            units_by_file=units_by_file,
            max_evidence_chars=self._settings.storage.max_evidence_chars,
        )
        deduped = deduplicate_findings(validated.findings)
        inline_set = {f.fingerprint for f in validated.inline_candidates}
        inline_deduped = [f for f in deduped if f.fingerprint in inline_set]
        if validated.dropped_count:
            partial_reasons.append(f"dropped_ungrounded_findings:{validated.dropped_count}")
        stage_results.append(
            StageResult(
                name="validation_dedupe",
                arm=arm,
                status=ReviewStatus.COMPLETE,
                duration_sec=max(0.0, time.monotonic() - val_start),
            )
        )

        return StaticPipelineOutput(
            scan_results=tuple(scan_results),
            raw_findings=tuple(raw_findings),
            validated=validated,
            deduped_findings=tuple(deduped),
            inline_candidates=tuple(inline_deduped),
            stage_results=tuple(stage_results),
            skipped_tasks=tuple(skipped_tasks),
            partial_reasons=tuple(partial_reasons),
            cache_hits=cache_hits,
            cache_misses=cache_misses,
            units_by_file=units_by_file,
        )


class _ScopedScannerAdapter:
    """Injects scanner-specific uncached file targets into ScannerContext."""

    def __init__(self, inner: DeterministicScanner, target_files: tuple[str, ...]) -> None:
        self._inner = inner
        self._target_files = target_files
        self.name = inner.name
        self.version = inner.version
        self.ruleset_version = inner.ruleset_version

    async def scan(self, context: ScannerContext) -> ScannerRunResult:
        scoped = ScannerContext(
            workdir=context.workdir,
            target_files=self._target_files,
            classifications=context.classifications,
            deadline=context.deadline,
            timeouts=context.timeouts,
            resources=context.resources,
        )
        return await self._inner.scan(scoped)
