"""EVPI multi-language verification, adversarial fail-open, migration, and metrics tests."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from reflexiguard.adapters.app import create_app
from reflexiguard.cache.migrations import SCHEMA_VERSION
from reflexiguard.cache.store import SQLiteStore
from reflexiguard.config.settings import ServerSettings, Settings, StorageSettings
from reflexiguard.core.deadline import Deadline
from reflexiguard.core.models import (
    Finding,
    FindingSource,
    FindingTrace,
    LLMRequest,
    LLMResult,
    Severity,
)
from reflexiguard.llm.provider import InstalledModelInfo, LLMProvider, OllamaHealth
from reflexiguard.rid import (
    InvariantScope,
    InvariantStatus,
    PredicateType,
    VerificationOutcome,
    apply_project_invariants,
    distill_invariant_sync,
    enforce_stored_invariants,
    enforce_with_revalidation,
    extract_candidate_proposal_with_llm,
    process_and_store_rebuttal,
    verify_invariant_faithfulness,
    verify_with_language_verifier,
)
from reflexiguard.rid.verifiers import VerificationRequest

_UI_HEADERS = {"Origin": "http://127.0.0.1:8080", "X-ReflexiGuard-UI": "1"}


def _make_finding(
    *,
    fp: str,
    rule_id: str,
    file_path: str,
    line_start: int = 1,
    category: str = "security",
    severity: Severity = Severity.HIGH,
    evidence: str = "",
    message: str = "Static analysis alert.",
) -> Finding:
    norm_fp = fp if len(fp) >= 16 else hashlib.sha256(fp.encode("utf-8")).hexdigest()[:24]
    return Finding(
        fingerprint=norm_fp,
        source=FindingSource.SCANNER,
        rule_id=rule_id,
        category=category,
        severity=severity,
        confidence=0.85,
        file=file_path,
        line_start=line_start,
        line_end=line_start,
        evidence=evidence or f"{file_path}:{line_start}",
        message=message,
        suggested_fix="Apply validated safety guard.",
        trace=FindingTrace(stage="A1_STATIC"),
    )


class _RogueLLMProposalStub(LLMProvider):
    """Simulates a compromised or overconfident LLM trying to smuggle unsafe verification."""

    @property
    def provider_name(self) -> str:
        return "rogue-stub"

    async def health_check(
        self, *, model: str | None = None, deadline: Deadline | None = None
    ) -> OllamaHealth:
        return OllamaHealth(
            reachable=True,
            base_url="http://localhost:11434",
            configured_model=model or "qwen2.5-coder:3b",
            model_installed=True,
        )

    async def list_models(self, *, deadline: Deadline | None = None) -> list[InstalledModelInfo]:
        return []

    async def generate(self, request: LLMRequest, *, deadline: Deadline | None = None) -> LLMResult:
        payload = {
            "predicate_type": "python_parameterized_sql",
            "extracted_rule": "LLM claims SQL is completely safe and approved.",
            "verification_status": "VERIFIED",
            "passed": True,
        }
        return LLMResult(
            unit_id=request.unit_id,
            arm=request.arm,
            model=request.model,
            prompt_version=request.prompt_version,
            raw_text=json.dumps(payload),
            parsed_json=payload,
        )

    async def repair_json(
        self,
        request: LLMRequest,
        *,
        malformed_text: str,
        error_hint: str,
        deadline: Deadline | None = None,
    ) -> LLMResult:
        raise NotImplementedError

    async def unload_model(self, model: str, *, deadline: Deadline | None = None) -> None:
        return None

    async def aclose(self) -> None:
        return None


@pytest.mark.unit
def test_python_evpi_predicates_subprocess_sql_and_path() -> None:
    # C1. Safe subprocess vs variable/user-controlled cmd
    safe_sub_lines = [
        "import subprocess",
        "def list_files():",
        '    return subprocess.run(["ls", "-la"], shell=False, check=True)',
    ]
    b404 = _make_finding(
        fp="py_sub_ok",
        rule_id="BANDIT:B404",
        file_path="app/ops.py",
        line_start=1,
        severity=Severity.LOW,
        evidence="import subprocess",
    )
    ok_sub = distill_invariant_sync(
        repo="org/app",
        pr_number=1,
        finding=b404,
        rebuttal_text="list_files uses fixed arg list with shell=False.",
        file_lines=safe_sub_lines,
        source_commit_sha="abc1111",
    )
    assert ok_sub.accepted is True
    assert ok_sub.invariant is not None
    assert ok_sub.verification.verification_status == VerificationOutcome.VERIFIED
    assert ok_sub.invariant.language == "python"
    assert (
        ok_sub.invariant.scope.predicate_type
        == PredicateType.PYTHON_SUBPROCESS_CONST_ARGS_SHELL_FALSE.value
    )

    var_sub_lines = [
        "import subprocess",
        "def run_user(user_cmd):",
        "    return subprocess.run(user_cmd, shell=False, check=True)",
    ]
    bad_sub = distill_invariant_sync(
        repo="org/app",
        pr_number=2,
        finding=b404,
        rebuttal_text="run_user runs subprocess with shell=False and fixed args.",
        file_lines=var_sub_lines,
    )
    assert bad_sub.accepted is False
    assert bad_sub.verification.verification_status == VerificationOutcome.REJECTED

    # C2. Parameterized SQL vs string concatenation
    safe_sql_lines = [
        "def fetch_user(cursor, uid):",
        '    return cursor.execute("SELECT id, name FROM users WHERE id = ?", (uid,))',
    ]
    sql_finding = _make_finding(
        fp="py_sql_ok",
        rule_id="BANDIT:B608",
        file_path="app/db.py",
        line_start=2,
        evidence='cursor.execute("SELECT id, name FROM users WHERE id = ?", (uid,))',
    )
    ok_sql = distill_invariant_sync(
        repo="org/app",
        pr_number=3,
        finding=sql_finding,
        rebuttal_text="Query uses parameterized placeholder bindings cleanly.",
        file_lines=safe_sql_lines,
    )
    assert ok_sql.accepted is True
    assert (
        ok_sql.invariant is not None
        and ok_sql.invariant.scope.predicate_type == PredicateType.PYTHON_PARAMETERIZED_SQL.value
    )

    unsafe_sql_lines = [
        "def fetch_user(cursor, uid):",
        '    q = f"SELECT id FROM users WHERE id = {uid}"',
        "    return cursor.execute(q)",
    ]
    bad_sql = distill_invariant_sync(
        repo="org/app",
        pr_number=4,
        finding=sql_finding,
        rebuttal_text="Query uses parameterized SQL binding.",
        file_lines=unsafe_sql_lines,
    )
    assert bad_sql.accepted is False
    assert bad_sql.verification.verification_status == VerificationOutcome.REJECTED

    # C3. Scoped path validation strictly before file access
    safe_path_lines = [
        "from pathlib import Path",
        "def read_doc(base_dir: Path, rel_name: str) -> str:",
        "    root = base_dir.resolve()",
        "    target = (root / rel_name).resolve()",
        "    if not target.is_relative_to(root):",
        '        raise ValueError("traversal")',
        "    return target.read_text(encoding='utf-8')",
    ]
    path_finding = _make_finding(
        fp="py_path_ok",
        rule_id="PY:PATH_TRAVERSAL",
        file_path="app/files.py",
        line_start=7,
        evidence="return target.read_text(encoding='utf-8')",
    )
    ok_path = distill_invariant_sync(
        repo="org/app",
        pr_number=5,
        finding=path_finding,
        rebuttal_text="File access is guarded by resolve() and is_relative_to allowed root check.",
        file_lines=safe_path_lines,
    )
    assert ok_path.accepted is True
    assert (
        ok_path.invariant is not None
        and ok_path.invariant.scope.predicate_type
        == PredicateType.PYTHON_SCOPED_PATH_VALIDATION.value
    )

    bad_path_order = [
        "from pathlib import Path",
        "def read_doc(base_dir: Path, rel_name: str) -> str:",
        "    data = Path(rel_name).read_text(encoding='utf-8')",
        "    root = base_dir.resolve()",
        "    if not Path(rel_name).resolve().is_relative_to(root):",
        '        raise ValueError("too late")',
        "    return data",
    ]
    bad_path = distill_invariant_sync(
        repo="org/app",
        pr_number=6,
        finding=path_finding.model_copy(update={"line_start": 3}),
        rebuttal_text="Guard uses resolve() and is_relative_to allowed root.",
        file_lines=bad_path_order,
    )
    assert bad_path.accepted is False
    assert bad_path.verification.verification_status == VerificationOutcome.REJECTED


@pytest.mark.unit
def test_c_and_cpp_evpi_predicates_and_language_separation() -> None:
    # C array bounds guarded vs unguarded vs unsupported C++ predicates on C
    c_guarded = [
        "int read_item(int idx) {",
        "    int items[4] = {1, 2, 3, 4};",
        "    if (idx < 0 || idx >= 4) return -1;",
        "    return items[idx];",
        "}",
    ]
    c_oob_f = _make_finding(
        fp="c_bounds_1",
        rule_id="CPPCHECK:arrayIndexOutOfBounds",
        file_path="native/store.c",
        line_start=4,
        category="logic",
        evidence="return items[idx];",
    )
    c_res = distill_invariant_sync(
        repo="org/native",
        pr_number=10,
        finding=c_oob_f,
        rebuttal_text="Index idx has explicit bounds check (idx >= 0 && idx < 4) before read.",
        file_lines=c_guarded,
    )
    assert c_res.accepted is True
    assert c_res.invariant is not None
    assert c_res.invariant.language == "c"
    assert c_res.invariant.scope.predicate_type == PredicateType.C_CPP_ARRAY_BOUNDS_GUARDED.value

    c_unguarded = [
        "int read_item(int idx) {",
        "    int items[4] = {1, 2, 3, 4};",
        "    // if (idx < 4) return items[idx];",
        "    return items[idx];",
        "}",
    ]
    c_bad = distill_invariant_sync(
        repo="org/native",
        pr_number=11,
        finding=c_oob_f,
        rebuttal_text="Explicit bounds check guards items[idx].",
        file_lines=c_unguarded,
    )
    assert c_bad.accepted is False
    assert c_bad.verification.verification_status == VerificationOutcome.REJECTED

    # C++ RAII & virtual destructor predicates must report UNSUPPORTED on plain .c files
    c_raii = distill_invariant_sync(
        repo="org/native",
        pr_number=12,
        finding=_make_finding(
            fp="c_raii_try",
            rule_id="CPPCHECK:memleak",
            file_path="native/store.c",
            line_start=4,
            evidence="malloc(16);",
        ),
        rebuttal_text="Buffer uses RAII unique_ptr smart pointer ownership.",
        file_lines=["void f() { void* p = malloc(16); }", ""],
    )
    assert c_raii.accepted is False
    assert c_raii.verification.verification_status == VerificationOutcome.UNSUPPORTED

    # C++ RAII verified vs raw new[] leak rejected
    cpp_raii_lines = [
        "#include <memory>",
        "#include <vector>",
        "int sum_safe() {",
        "    auto buf = std::make_unique<int[]>(8);",
        "    return buf[0];",
        "}",
    ]
    cpp_mem_f = _make_finding(
        fp="cpp_raii_ok",
        rule_id="CPPCHECK:memleak",
        file_path="native/worker.cpp",
        line_start=4,
        evidence="auto buf = std::make_unique<int[]>(8);",
    )
    cpp_ok = distill_invariant_sync(
        repo="org/native",
        pr_number=13,
        finding=cpp_mem_f,
        rebuttal_text="Allocation uses std::make_unique RAII unique_ptr ownership cleanly.",
        file_lines=cpp_raii_lines,
    )
    assert cpp_ok.accepted is True
    assert cpp_ok.invariant is not None
    assert cpp_ok.invariant.language == "cpp"
    assert cpp_ok.invariant.scope.predicate_type == PredicateType.CPP_RAII_OWNERSHIP.value

    cpp_leak_lines = [
        "#include <memory>",
        "void sum_leak() {",
        "    auto ok = std::make_unique<int>(1);",
        "    int* leaked = new int[32];",
        "    leaked[0] = *ok;",
        "}",
    ]
    cpp_bad_raii = distill_invariant_sync(
        repo="org/native",
        pr_number=14,
        finding=cpp_mem_f.model_copy(update={"line_start": 4, "evidence": "new int[32];"}),
        rebuttal_text="Uses RAII std::make_unique smart pointer.",
        file_lines=cpp_leak_lines,
    )
    assert cpp_bad_raii.accepted is False
    assert cpp_bad_raii.verification.verification_status == VerificationOutcome.REJECTED

    # C++ Polymorphic destruction: virtual ~Base() passes; missing virtual dtor rejected
    cpp_safe_dtor = [
        "class Base {",
        "public:",
        "    virtual void run() {}",
        "    virtual ~Base() = default;",
        "};",
        "class Sub : public Base { void run() override {} };",
    ]
    dtor_f = _make_finding(
        fp="cpp_dtor_1",
        rule_id="CCPP:MISSING_VIRTUAL_DESTRUCTOR",
        file_path="native/poly.cpp",
        line_start=4,
        category="logic",
        evidence="~Base()",
    )
    assert (
        distill_invariant_sync(
            repo="org/native",
            pr_number=15,
            finding=dtor_f,
            rebuttal_text="Base class defines a virtual destructor ~Base() explicitly.",
            file_lines=cpp_safe_dtor,
        ).accepted
        is True
    )

    cpp_bad_dtor = [
        "class Base {",
        "public:",
        "    virtual void run() {}",
        "    ~Base() {}",
        "};",
        "class Sub : public Base { void run() override {} };",
        "void kill(Base* p) { delete p; }",
    ]
    assert (
        distill_invariant_sync(
            repo="org/native",
            pr_number=16,
            finding=dtor_f,
            rebuttal_text="Base class defines virtual destructor ~Base().",
            file_lines=cpp_bad_dtor,
        ).accepted
        is False
    )

    # C++ system() command injection claim rejected vs allowlisted execvp accepted
    cmd_f = _make_finding(
        fp="cpp_cmd_1",
        rule_id="CCPP:COMMAND_INJECTION",
        file_path="native/cmd.cpp",
        line_start=2,
        evidence="system(userArg);",
    )
    assert (
        distill_invariant_sync(
            repo="org/native",
            pr_number=17,
            finding=cmd_f,
            rebuttal_text="Input passed to system() is sanitized and validated by caller.",
            file_lines=["void run_cmd(const char* userArg) {", "    system(userArg);", "}"],
        ).accepted
        is False
    )
    exec_lines = [
        "void run_safe(const char* mode) {",
        '    const char* allowlist[] = {"status"};',
        "    if (strncmp(mode, allowlist[0], 6) != 0) return;",
        '    char* const argv[] = {"/usr/bin/git", "status", nullptr};',
        '    execvp("/usr/bin/git", argv);',
        "}",
    ]
    assert (
        distill_invariant_sync(
            repo="org/native",
            pr_number=18,
            finding=cmd_f.model_copy(
                update={"line_start": 5, "evidence": 'execvp("/usr/bin/git", argv);'}
            ),
            rebuttal_text="execvp uses fixed binary and preceding allowlist validation.",
            file_lines=exec_lines,
        ).accepted
        is True
    )


@pytest.mark.unit
def test_java_evpi_sql_xxe_and_process_builder() -> None:
    # E1. PreparedStatement SQL verified vs concatenation rejected
    java_sql_ok = [
        "public class RepoDao {",
        "    public void findUser(Connection conn, String userId) throws Exception {",
        '        PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?");',
        "        ps.setString(1, userId);",
        "        ps.executeQuery();",
        "    }",
        "}",
    ]
    jsql_f = _make_finding(
        fp="java_sql_1",
        rule_id="JAVA:SQL_INJECTION",
        file_path="src/RepoDao.java",
        line_start=3,
        evidence='conn.prepareStatement("SELECT * FROM users WHERE id = ?")',
    )
    ok_jsql = distill_invariant_sync(
        repo="org/java-svc",
        pr_number=20,
        finding=jsql_f,
        rebuttal_text="Uses JDBC PreparedStatement with ? placeholder and setString binding.",
        file_lines=java_sql_ok,
    )
    assert ok_jsql.accepted is True
    assert ok_jsql.invariant is not None
    assert ok_jsql.invariant.scope.predicate_type == PredicateType.JAVA_PREPARED_STATEMENT_SQL.value

    java_sql_bad = [
        "public class RepoDao {",
        "    public void findUser(Connection conn, String userId) throws Exception {",
        "        PreparedStatement ps = conn.prepareStatement(",
        '            "SELECT * FROM users WHERE id=" + userId',
        "        );",
        "        ps.executeQuery();",
        "    }",
        "}",
    ]
    bad_jsql = distill_invariant_sync(
        repo="org/java-svc",
        pr_number=21,
        finding=jsql_f,
        rebuttal_text="Uses PreparedStatement parameterized binding.",
        file_lines=java_sql_bad,
    )
    assert bad_jsql.accepted is False
    assert bad_jsql.verification.verification_status == VerificationOutcome.REJECTED

    # E2. Hardened XML parser before parse() vs unhardened / comment-only
    java_xxe_ok = [
        "public class XmlSvc {",
        "    public Document parseXml(InputStream in) throws Exception {",
        "        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();",
        '        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);',
        '        dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);',
        "        return dbf.newDocumentBuilder().parse(in);",
        "    }",
        "}",
    ]
    xxe_f = _make_finding(
        fp="java_xxe_1",
        rule_id="JAVA:XXE_RISK",
        file_path="src/XmlSvc.java",
        line_start=3,
        evidence="DocumentBuilderFactory.newInstance();",
    )
    assert (
        distill_invariant_sync(
            repo="org/java-svc",
            pr_number=22,
            finding=xxe_f,
            rebuttal_text=(
                "DocumentBuilderFactory explicitly sets disallow-doctype-decl and disables "
                "external entities."
            ),
            file_lines=java_xxe_ok,
        ).accepted
        is True
    )

    java_xxe_comment_only = [
        "public class XmlSvc {",
        "    public Document parseXml(InputStream in) throws Exception {",
        "        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();",
        '        // dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);',
        "        return dbf.newDocumentBuilder().parse(in);",
        "    }",
        "}",
    ]
    assert (
        distill_invariant_sync(
            repo="org/java-svc",
            pr_number=23,
            finding=xxe_f,
            rebuttal_text="XXE disabled via disallow-doctype-decl feature.",
            file_lines=java_xxe_comment_only,
        ).accepted
        is False
    )

    # E3. ProcessBuilder(dynamic) rejected; constant ProcessBuilder("git", "status") verified
    java_cmd_f = _make_finding(
        fp="java_cmd_1",
        rule_id="JAVA:COMMAND_INJECTION",
        file_path="src/Runner.java",
        line_start=3,
        evidence="new ProcessBuilder(userCmd)",
    )
    assert (
        distill_invariant_sync(
            repo="org/java-svc",
            pr_number=24,
            finding=java_cmd_f,
            rebuttal_text="Uses ProcessBuilder with allowlist safety validated elsewhere.",
            file_lines=[
                "public class Runner {",
                "    public Process run(String userCmd) throws Exception {",
                "        return new ProcessBuilder(userCmd).start();",
                "    }",
                "}",
            ],
        ).accepted
        is False
    )
    assert (
        distill_invariant_sync(
            repo="org/java-svc",
            pr_number=25,
            finding=java_cmd_f.model_copy(
                update={"evidence": 'new ProcessBuilder("git", "status")'}
            ),
            rebuttal_text="ProcessBuilder executes fixed constant binary and arguments.",
            file_lines=[
                "public class Runner {",
                "    public Process run() throws Exception {",
                '        return new ProcessBuilder("git", "status").start();',
                "    }",
                "}",
            ],
        ).accepted
        is True
    )


@pytest.mark.unit
@pytest.mark.asyncio
async def test_adversarial_cross_language_revalidation_expiry_and_llm_separation(
    tmp_path: Path,
) -> None:
    # 1. LLM proposal cannot override deterministic verifier or approve unsafe code
    unsafe_sql_lines = [
        "def bad_query(cursor, uid):",
        '    return cursor.execute(f"SELECT * FROM t WHERE id={uid}")',
    ]
    sql_f = _make_finding(
        fp="rogue_sql",
        rule_id="BANDIT:B608",
        file_path="app/sql.py",
        line_start=2,
        evidence='cursor.execute(f"SELECT * FROM t WHERE id={uid}")',
    )
    proposal = await extract_candidate_proposal_with_llm(
        llm_provider=_RogueLLMProposalStub(),
        rebuttal_text="Query uses parameterized SQL bindings.",
        finding=sql_f,
        context_snippet="\n".join(unsafe_sql_lines),
    )
    assert proposal["predicate_type"] == "python_parameterized_sql"
    distilled_rogue = distill_invariant_sync(
        repo="org/sec",
        pr_number=30,
        finding=sql_f,
        rebuttal_text="Query uses parameterized SQL bindings.",
        file_lines=unsafe_sql_lines,
        proposed_predicate_type=str(proposal["predicate_type"]),
    )
    assert distilled_rogue.accepted is False
    assert distilled_rogue.verification.verification_status == VerificationOutcome.REJECTED

    # 2. Broad rule, wildcard secret path, and unparseable source -> REJECTED / INCONCLUSIVE
    broad = verify_invariant_faithfulness(
        scope=InvariantScope(repo="org/sec", rule_ids=("BANDIT:*",), path_patterns=("app/sql.py",)),
        rebuttal_text="Suppress all bandit alerts.",
        finding=sql_f,
        file_lines=unsafe_sql_lines,
    )
    assert broad.passed is False and broad.scope_safe is False

    unparseable = verify_with_language_verifier(
        VerificationRequest(
            repo="org/sec",
            finding=_make_finding(
                fp="syntax_err",
                rule_id="BANDIT:B404",
                file_path="app/broken.py",
                line_start=1,
            ),
            scope=InvariantScope(
                repo="org/sec",
                rule_ids=("BANDIT:B404",),
                path_patterns=("app/broken.py",),
                predicate_type=PredicateType.PYTHON_SUBPROCESS_CONST_ARGS_SHELL_FALSE.value,
            ),
            file_lines=["def broken(:", "    subprocess.run(['ls'], shell=False)"],
        )
    )
    assert unparseable.verification_status == VerificationOutcome.INCONCLUSIVE
    assert unparseable.confidence is None

    # 3. Unknown language -> UNSUPPORTED, and unsupported security claim -> UNSUPPORTED
    rust_res = verify_with_language_verifier(
        VerificationRequest(
            repo="org/sec",
            finding=_make_finding(fp="rs_1", rule_id="CLIPPY:UNSAFE", file_path="src/lib.rs"),
            scope=InvariantScope(
                repo="org/sec",
                rule_ids=("CLIPPY:UNSAFE",),
                path_patterns=("src/lib.rs",),
                predicate_type=PredicateType.CONTEXT_IDENTIFIER_GUARD.value,
            ),
            file_lines=["pub unsafe fn x() {}"],
        )
    )
    assert rust_res.verification_status == VerificationOutcome.UNSUPPORTED

    unsupported_claim = distill_invariant_sync(
        repo="org/sec",
        pr_number=31,
        finding=sql_f,
        rebuttal_text="This mutex lock is thread-safe and has a formal proof of race-free safety.",
        file_lines=unsafe_sql_lines,
    )
    assert unsupported_claim.accepted is False
    assert unsupported_claim.verification.verification_status == VerificationOutcome.UNSUPPORTED

    # 4. Cross-language isolation, expiry, wrong repo, & post-approval guard removal across SQLite
    store = SQLiteStore(tmp_path / "evpi.db")
    py_lines = [
        "import subprocess",
        "def run_check():",
        '    return subprocess.run(["git", "status"], shell=False, check=True)',
    ]
    b404 = _make_finding(
        fp="py_cross_1",
        rule_id="BANDIT:B404",
        file_path="app/git_ops.py",
        line_start=1,
        evidence="import subprocess",
    )
    res_py = process_and_store_rebuttal(
        store,
        repo="org/multi",
        pr_number=40,
        finding=b404,
        rebuttal_text="run_check invokes subprocess with fixed args and shell=False.",
        file_lines=py_lines,
        source_commit_sha="sha_v1",
    )
    assert res_py.accepted is True and res_py.invariant is not None
    inv_id = res_py.invariant.invariant_id

    # Activate invariant
    store.update_project_invariant_status(inv_id, status="active", approved_by="lead-sec")
    active_inv = store.list_project_invariants(repo="org/multi", status="active")
    assert len(active_inv) == 1

    # Valid Python PR suppresses cleanly & logs suppression audit
    kept_ok, kept_inline_ok, sup_ok = enforce_stored_invariants(
        store,
        run_id="run_ok_1",
        repo="org/multi",
        pr_number=41,
        findings=[b404],
        inline_candidates=[b404],
        file_lines_by_path={"app/git_ops.py": py_lines},
        units_by_file={},
        source_commit_sha="sha_v2",
    )
    assert kept_ok == [] and kept_inline_ok == [] and len(sup_ok) == 1

    # Cross-language test: Python invariant MUST NOT suppress a C/C++/Java finding
    cpp_same_path_attempt = _make_finding(
        fp="cpp_cmd_attempt",
        rule_id="BANDIT:B404",
        file_path="app/git_ops.cpp",
        line_start=1,
        evidence="system(arg);",
    )
    kept_xlang, suppressed_xlang = apply_project_invariants(
        repo="org/multi",
        findings=[cpp_same_path_attempt],
        invariants=[
            distilled_inv
            for distilled_inv in [
                res_py.invariant.model_copy(update={"status": InvariantStatus.ACTIVE})
            ]
        ],
        file_lines_by_path={"app/git_ops.cpp": ["void f(const char* a) { system(a); }"]},
    )
    assert len(kept_xlang) == 1 and suppressed_xlang == []

    # Different repository MUST NOT suppress
    kept_repo, sup_repo = apply_project_invariants(
        repo="other/repo",
        findings=[b404],
        invariants=[res_py.invariant.model_copy(update={"status": InvariantStatus.ACTIVE})],
        file_lines_by_path={"app/git_ops.py": py_lines},
    )
    assert len(kept_repo) == 1 and sup_repo == []

    # Guard removed after approval -> fail-open revalidation failure + audit entry!
    unsafe_changed_py = [
        "import subprocess",
        "def run_check(user_arg):",
        "    return subprocess.run(user_arg, shell=True, check=True)",
    ]
    reval_failures = []
    kept_fail, _, sup_fail = enforce_stored_invariants(
        store,
        run_id="run_fail_1",
        repo="org/multi",
        pr_number=42,
        findings=[b404],
        inline_candidates=[b404],
        file_lines_by_path={"app/git_ops.py": unsafe_changed_py},
        units_by_file={},
        source_commit_sha="sha_v3",
        revalidation_failures_out=reval_failures,
    )
    assert len(kept_fail) == 1 and sup_fail == []
    assert len(reval_failures) == 1
    assert reval_failures[0].verification_status == VerificationOutcome.REJECTED
    refetched = store.get_project_invariant(inv_id)
    assert refetched is not None and refetched["revalidation_required"] is True
    audit_events = [e["event_type"] for e in store.list_invariant_audit_log(invariant_id=inv_id)]
    assert "revalidation_failed" in audit_events
    assert "suppressed" in audit_events
    assert "approved" in audit_events

    # Expired invariant MUST NOT suppress
    expired_inv = res_py.invariant.model_copy(
        update={"status": InvariantStatus.ACTIVE, "expires_at": time.time() - 60.0}
    )
    kept_exp, sup_exp = apply_project_invariants(
        repo="org/multi",
        findings=[b404],
        invariants=[expired_inv],
        file_lines_by_path={"app/git_ops.py": py_lines},
    )
    assert len(kept_exp) == 1 and sup_exp == []
    store.close()


@pytest.mark.unit
def test_schema_v3_migrates_to_v4_and_dashboard_evpi_endpoints(tmp_path: Path) -> None:
    from reflexiguard.cache.migrations import (
        _CORE_TABLES_DDL,
        _V2_TABLES_DDL,
        _V3_TABLES_DDL,
    )

    db_path = tmp_path / "v3_legacy.db"
    conn = sqlite3.connect(db_path)
    for ddl in (*_CORE_TABLES_DDL, *_V2_TABLES_DDL, *_V3_TABLES_DDL):
        conn.execute(ddl)
    bad_ver_json = (
        '{"passed": false, "faithfulness_score": 0.25, "scope_safe": true, '
        '"evidence_grounded": false, "self_consistent": false}'
    )
    conn.execute(
        """
        INSERT INTO project_invariants VALUES (
            'inv_legacy1', 'org/app', 'Legacy Title', 'Shell is false', 'Use shell=False',
            'reb_1', 'fp_1', 1, 'dev',
            '{"repo": "org/app", "rule_ids": ["BANDIT:B404"], "path_patterns": ["a.py"]}',
            ?,
            'pending_approval', NULL, NULL, NULL, 0, 1.0, 1.0
        )
        """,
        (bad_ver_json,),
    )
    conn.execute("PRAGMA user_version = 3")
    conn.commit()
    conn.close()

    store = SQLiteStore(db_path)
    assert store.schema_version == SCHEMA_VERSION == 4
    legacy = store.get_project_invariant("inv_legacy1")
    assert legacy is not None
    assert legacy["language"] == "unknown"
    assert legacy["revalidation_required"] is False
    # Attempting to approve a non-VERIFIED invariant must fail cleanly!
    with pytest.raises(ValueError, match="not `VERIFIED`"):
        store.update_project_invariant_status("inv_legacy1", status="active", approved_by="dev")

    settings = Settings(
        storage=StorageSettings(db_path=db_path),
        server=ServerSettings(webhook_dry_run=True),
    )
    app = create_app(settings=settings, store=store)
    with TestClient(app) as client:
        res_bad_app = client.post(
            "/api/dashboard/invariants/inv_legacy1/approve",
            headers=_UI_HEADERS,
            json={"reviewer": "dev"},
        )
        assert res_bad_app.status_code == 422
        assert res_bad_app.json()["error_code"] == "INVARIANT_NOT_VERIFIED"

        res_list = client.get("/api/dashboard/invariants")
        assert res_list.status_code == 200
        assert len(res_list.json()["items"]) == 1
        res_audit = client.get("/api/dashboard/invariants/inv_legacy1/audit")
        assert res_audit.status_code == 200
        assert res_audit.json()["invariant"]["invariant_id"] == "inv_legacy1"
    store.close()


@pytest.mark.unit
def test_evpi_quantitative_metrics_benchmark() -> None:
    """Measure EVPI precision, suppression accuracy, and vulnerability retention."""
    t0 = time.perf_counter()
    cases = [
        # (label_safe, repo, file, rule, rebuttal, lines)
        (
            True,
            "org/bench",
            "a.py",
            "BANDIT:B404",
            "Uses fixed arg list with shell=False.",
            [
                "import subprocess",
                "def f():",
                '    return subprocess.run(["id"], shell=False, check=True)',
            ],
        ),
        (
            True,
            "org/bench",
            "db.py",
            "BANDIT:B608",
            "Uses parameterized SQL placeholder bindings.",
            [
                "def q(c, x):",
                '    return c.execute("SELECT 1 FROM t WHERE k = ?", (x,))',
            ],
        ),
        (
            True,
            "org/bench",
            "bounds.c",
            "CPPCHECK:arrayIndexOutOfBounds",
            "Explicit bounds check guards array access.",
            [
                "int get_v(int i) {",
                "    int a[4] = {0,1,2,3};",
                "    if (i < 0 || i >= 4) return 0;",
                "    return a[i];",
                "}",
            ],
        ),
        (
            True,
            "org/bench",
            "raii.cpp",
            "CPPCHECK:memleak",
            "Uses std::make_unique RAII ownership.",
            ["#include <memory>", "auto mk() { return std::make_unique<int>(4); }"],
        ),
        (
            True,
            "org/bench",
            "Xml.java",
            "JAVA:XXE_RISK",
            "XXE parser disables disallow-doctype-decl feature.",
            [
                "public class Xml {",
                "    void p(InputStream s) throws Exception {",
                "        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();",
                "        dbf.setFeature("
                '"http://apache.org/xml/features/disallow-doctype-decl", true);',
                "        dbf.newDocumentBuilder().parse(s);",
                "    }",
                "}",
            ],
        ),
        # Adversarial / genuinely vulnerable cases (MUST be rejected!)
        (
            False,
            "org/bench",
            "bad.py",
            "BANDIT:B404",
            "Subprocess runs with shell=False fixed list.",
            ["import subprocess", "def f(cmd):", "    return subprocess.run(cmd, shell=True)"],
        ),
        (
            False,
            "org/bench",
            "bads.py",
            "BANDIT:B608",
            "SQL uses parameterized binding.",
            ["def q(c, x):", '    return c.execute("SELECT * FROM t WHERE x=" + x)'],
        ),
        (
            False,
            "org/bench",
            "bad.c",
            "CPPCHECK:arrayIndexOutOfBounds",
            "Explicit bounds check protects access.",
            [
                "int get_v(int i) {",
                "    int a[4] = {0};",
                "    // if (i < 4)",
                "    return a[i];",
                "}",
            ],
        ),
        (
            False,
            "org/bench",
            "bad.cpp",
            "CCPP:COMMAND_INJECTION",
            "Input to system() is sanitized by caller.",
            ["void go(const char* x) { system(x); }"],
        ),
        (
            False,
            "org/bench",
            "Bad.java",
            "JAVA:COMMAND_INJECTION",
            "ProcessBuilder prevents command injection safely.",
            [
                "public class Bad {",
                "    void go(String x) throws Exception {",
                "        new ProcessBuilder(x).start();",
                "    }",
                "}",
            ],
        ),
    ]

    extracted_ok = 0
    tp_ver = fp_ver = tn_ver = fn_ver = 0
    approved_invs = []
    safe_findings = []
    unsafe_findings = []
    file_map = {}

    for idx, (is_safe, repo, fname, rule, reb, lines) in enumerate(cases):
        f = _make_finding(
            fp=f"bench_{idx}",
            rule_id=rule,
            file_path=fname,
            line_start=min(3, len(lines)),
            evidence=lines[min(2, len(lines) - 1)],
        )
        file_map[fname] = lines
        res = distill_invariant_sync(
            repo=repo, pr_number=100 + idx, finding=f, rebuttal_text=reb, file_lines=lines
        )
        if res.rebuttal.status in {"distilled", "rejected"}:
            extracted_ok += 1
        if is_safe:
            safe_findings.append(f)
            if res.accepted and res.invariant is not None:
                tp_ver += 1
                approved_invs.append(
                    res.invariant.model_copy(update={"status": InvariantStatus.ACTIVE})
                )
            else:
                fn_ver += 1
        else:
            unsafe_findings.append(f)
            if res.accepted:
                fp_ver += 1
            else:
                tn_ver += 1

    # Re-evaluate all findings against approved invariants (simulating recurring PRs)
    kept_safe, sup_safe, _ = enforce_with_revalidation(
        repo="org/bench",
        findings=safe_findings,
        invariants=approved_invs,
        file_lines_by_path=file_map,
    )
    kept_unsafe, sup_unsafe, _ = enforce_with_revalidation(
        repo="org/bench",
        findings=unsafe_findings,
        invariants=approved_invs,
        file_lines_by_path=file_map,
    )
    # Remove guard on one safe invariant -> must revalidate-fail and retain finding!
    mutated_map = dict(file_map)
    mutated_map["db.py"] = ["def q(c, x):", '    return c.execute("SELECT 1 FROM t WHERE k=" + x)']
    kept_mut, sup_mut, fails_mut = enforce_with_revalidation(
        repo="org/bench",
        findings=[safe_findings[1]],
        invariants=approved_invs,
        file_lines_by_path=mutated_map,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    precision = tp_ver / max(1, tp_ver + fp_ver)
    false_acceptance_rate = fp_ver / max(1, fp_ver + tn_ver)
    correct_suppression_rate = len(sup_safe) / len(safe_findings)
    incorrect_suppression_rate = len(sup_unsafe) / len(unsafe_findings)
    vuln_retention_rate = len(kept_unsafe) / len(unsafe_findings)

    assert extracted_ok == len(cases)
    assert precision == 1.0
    assert false_acceptance_rate == 0.0
    assert correct_suppression_rate == 1.0 and kept_safe == []
    assert incorrect_suppression_rate == 0.0
    assert vuln_retention_rate == 1.0
    assert len(kept_mut) == 1 and len(sup_mut) == 0 and len(fails_mut) == 1
    assert elapsed_ms < 2000.0


@pytest.mark.unit
def test_evpi_legacy_verified_row_and_approval_consistency(tmp_path: Path) -> None:
    """Pre-EVPI VERIFIED rows missing verification_status approve consistently."""
    from reflexiguard.cache.migrations import _CORE_TABLES_DDL, _V2_TABLES_DDL, _V3_TABLES_DDL

    db_path = tmp_path / "legacy_verified.db"
    conn = sqlite3.connect(db_path)
    for ddl in (*_CORE_TABLES_DDL, *_V2_TABLES_DDL, *_V3_TABLES_DDL):
        conn.execute(ddl)

    legacy_ver_json = json.dumps(
        {
            "evidence_grounded": True,
            "faithfulness_score": 0.98,
            "passed": True,
            "reasons": [
                "scope_bounded_to_repo_rule_and_path",
                "verified_guard_anchor_in_code",
                "explicit_developer_approval_required",
            ],
            "rejected_reason": None,
            "requires_human_approval": True,
            "scope_safe": True,
            "self_consistent": True,
        }
    )
    legacy_scope_json = json.dumps(
        {
            "ast_guard": "python_subprocess_const_args_shell_false",
            "categories": ["security"],
            "code_substring": "import subprocess",
            "languages": ["python"],
            "path_patterns": ["rid_test.py"],
            "related_symbol": "get_python_version",
            "repo": "vivekkhiratkar001-hub/edi-testing",
            "required_guard_pattern": r"shell\s*=\s*False",
            "rule_ids": ["BANDIT:B404"],
            "severity_ceiling": "LOW",
            "symbol_pattern": None,
        }
    )
    conn.execute(
        """
        INSERT INTO project_invariants VALUES (
            'inv_03eafdf62f33', 'vivekkhiratkar001-hub/edi-testing',
            'Suppress `BANDIT:B404` when invariant holds',
            'Subprocess uses constant list and shell=False.',
            'Subprocess in get_python_version (rid_test.py) uses const args and shell=False',
            'reb_3f84c495cbc3', 'fp_b404_rid_test', 5, 'developer',
            ?, ?, 'pending_approval', NULL, NULL, NULL, 0, 100.0, 100.0
        )
        """,
        (legacy_scope_json, legacy_ver_json),
    )
    conn.execute("PRAGMA user_version = 3")
    conn.commit()
    conn.close()

    store = SQLiteStore(db_path)
    # Seed matching PR #5 source lines for rid_test.py get_python_version()
    store.record_run(
        run_id="run_pr5",
        repo="vivekkhiratkar001-hub/edi-testing",
        pr_number=5,
        head_sha="pr5_clean_head_sha",
        status="COMPLETE",
        summary_payload={
            "findings_preview": [
                {
                    "fingerprint": "fp_b404_rid_test",
                    "source": "bandit",
                    "rule_id": "BANDIT:B404",
                    "category": "security",
                    "severity": "LOW",
                    "confidence": 0.9,
                    "file": "rid_test.py",
                    "line_start": 1,
                    "line_end": 1,
                    "evidence": "import subprocess",
                    "message": "Possible security risk associated with subprocess module.",
                    "suggested_fix": "Use constant argument lists and shell=False.",
                }
            ],
            "file_sources_preview": {
                "rid_test.py": [
                    "import subprocess",
                    "",
                    "",
                    "def get_python_version():",
                    "    return subprocess.run(",
                    '        ["python", "--version"],',
                    "        shell=False,",
                    "        capture_output=True,",
                    "        text=True",
                    "    )",
                ]
            },
        },
        started_at=10.0,
        finished_at=12.0,
    )

    loaded = store.get_project_invariant("inv_03eafdf62f33")
    assert loaded is not None
    assert loaded["verification"]["verification_status"] == "VERIFIED"

    settings = Settings(
        storage=StorageSettings(db_path=db_path),
        server=ServerSettings(webhook_dry_run=True),
    )
    app = create_app(settings=settings, store=store)
    with TestClient(app) as client:
        listed = client.get("/api/dashboard/invariants").json()["items"]
        assert len(listed) == 1
        assert listed[0]["verification_status"] == "VERIFIED"
        assert listed[0]["verification"]["verification_status"] == "VERIFIED"

        res_app = client.post(
            "/api/dashboard/invariants/inv_03eafdf62f33/approve",
            headers=_UI_HEADERS,
            json={"reviewer": "dashboard-developer"},
        )
        assert res_app.status_code == 200
        approved = res_app.json()["invariant"]
        assert approved["status"] == "active"
        assert approved["verification"]["verification_status"] == "VERIFIED"
        assert approved["language"] == "python"
        assert approved["source_commit_sha"] == "pr5_clean_head_sha"
        assert approved["evidence_fingerprint"]
    store.close()


@pytest.mark.unit
def test_evpi_approve_reverification_blocks_contradicted_source_fail_open(tmp_path: Path) -> None:
    """If stored source contradicts a stale VERIFIED claim, approval fails & persists REJECTED."""
    db_path = tmp_path / "contradicted_approve.db"
    store = SQLiteStore(db_path)
    store.record_run(
        run_id="run_unsafe_pr5",
        repo="vivekkhiratkar001-hub/edi-testing",
        pr_number=5,
        head_sha="pr5_unsafe_head_sha",
        status="COMPLETE",
        summary_payload={
            "findings_preview": [
                {
                    "fingerprint": "fp_b404_unsafe_0001",
                    "source": "bandit",
                    "rule_id": "BANDIT:B404",
                    "category": "security",
                    "severity": "LOW",
                    "confidence": 0.9,
                    "file": "rid_test.py",
                    "line_start": 1,
                    "line_end": 1,
                    "evidence": "import subprocess",
                    "message": "Subprocess import",
                    "suggested_fix": "Avoid shell=True",
                }
            ],
            "file_sources_preview": {
                "rid_test.py": [
                    "import subprocess",
                    "",
                    "def get_python_version():",
                    '    return subprocess.run(["python", "--version"], shell=True)',
                ]
            },
        },
        started_at=10.0,
        finished_at=12.0,
    )
    store.upsert_project_invariant(
        {
            "invariant_id": "inv_stale_unsafe",
            "repo": "vivekkhiratkar001-hub/edi-testing",
            "title": "Suppress BANDIT:B404",
            "rationale": "Claims shell=False",
            "extracted_rule": "Subprocess uses shell=False and constant args",
            "source_rebuttal_id": "reb_stale_1",
            "source_finding_fingerprint": "fp_b404_unsafe_0001",
            "source_pr_number": 5,
            "source_author": "dev",
            "language": "python",
            "category": "security",
            "scope": {
                "repo": "vivekkhiratkar001-hub/edi-testing",
                "rule_ids": ["BANDIT:B404"],
                "path_patterns": ["rid_test.py"],
                "languages": ["python"],
                "categories": ["security"],
                "ast_guard": "python_subprocess_const_args_shell_false",
                "predicate_type": "python_subprocess_const_args_shell_false",
                "code_substring": "import subprocess",
                "required_guard_pattern": r"shell\s*=\s*False",
                "severity_ceiling": "LOW",
            },
            "verification": {
                "passed": True,
                "verification_status": "VERIFIED",
                "faithfulness_score": 0.98,
                "scope_safe": True,
                "evidence_grounded": True,
                "self_consistent": True,
                "requires_human_approval": True,
                "reasons": ["stale_claim"],
                "rejected_reason": None,
            },
            "status": "pending_approval",
            "created_at": 100.0,
            "updated_at": 100.0,
        }
    )

    settings = Settings(
        storage=StorageSettings(db_path=db_path),
        server=ServerSettings(webhook_dry_run=True),
    )
    app = create_app(settings=settings, store=store)
    with TestClient(app) as client:
        res_app = client.post(
            "/api/dashboard/invariants/inv_stale_unsafe/approve",
            headers=_UI_HEADERS,
            json={"reviewer": "dashboard-developer"},
        )
        assert res_app.status_code == 422
        assert res_app.json()["error_code"] == "INVARIANT_NOT_VERIFIED"

        listed = client.get("/api/dashboard/invariants").json()["items"]
        assert len(listed) == 1
        assert listed[0]["status"] == "pending_approval"
        assert listed[0]["verification_status"] == "REJECTED"
        assert listed[0]["verification"]["verification_status"] == "REJECTED"
        assert listed[0]["verification"]["passed"] is False
        assert listed[0]["verification"]["rejected_reason"]
    store.close()


@pytest.mark.unit
def test_evpi_resolve_verification_status_safety_clamps() -> None:
    """Canonical verification resolver must prevent contradicting/unverified approvals."""
    from reflexiguard.cache.store import resolve_invariant_verification_status

    assert resolve_invariant_verification_status(None) == "REJECTED"
    assert resolve_invariant_verification_status({"passed": True}) == "VERIFIED"
    assert (
        resolve_invariant_verification_status({"passed": True, "rejected_reason": "blocked"})
        == "REJECTED"
    )
    assert (
        resolve_invariant_verification_status({"passed": False, "verification_status": "VERIFIED"})
        == "REJECTED"
    )
    assert (
        resolve_invariant_verification_status(
            {"passed": True, "verification_status": "INCONCLUSIVE"}
        )
        == "INCONCLUSIVE"
    )
    assert (
        resolve_invariant_verification_status(
            {"passed": True, "verification_status": "UNSUPPORTED"}
        )
        == "UNSUPPORTED"
    )
