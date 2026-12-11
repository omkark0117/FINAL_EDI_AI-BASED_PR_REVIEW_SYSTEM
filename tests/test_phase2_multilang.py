"""Phase 2 tests: C, C++, and Java AST unit extraction, static scanners, and pipeline."""

from __future__ import annotations

import base64
import shutil
from pathlib import Path

import httpx
import pytest
import respx

from reflexiguard.analysis.incremental import SafeWorkdir, classify_changed_files
from reflexiguard.analysis.parsing import enclosing_symbol_for_line, parse_source_units
from reflexiguard.analysis.scanners import ScannerContext, ScannerStatus
from reflexiguard.analysis.scanners.c_cpp_scanner import CCppStaticScanner
from reflexiguard.analysis.scanners.cppcheck_scanner import CppcheckScanner
from reflexiguard.analysis.scanners.java_scanner import JavaStaticScanner
from reflexiguard.analysis.symbols import SymbolIndex
from reflexiguard.cache.store import SQLiteStore
from reflexiguard.config.settings import BudgetSettings, ResourceSettings, Settings, StorageSettings
from reflexiguard.config.timeouts import TimeoutProfile
from reflexiguard.core.models import Arm, ChangedFile, FileChangeStatus, ReviewStatus, Severity
from reflexiguard.core.orchestrator import ReviewOrchestrator
from reflexiguard.core.pipeline import StaticAnalysisPipeline
from reflexiguard.github.auth import TokenAuth
from reflexiguard.github.client import GitHubClient
from reflexiguard.github.diff import infer_language
from reflexiguard.resources.manager import ResourceManager
from reflexiguard.validation.presentation import describe_finding


@pytest.mark.unit
def test_language_detection_and_classification_for_c_cpp_java() -> None:
    assert infer_language("src/net.c") == "c"
    assert infer_language("include/net.h") == "c"
    assert infer_language("core/engine.cpp") == "cpp"
    assert infer_language("core/engine.cc") == "cpp"
    assert infer_language("core/engine.hpp") == "cpp"
    assert infer_language("src/Main.java") == "java"

    classified = classify_changed_files(
        [
            ChangedFile(path="README.md", status=FileChangeStatus.MODIFIED, added_lines=(1,)),
            ChangedFile(
                path="src/auth/Auth.java", status=FileChangeStatus.MODIFIED, added_lines=(5,)
            ),
            ChangedFile(
                path="native/crypto.cpp", status=FileChangeStatus.MODIFIED, added_lines=(3,)
            ),
            ChangedFile(path="native/util.c", status=FileChangeStatus.MODIFIED, added_lines=(2,)),
            ChangedFile(path="pom.xml", status=FileChangeStatus.MODIFIED, added_lines=(4,)),
        ],
        budget=BudgetSettings(),
    )
    by_path = {c.file.path: c for c in classified}
    assert by_path["src/auth/Auth.java"].file.language == "java"
    assert by_path["src/auth/Auth.java"].is_security_sensitive is True
    assert by_path["native/crypto.cpp"].file.language == "cpp"
    assert by_path["native/util.c"].file.language == "c"
    assert by_path["pom.xml"].is_dependency_manifest is True
    assert by_path["pom.xml"].should_scan_deps is True


@pytest.mark.unit
def test_c_cpp_java_ast_extraction_invariance_and_symbol_index(tmp_path: Path) -> None:
    c_src = (
        b"#include <string.h>\n"
        b"// void fake_comment(int x) { }\n"
        b'const char *msg = "void fake_in_str() { }";\n\n'
        b"struct Packet {\n"
        b"    int len;\n"
        b"};\n\n"
        b"void copy_input(char *dst, const char *src) {\n"
        b"    /* comment should not alter ast_sha256 */\n"
        b"    strcpy(dst, src);\n"
        b"}\n"
    )
    c_variant = c_src.replace(
        b"/* comment should not alter ast_sha256 */",
        b"/* different comment */",
    )
    c_units_1 = parse_source_units("native/net.c", c_src, changed_lines=(1, 6, 11))
    c_units_2 = parse_source_units("native/net.c", c_variant, changed_lines=(1, 6, 11))
    assert any(u.symbol_name == "Packet" and u.symbol_kind == "struct" for u in c_units_1)
    assert any(u.symbol_name == "copy_input" and u.symbol_kind == "function" for u in c_units_1)
    assert all("fake_comment" not in (u.symbol_name or "") for u in c_units_1)
    assert all("fake_in_str" not in (u.symbol_name or "") for u in c_units_1)
    assert any(u.symbol_kind == "module" and 1 in u.changed_lines for u in c_units_1)
    fn_1 = next(u for u in c_units_1 if u.symbol_name == "copy_input")
    fn_2 = next(u for u in c_units_2 if u.symbol_name == "copy_input")
    assert fn_1.ast_sha256 == fn_2.ast_sha256

    cpp_src = (
        b"namespace security {\n"
        b"class Verifier {\n"
        b"public:\n"
        b"    Verifier() {}\n"
        b"    bool check(int n) const {\n"
        b"        return n > 0;\n"
        b"    }\n"
        b"};\n"
        b"} // namespace\n"
    )
    cpp_units = parse_source_units("native/verifier.cpp", cpp_src, changed_lines=(4, 6))
    cpp_names = {(u.symbol_name, u.symbol_kind) for u in cpp_units}
    assert ("security.Verifier.Verifier", "constructor") in cpp_names
    assert ("security.Verifier.check", "method") in cpp_names
    assert enclosing_symbol_for_line(cpp_units, 6) == "security.Verifier.check"

    java_src = (
        b"package com.acme;\n"
        b"public class UserController {\n"
        b"    public UserController() {}\n"
        b"    public String getUser(String id) throws Exception {\n"
        b'        return "SELECT * FROM users WHERE id=" + id;\n'
        b"    }\n"
        b"}\n"
    )
    java_units = parse_source_units("src/UserController.java", java_src, changed_lines=(3, 5))
    j_names = {(u.symbol_name, u.symbol_kind) for u in java_units}
    assert ("UserController", "class") in j_names
    assert ("UserController.UserController", "constructor") in j_names
    assert ("UserController.getUser", "method") in j_names

    with SymbolIndex(tmp_path / "sym.db") as idx:
        assert idx.upsert_units("src/UserController.java", java_units) >= 3
        found = idx.find_enclosing("src/UserController.java", 5)
        assert found is not None
        assert found.symbol_name == "UserController.getUser"

    # Syntax-broken C++/Java falls back gracefully without crashing
    broken_units = parse_source_units(
        "bad/Main.java", b"public class Broken {{{", changed_lines=(1,)
    )
    assert len(broken_units) >= 1


@pytest.mark.asyncio
async def test_ccpp_static_scanner_security_uaf_complexity_and_comment_skip() -> None:
    branches = "\n".join(f"    if (x == {i}) {{ total += {i}; }}" for i in range(1, 13))
    c_code = (
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "#include <string.h>\n\n"
        "void risky(char *input, int x) {\n"
        "    // gets(buf); ignored comment\n"
        "    char buf[32];\n"
        "    gets(buf);\n"
        "    strcpy(buf, input);\n"
        "    printf(input);\n"
        "    system(input);\n"
        "    char *p = malloc(16);\n"
        "    free(p);\n"
        "    *p = 'a';\n"
        "    int total = 0;\n"
        f"{branches}\n"
        "}\n"
    ).encode()

    with SafeWorkdir() as wd:
        wd.write_file("src/mem.c", c_code)
        ctx = ScannerContext(
            workdir=wd.root,
            target_files=("src/mem.c",),
            timeouts=TimeoutProfile(),
        )
        res = await CCppStaticScanner(complexity_threshold=10).scan(ctx)

    assert res.status == ScannerStatus.SUCCESS
    rules = {f.rule_id for f in res.scan.findings}
    assert "CCPP:UNSAFE_GETS" in rules
    assert "CCPP:UNSAFE_MEM_FUNC" in rules
    assert "CCPP:FORMAT_STRING" in rules
    assert "CCPP:COMMAND_INJECTION" in rules
    assert "CCPP:USE_AFTER_FREE" in rules
    assert "CCPP:CC-risky" in rules
    # Line 6 was only a comment, must not have findings
    assert all(f.line_start != 6 for f in res.scan.findings)


@pytest.mark.asyncio
async def test_cppcheck_scanner_handles_missing_binary_and_real_cppcheck() -> None:
    sample = b"void f(int *p) {\n    int x = *p;\n    if (p == 0) { x = 1; }\n}\n"
    with SafeWorkdir() as wd:
        wd.write_file("src/null_check.c", sample)
        ctx = ScannerContext(
            workdir=wd.root,
            target_files=("src/null_check.c",),
            timeouts=TimeoutProfile(),
        )

        # Missing binary degrades gracefully to PARTIAL
        missing_res = await CppcheckScanner(executable_path="").scan(ctx)
        assert missing_res.status == ScannerStatus.PARTIAL
        assert missing_res.reason == "missing_cppcheck_binary"

        # Non-C/C++ targets skip cleanly
        skip_res = await CppcheckScanner().scan(
            ScannerContext(workdir=wd.root, target_files=("src/app.py",), timeouts=TimeoutProfile())
        )
        assert skip_res.status == ScannerStatus.SKIPPED

        if shutil.which("cppcheck") is not None:
            real_res = await CppcheckScanner().scan(ctx)
            assert real_res.status == ScannerStatus.SUCCESS
            assert any(f.rule_id.startswith("CPPCHECK:") for f in real_res.scan.findings)
            assert all(f.file == "src/null_check.c" for f in real_res.scan.findings)


@pytest.mark.asyncio
async def test_java_static_scanner_detects_vulns_complexity_and_safe_xxe() -> None:
    branches = "\n".join(f"        if (code == {i}) {{ sum += {i}; }}" for i in range(1, 13))
    vuln_java = (
        "import java.io.*;\n"
        "import java.sql.*;\n"
        "import java.security.*;\n"
        "import javax.xml.parsers.*;\n\n"
        "public class UnsafeService {\n"
        "    // Runtime.getRuntime().exec(user); commented\n"
        "    public void handle(Connection c, String id, ObjectInputStream ois, int code) {\n"
        "        Statement st = c.createStatement();\n"
        '        st.executeQuery("SELECT * FROM u WHERE id=" + id);\n'
        "        Runtime.getRuntime().exec(id);\n"
        "        ois.readObject();\n"
        "        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\n"
        '        MessageDigest md = MessageDigest.getInstance("MD5");\n'
        '        File f = new File("/tmp/" + id);\n'
        "        int sum = 0;\n"
        f"{branches}\n"
        "    }\n"
        "}\n"
    ).encode()
    safe_xxe_java = (
        b"import javax.xml.parsers.*;\n"
        b"public class SafeXml {\n"
        b"    public void parse() throws Exception {\n"
        b"        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\n"
        b'        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);\n'
        b"    }\n"
        b"}\n"
    )

    with SafeWorkdir() as wd:
        wd.write_file("src/UnsafeService.java", vuln_java)
        wd.write_file("src/SafeXml.java", safe_xxe_java)
        ctx = ScannerContext(
            workdir=wd.root,
            target_files=("src/UnsafeService.java", "src/SafeXml.java"),
            timeouts=TimeoutProfile(),
        )
        res = await JavaStaticScanner(complexity_threshold=10).scan(ctx)

    assert res.status == ScannerStatus.SUCCESS
    unsafe_rules = {f.rule_id for f in res.scan.findings if f.file == "src/UnsafeService.java"}
    assert "JAVA:SQL_INJECTION" in unsafe_rules
    assert "JAVA:COMMAND_INJECTION" in unsafe_rules
    assert "JAVA:UNSAFE_DESERIALIZATION" in unsafe_rules
    assert "JAVA:XXE" in unsafe_rules
    assert "JAVA:WEAK_CRYPTO" in unsafe_rules
    assert "JAVA:PATH_TRAVERSAL" in unsafe_rules
    assert "JAVA:CC-UnsafeService.handle" in unsafe_rules
    # Commented line 7 must be ignored; SafeXml.java has XXE protection enabled
    assert all(
        not (f.file == "src/UnsafeService.java" and f.line_start == 7) for f in res.scan.findings
    )
    assert all(f.file != "src/SafeXml.java" for f in res.scan.findings)


@pytest.mark.asyncio
async def test_multilang_static_pipeline_caching_and_orchestrator_e2e(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "multilang.db")
    c_src = b"#include <string.h>\nvoid copy_it(char *d, char *s) {\n    strcpy(d, s);\n}\n"
    java_src = (
        b"import java.security.MessageDigest;\n"
        b"public class Hash {\n"
        b"    public void go() throws Exception {\n"
        b'        MessageDigest.getInstance("MD5");\n'
        b"    }\n"
        b"}\n"
    )
    pom_xml = b"<project><modelVersion>4.0.0</modelVersion></project>\n"

    files = [
        ChangedFile(path="src/copy.c", status=FileChangeStatus.ADDED, added_lines=(1, 2, 3, 4)),
        ChangedFile(
            path="src/Hash.java", status=FileChangeStatus.ADDED, added_lines=(1, 2, 3, 4, 5, 6)
        ),
        ChangedFile(path="pom.xml", status=FileChangeStatus.MODIFIED, added_lines=(1,)),
    ]
    classified = classify_changed_files(files, budget=BudgetSettings())
    bytes_map = {"src/copy.c": c_src, "src/Hash.java": java_src, "pom.xml": pom_xml}

    # First run via StaticAnalysisPipeline populates cache without executing untrusted PR code
    pipeline = StaticAnalysisPipeline(settings=Settings(), store=store)
    with SafeWorkdir() as wd:
        for path, raw in bytes_map.items():
            wd.write_file(path, raw)
        out1 = await pipeline.run(
            repo_slug="acme/polyglot",
            head_sha="sha_poly_1",
            workdir=wd.root,
            classifications=classified,
            file_bytes_by_path=bytes_map,
            arm=Arm.A1_STATIC,
        )
        out2 = await pipeline.run(
            repo_slug="acme/polyglot",
            head_sha="sha_poly_1",
            workdir=wd.root,
            classifications=classified,
            file_bytes_by_path=bytes_map,
            arm=Arm.A0_REUSE,
        )

    found_rules = {f.rule_id for f in out1.deduped_findings}
    assert "CCPP:UNSAFE_MEM_FUNC" in found_rules
    assert "JAVA:WEAK_CRYPTO" in found_rules
    assert out2.cache_hits >= 2
    # Friendly presentation template resolves C/C++/Java rules cleanly
    described = describe_finding(
        rule_id="CCPP:UNSAFE_MEM_FUNC",
        category="security",
        severity=Severity.HIGH.value,
        raw_message="",
    )
    assert described["title"] == "Unbounded C/C++ Memory Copy Risk"

    # End-to-end ReviewOrchestrator A1 with respx GitHub mock
    with respx.mock(base_url="https://api.github.com") as mock:
        mock.get("/repos/acme/polyglot/pulls/12").mock(
            return_value=httpx.Response(
                200,
                json={
                    "number": 12,
                    "title": "Add native and Java helpers",
                    "head": {"sha": "sha_poly_2"},
                    "base": {"sha": "base_0"},
                    "user": {"login": "alice"},
                },
            )
        )
        mock.get("/repos/acme/polyglot/pulls/12/files").mock(
            return_value=httpx.Response(
                200,
                json=[
                    {
                        "filename": "src/copy.c",
                        "status": "added",
                        "patch": (
                            "@@ -0,0 +1,4 @@\n"
                            "+#include <string.h>\n"
                            "+void copy_it(char *d, char *s) {\n"
                            "+    strcpy(d, s);\n"
                            "+}\n"
                        ),
                    },
                    {
                        "filename": "src/Hash.java",
                        "status": "added",
                        "patch": (
                            "@@ -0,0 +1,6 @@\n"
                            "+import java.security.MessageDigest;\n"
                            "+public class Hash {\n"
                            "+    public void go() throws Exception {\n"
                            '+        MessageDigest.getInstance("MD5");\n'
                            "+    }\n"
                            "+}\n"
                        ),
                    },
                ],
            )
        )
        mock.get("/repos/acme/polyglot/contents/src/copy.c").mock(
            return_value=httpx.Response(
                200,
                json={"encoding": "base64", "content": base64.b64encode(c_src).decode()},
            )
        )
        mock.get("/repos/acme/polyglot/contents/src/Hash.java").mock(
            return_value=httpx.Response(
                200,
                json={"encoding": "base64", "content": base64.b64encode(java_src).decode()},
            )
        )

        async with GitHubClient(TokenAuth("ghp_" + "PolyTest0000" * 2)) as gh_client:
            orch = ReviewOrchestrator(
                settings=Settings(storage=StorageSettings(db_path=tmp_path / "orch.db")),
                store=store,
                resources=ResourceManager(settings=ResourceSettings()),
            )
            result = await orch.review_pull_request(
                client=gh_client,
                owner="acme",
                repo="polyglot",
                pr_number=12,
                arm=Arm.A1_STATIC,
                dry_run=True,
            )

    assert result.status in (ReviewStatus.COMPLETE, ReviewStatus.PARTIAL)
    orch_rules = {f.rule_id for f in result.findings}
    assert "CCPP:UNSAFE_MEM_FUNC" in orch_rules
    assert "JAVA:WEAK_CRYPTO" in orch_rules
    store.close()
