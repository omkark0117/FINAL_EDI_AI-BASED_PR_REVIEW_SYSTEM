"""Shared finding classification and developer-friendly presentation helpers."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any
from urllib.parse import quote

from reflexiguard.validation.findings import redact_secret_text

_RULE_EXPLANATIONS: tuple[tuple[str, dict[str, str]], ...] = (
    (
        "BANDIT:B602",
        {
            "title": "Potential Command Injection",
            "explanation": (
                "This code runs an external system command with a shell enabled, "
                "which may allow injected input to execute arbitrary commands."
            ),
            "why_it_matters": (
                "Attackers who influence any part of the command string could run "
                "unauthorized OS commands on the server."
            ),
            "suggested_correction": (
                "Pass command arguments as a list with shell=False and validate "
                "or whitelist user-controlled values."
            ),
            "classification": "Confirmed Security Risk",
        },
    ),
    (
        "BANDIT:B605",
        {
            "title": "Unsafe Operating System Command Execution",
            "explanation": (
                "Direct shell execution via os.system exposes the command string "
                "to shell interpretation."
            ),
            "why_it_matters": (
                "Untrusted input passed into shell commands can lead to full system compromise."
            ),
            "suggested_correction": (
                "Replace os.system with subprocess.run([...], shell=False) using fixed arguments."
            ),
            "classification": "Confirmed Security Risk",
        },
    ),
    (
        "BANDIT:B603",
        {
            "title": "Subprocess Execution Warning",
            "explanation": (
                "Static scanner flagged a subprocess call to ensure arguments are not "
                "built from untrusted input."
            ),
            "why_it_matters": (
                "Even with shell=False, passing unvalidated user arguments or paths "
                "can trigger unexpected program behavior."
            ),
            "suggested_correction": (
                "Confirm the executable and argument list come from trusted constants "
                "or strict allowlists."
            ),
            "classification": "Conservative Scanner Warning",
        },
    ),
    (
        "BANDIT:B607",
        {
            "title": "Partial Executable Path Warning",
            "explanation": (
                "A subprocess starts a program by short name instead of a full system path."
            ),
            "why_it_matters": (
                "If PATH contains writable directories, another binary with the same "
                "name could be launched."
            ),
            "suggested_correction": (
                "If appropriate for your deployment environment, resolve the full "
                "executable path or keep PATH locked down."
            ),
            "classification": "Conservative Scanner Warning",
        },
    ),
    (
        "BANDIT:B404",
        {
            "title": "Subprocess Module Usage Notice",
            "explanation": (
                "The file imports Python's subprocess module to run external programs."
            ),
            "why_it_matters": (
                "Subprocess calls are safe when parameterized with shell=False, but "
                "deserve review whenever external input reaches them."
            ),
            "suggested_correction": (
                "Ensure all subprocess invocations use argument lists, shell=False, "
                "and bounded timeouts."
            ),
            "classification": "Informational Warning",
        },
    ),
    (
        "BANDIT:B608",
        {
            "title": "Possible SQL Injection",
            "explanation": (
                "A SQL statement appears to be assembled using string formatting or "
                "concatenation instead of query parameters."
            ),
            "why_it_matters": (
                "An attacker could alter query logic to read, modify, or delete "
                "protected database records."
            ),
            "suggested_correction": (
                "Use parameterized SQL placeholders (such as ? or %s bindings) "
                "instead of string interpolation."
            ),
            "classification": "Confirmed Security Risk",
        },
    ),
    (
        "BANDIT:B301",
        {
            "title": "Unsafe Data Deserialization",
            "explanation": "Untrusted data may be deserialized using Python's pickle module.",
            "why_it_matters": (
                "Loading crafted pickle payloads can execute arbitrary code directly on the host."
            ),
            "suggested_correction": (
                "Replace pickle with a safe data format such as JSON for untrusted inputs."
            ),
            "classification": "Confirmed Security Risk",
        },
    ),
    (
        "BANDIT:B403",
        {
            "title": "Pickle Module Usage Notice",
            "explanation": (
                "This file imports Python's pickle module, which carries "
                "deserialization risks if used with untrusted bytes."
            ),
            "why_it_matters": (
                "Importing pickle is risky if untrusted inputs ever reach deserialization helpers."
            ),
            "suggested_correction": (
                "Prefer JSON or validated Pydantic schemas wherever external data is parsed."
            ),
            "classification": "Conservative Scanner Warning",
        },
    ),
    (
        "BANDIT:B307",
        {
            "title": "Dynamic Code Evaluation Risk",
            "explanation": (
                "Code calls eval(), which executes arbitrary Python expressions at runtime."
            ),
            "why_it_matters": (
                "If user-supplied strings reach eval(), an attacker can execute "
                "arbitrary application code."
            ),
            "suggested_correction": (
                "Replace eval() with safe parsing such as ast.literal_eval() or explicit branching."
            ),
            "classification": "Confirmed Security Risk",
        },
    ),
    (
        "SECRET:",
        {
            "title": "Potential Hardcoded Credential",
            "explanation": (
                "A string resembling an API key, token, or credential appears "
                "directly inside source code."
            ),
            "why_it_matters": (
                "Credentials committed to repositories can be leaked via git history, "
                "forks, or build logs."
            ),
            "suggested_correction": (
                "Move credentials out of source code into environment variables "
                "or a secret manager and rotate exposed values."
            ),
            "classification": "Confirmed Security Risk",
        },
    ),
    (
        "RUFF:invalid-syntax",
        {
            "title": "Python Syntax Error",
            "explanation": (
                "This file contains invalid Python syntax that prevents complete parsing "
                "and deeper security checks."
            ),
            "why_it_matters": (
                "Broken syntax prevents the code from running and leaves automated "
                "scanners unable to inspect the full file."
            ),
            "suggested_correction": (
                "Fix the syntax issue so the file parses cleanly as valid Python."
            ),
            "classification": "Code Quality Issue",
        },
    ),
    (
        "RADON:",
        {
            "title": "High Code Complexity",
            "explanation": (
                "A function or method has high branching complexity, making control flow "
                "harder to trace and verify."
            ),
            "why_it_matters": (
                "Complex functions are more likely to hide edge-case bugs or unintended "
                "authorization bypasses."
            ),
            "suggested_correction": (
                "Split large conditional blocks into smaller, single-purpose helper functions."
            ),
            "classification": "Code Quality Issue",
        },
    ),
    (
        "DEP:",
        {
            "title": "Vulnerable Package Dependency",
            "explanation": "A pinned dependency version has a known public security advisory.",
            "why_it_matters": (
                "Known CVEs in third-party libraries can expose your application even "
                "when your own code is clean."
            ),
            "suggested_correction": (
                "Upgrade the affected package to a patched release and re-test."
            ),
            "classification": "Confirmed Security Risk",
        },
    ),
    (
        "CCPP:UNSAFE_GETS",
        {
            "title": "Unbounded gets() Buffer Overflow Risk",
            "explanation": "Use of gets() performs zero bounds checking on input length.",
            "why_it_matters": (
                "Any input exceeding the buffer size corrupts adjacent stack or heap memory."
            ),
            "suggested_correction": "Replace gets() with fgets(buf, sizeof(buf), stdin).",
            "classification": "Confirmed Security Risk",
        },
    ),
    (
        "CCPP:UNSAFE_MEM_FUNC",
        {
            "title": "Unbounded C/C++ Memory Copy Risk",
            "explanation": (
                "An unbounded C string or buffer API (such as strcpy, strcat, or sprintf) "
                "was detected."
            ),
            "why_it_matters": (
                "Oversized input strings can trigger buffer overflows and memory corruption."
            ),
            "suggested_correction": (
                "Use bounded functions (snprintf, strncpy_s, strncat) or std::string."
            ),
            "classification": "Confirmed Security Risk",
        },
    ),
    (
        "CCPP:FORMAT_STRING",
        {
            "title": "Non-Literal Format String Vulnerability",
            "explanation": "A variable or expression is passed directly as a printf format string.",
            "why_it_matters": (
                "Attacker-controlled format specifiers (%n, %x) can leak or overwrite memory."
            ),
            "suggested_correction": 'Pass a literal "%s" format string and supply input as data.',
            "classification": "Confirmed Security Risk",
        },
    ),
    (
        "CCPP:COMMAND_INJECTION",
        {
            "title": "C/C++ OS Command Injection Risk",
            "explanation": "Code launches an external command via system() or popen().",
            "why_it_matters": (
                "Shell invocation can execute arbitrary commands if untrusted input "
                "reaches arguments."
            ),
            "suggested_correction": (
                "Avoid shell wrappers and pass fixed argument arrays to execve/CreateProcess."
            ),
            "classification": "Confirmed Security Risk",
        },
    ),
    (
        "CCPP:USE_AFTER_FREE",
        {
            "title": "Potential Use-After-Free",
            "explanation": "A heap pointer appears to be used after free() without reassignment.",
            "why_it_matters": (
                "Dereferencing freed memory causes undefined behavior and exploitable corruption."
            ),
            "suggested_correction": "Assign `ptr = NULL` immediately after `free(ptr)`.",
            "classification": "Confirmed Security Risk",
        },
    ),
    (
        "CCPP:INSECURE_TEMP",
        {
            "title": "Insecure Temporary File Generation",
            "explanation": (
                "Legacy temp-name APIs (mktemp/tmpnam) suffer from TOCTOU race conditions."
            ),
            "why_it_matters": (
                "Attackers can pre-create predictable temp paths to hijack file writes."
            ),
            "suggested_correction": "Use mkstemp() with restrictive 0600 permissions.",
            "classification": "Confirmed Security Risk",
        },
    ),
    (
        "CCPP:INSECURE_RANDOM",
        {
            "title": "Predictable Pseudo-Random Generator",
            "explanation": "Standard rand() output is predictable and non-cryptographic.",
            "why_it_matters": "Predictable tokens or nonces can be guessed by attackers.",
            "suggested_correction": "Use a cryptographic RNG for security-sensitive values.",
            "classification": "Code Warning",
        },
    ),
    (
        "CCPP:CC-",
        {
            "title": "High C/C++ Function Complexity",
            "explanation": "A C/C++ function has high branching complexity.",
            "why_it_matters": "Complex control flow hides memory safety and logic defects.",
            "suggested_correction": "Split complex branches into small single-purpose functions.",
            "classification": "Code Quality Issue",
        },
    ),
    (
        "CCPP:DIV_BY_ZERO",
        {
            "title": "Provable Division by Zero Risk",
            "explanation": "Division or modulo receives a provable constant zero divisor.",
            "why_it_matters": (
                "Integer division by zero causes undefined behavior and immediate process crash."
            ),
            "suggested_correction": (
                "Validate that divisors are non-zero before performing division or modulo."
            ),
            "classification": "Correctness Defect",
        },
    ),
    (
        "CCPP:MISSING_VIRTUAL_DESTRUCTOR",
        {
            "title": "Polymorphic Base Missing Virtual Destructor",
            "explanation": (
                "A base class with virtual methods defines no virtual destructor while "
                "derived destruction or inheritance is possible."
            ),
            "why_it_matters": (
                "Deleting a derived instance through a base pointer triggers undefined behavior "
                "and leaks derived resources."
            ),
            "suggested_correction": (
                "Declare `virtual ~ClassName() = default;` (or make destructor `protected`)."
            ),
            "classification": "Correctness Defect",
        },
    ),
    (
        "CPPCHECK:zerodiv",
        {
            "title": "Provable Division by Zero Risk",
            "explanation": "Cppcheck detected division by constant zero on an execution path.",
            "why_it_matters": (
                "Division by zero causes undefined behavior and immediate process termination."
            ),
            "suggested_correction": "Validate the divisor is non-zero before dividing.",
            "classification": "Correctness Defect",
        },
    ),
    (
        "CPPCHECK:virtualDestructor",
        {
            "title": "Polymorphic Base Missing Virtual Destructor",
            "explanation": (
                "A polymorphic base class inherited by derived classes lacks a virtual destructor."
            ),
            "why_it_matters": (
                "Deleting via base pointer causes undefined behavior and skips derived cleanup."
            ),
            "suggested_correction": "Add a virtual destructor to the polymorphic base class.",
            "classification": "Correctness Defect",
        },
    ),
    (
        "CPPCHECK:arrayIndexOutOfBounds",
        {
            "title": "Array Index Out of Bounds",
            "explanation": "An array access indexes beyond the declared array bounds.",
            "why_it_matters": (
                "Out-of-bounds reads or writes trigger undefined behavior or memory corruption."
            ),
            "suggested_correction": "Bound indices strictly within `[0, array_size - 1]`.",
            "classification": "Correctness Defect",
        },
    ),
    (
        "CPPCHECK:nullPointer",
        {
            "title": "Potential Null Pointer Dereference",
            "explanation": "A pointer may be null when dereferenced along this execution path.",
            "why_it_matters": "Null dereference causes undefined behavior and process crashes.",
            "suggested_correction": "Check the pointer for `nullptr` before dereferencing.",
            "classification": "Correctness Defect",
        },
    ),
    (
        "CPPCHECK:memleak",
        {
            "title": "Dynamic Memory Leak",
            "explanation": "Allocated heap memory is not released before scope exit.",
            "why_it_matters": "Repeated allocations exhaust heap memory and cause DoS.",
            "suggested_correction": (
                "Use RAII containers (`std::vector`, `std::unique_ptr`) or `delete[]`."
            ),
            "classification": "Confirmed Security Risk",
        },
    ),
    (
        "CPPCHECK:bufferAccessOutOfBounds",
        {
            "title": "Out-of-Bounds Buffer Access",
            "explanation": "Memory write or read accesses past the allocated buffer extent.",
            "why_it_matters": "Buffer overflows corrupt adjacent memory and enable exploitation.",
            "suggested_correction": "Validate buffer sizes and pass explicit bounds.",
            "classification": "Confirmed Security Risk",
        },
    ),
    (
        "CPPCHECK:passedByValue",
        {
            "title": "Large Parameter Passed by Value",
            "explanation": (
                "A non-trivial object is passed by value instead of `const` reference."
            ),
            "why_it_matters": (
                "Extra object copies increase memory allocation and CPU overhead unnecessarily."
            ),
            "suggested_correction": "Pass read-only objects as `const T&` (or `std::string_view`).",
            "classification": "Performance Suggestion",
        },
    ),
    (
        "CPPCHECK:constVariable",
        {
            "title": "Variable Can Be Declared Const",
            "explanation": "A local variable is never modified and can be declared `const`.",
            "why_it_matters": (
                "Immutability improves readability and prevents accidental mutation."
            ),
            "suggested_correction": "Mark unmodified local variables as `const`.",
            "classification": "Code Quality Warning",
        },
    ),
    (
        "CPPCHECK:constParameter",
        {
            "title": "Parameter Can Be Declared Const",
            "explanation": "A reference or pointer parameter is not modified inside the function.",
            "why_it_matters": "Const-correctness clarifies API contracts and improves safety.",
            "suggested_correction": "Declare unmodified parameters with `const`.",
            "classification": "Code Quality Warning",
        },
    ),
    (
        "CPPCHECK:uselessOverride",
        {
            "title": "Redundant Virtual Method Override",
            "explanation": "An overriding method duplicates its base implementation.",
            "why_it_matters": (
                "Redundant overrides add maintenance noise without changing behavior."
            ),
            "suggested_correction": (
                "Remove redundant overrides or implement specialized behavior."
            ),
            "classification": "Code Quality Warning",
        },
    ),
    (
        "CPPCHECK:unusedFunction",
        {
            "title": "Unused C/C++ Function",
            "explanation": "A function is defined without any visible callers.",
            "why_it_matters": "Dead code increases maintenance surface and binary size.",
            "suggested_correction": "Remove dead functions or cover them with tests/exports.",
            "classification": "Code Quality Warning",
        },
    ),
    (
        "CLANG_TIDY:clang-analyzer-core.DivideZero",
        {
            "title": "Provable Division by Zero Risk",
            "explanation": (
                "Clang Static Analyzer detected division by zero along a reachable path."
            ),
            "why_it_matters": "Division by zero causes undefined behavior and process crash.",
            "suggested_correction": "Guard divisors against zero before dividing.",
            "classification": "Correctness Defect",
        },
    ),
    (
        "CLANG_TIDY:cppcoreguidelines-virtual-class-destructor",
        {
            "title": "Polymorphic Base Missing Virtual Destructor",
            "explanation": (
                "Clang-Tidy flagged a polymorphic base class without a public virtual destructor."
            ),
            "why_it_matters": "Deleting via base pointer causes undefined behavior.",
            "suggested_correction": "Declare a public `virtual` destructor or `protected` dtor.",
            "classification": "Correctness Defect",
        },
    ),
    (
        "JAVA:SQL_INJECTION",
        {
            "title": "Java SQL Injection Risk",
            "explanation": (
                "SQL statements appear concatenated dynamically instead of parameterized."
            ),
            "why_it_matters": "Unsanitized parameters in SQL allow query manipulation.",
            "suggested_correction": "Use PreparedStatement with `?` bind parameters.",
            "classification": "Confirmed Security Risk",
        },
    ),
    (
        "JAVA:COMMAND_INJECTION",
        {
            "title": "Java OS Command Injection Risk",
            "explanation": "Code executes OS processes via Runtime.exec() or ProcessBuilder().",
            "why_it_matters": "Untrusted command arguments can execute arbitrary OS commands.",
            "suggested_correction": "Avoid shell invocations and strictly validate argument lists.",
            "classification": "Confirmed Security Risk",
        },
    ),
    (
        "JAVA:UNSAFE_DESERIALIZATION",
        {
            "title": "Unsafe Java Object Deserialization",
            "explanation": "ObjectInputStream/XMLDecoder deserializes binary or XML object graphs.",
            "why_it_matters": "Untrusted serialized payloads can achieve remote code execution.",
            "suggested_correction": (
                "Use JSON DTOs or configure strict ObjectInputFilter allowlists."
            ),
            "classification": "Confirmed Security Risk",
        },
    ),
    (
        "JAVA:XXE",
        {
            "title": "Java XML External Entity (XXE) Risk",
            "explanation": (
                "An XML parser factory is created without disabling DOCTYPE/external entities."
            ),
            "why_it_matters": "Untrusted XML can trigger file disclosure or SSRF.",
            "suggested_correction": "Enable disallow-doctype-decl and FEATURE_SECURE_PROCESSING.",
            "classification": "Confirmed Security Risk",
        },
    ),
    (
        "JAVA:WEAK_CRYPTO",
        {
            "title": "Weak Java Cryptographic Algorithm",
            "explanation": "Code requests a deprecated hash or cipher (MD5, SHA-1, DES, RC4, ECB).",
            "why_it_matters": "Weak algorithms can be broken or collide trivially.",
            "suggested_correction": "Use SHA-256/SHA-512 and AES/GCM/NoPadding.",
            "classification": "Confirmed Security Risk",
        },
    ),
    (
        "JAVA:PATH_TRAVERSAL",
        {
            "title": "Java Path Traversal Risk",
            "explanation": "Filesystem paths are built using string concatenation.",
            "why_it_matters": (
                "Unvalidated `../` segments may access files outside base directories."
            ),
            "suggested_correction": "Call Path.normalize() and assert startsWith(allowedRoot).",
            "classification": "Confirmed Security Risk",
        },
    ),
    (
        "JAVA:TLS_BYPASS",
        {
            "title": "Disabled Java TLS Verification",
            "explanation": "Hostname or certificate verification appears explicitly bypassed.",
            "why_it_matters": "Disabling TLS checks exposes traffic to active MitM interception.",
            "suggested_correction": (
                "Remove permissive verifiers and validate trusted certificates."
            ),
            "classification": "Confirmed Security Risk",
        },
    ),
    (
        "JAVA:INSECURE_RANDOM",
        {
            "title": "Predictable java.util.Random Usage",
            "explanation": "java.util.Random is not cryptographically secure.",
            "why_it_matters": "Generated session tokens or nonces can be predicted.",
            "suggested_correction": "Use java.security.SecureRandom for security randomness.",
            "classification": "Code Warning",
        },
    ),
    (
        "JAVA:CC-",
        {
            "title": "High Java Method Complexity",
            "explanation": (
                "A Java method or constructor exceeds the branching complexity threshold."
            ),
            "why_it_matters": "Complex methods increase bug density and obscure validation paths.",
            "suggested_correction": "Extract cohesive private helper methods.",
            "classification": "Code Quality Issue",
        },
    ),
)

_CATEGORY_LABELS: dict[str, str] = {
    "security": "Security",
    "secret_exposure": "Exposed Secrets",  # pragma: allowlist secret
    "logic": "Correctness & Bugs",
    "bug": "Correctness & Bugs",
    "correctness": "Correctness & Bugs",
    "lint": "General Code Quality",
    "complexity": "Code Complexity",
    "performance": "Performance",
    "maintainability": "Maintainability",
    "code_quality": "General Code Quality",
    "dependency": "Dependencies",
    "test_suggestion": "Test Coverage",
}

_SECURITY_CATEGORIES: frozenset[str] = frozenset({"security", "secret_exposure", "dependency"})
_CORRECTNESS_CATEGORIES: frozenset[str] = frozenset({"logic", "bug", "correctness"})

_DOMAIN_LABELS: dict[str, str] = {
    "security": "Security",
    "correctness": "Correctness & Bugs",
    "code_quality": "General Code Quality",
}


def classify_finding_domain(category: str) -> str:
    """Return `'security'`, `'correctness'`, or `'code_quality'` for grouping."""
    key = category.strip().lower()
    if key in _SECURITY_CATEGORIES:
        return "security"
    if key in _CORRECTNESS_CATEGORIES:
        return "correctness"
    return "code_quality"


def _default_classification(domain: str, category: str, severity: str) -> str:
    sev = severity.upper()
    if domain == "security":
        return "Confirmed Security Risk" if sev in {"CRITICAL", "HIGH"} else "Security Warning"
    if domain == "correctness":
        return "Correctness Defect" if sev in {"CRITICAL", "HIGH"} else "Bug Warning"
    if category.strip().lower() == "performance":
        return "Performance Suggestion"
    return "Code Quality Warning"


def friendly_category(category: str) -> str:
    """Map raw category identifiers to human-readable labels."""
    key = category.strip().lower()
    if key in _CATEGORY_LABELS:
        return _CATEGORY_LABELS[key]
    return key.replace("_", " ").title() or "General"


def rule_template(rule_id: str, category: str, severity: str) -> dict[str, str]:
    """Return structured title, explanation, impact, recommendation, and classification."""
    upper = rule_id.upper()
    domain = classify_finding_domain(category)
    for prefix, template in _RULE_EXPLANATIONS:
        if upper.startswith(prefix.upper()):
            resolved = dict(template)
            # Never emit "Confirmed Security Risk" on non-security code-quality or bug findings
            if domain != "security" and resolved.get("classification") == "Confirmed Security Risk":
                resolved["classification"] = _default_classification(domain, category, severity)
            return resolved
    if rule_id.startswith("llm/"):
        cleaned = rule_id.removeprefix("llm/").replace("-", " ").replace("_", " ").strip().title()
        return {
            "title": (f"AI Security Finding: {cleaned}" if cleaned else "AI Code Review Finding"),
            "explanation": (
                "The local AI reviewer flagged a potential security or logic concern "
                "in this change."
            ),
            "why_it_matters": (
                "Issues detected during AI review may indicate subtle logic flaws, "
                "missing checks, or injection risks."
            ),
            "suggested_correction": (
                "Review the highlighted lines and apply defensive input checks "
                "or safer API patterns."
            ),
            "classification": (
                _default_classification(domain, category, severity)
                if severity in {"CRITICAL", "HIGH"}
                else "AI Advisory"
            ),
        }
    if upper.startswith("CPPCHECK:"):
        rule_name = rule_id.split(":", 1)[1] if ":" in rule_id else rule_id
        return {
            "title": f"Cppcheck {friendly_category(category)}: {rule_name}",
            "explanation": (
                f"Cppcheck reported `{rule_name}` under {friendly_category(category)}."
            ),
            "why_it_matters": (
                "Correctness and code-quality issues should match their actual technical risk."
                if domain != "security"
                else "Memory safety or input handling defects can lead to vulnerabilities."
            ),
            "suggested_correction": "Inspect the flagged code lines and apply the analyzer fix.",
            "classification": _default_classification(domain, category, severity),
        }
    return {
        "title": f"{friendly_category(category)} Notice",
        "explanation": "Automated code checks flagged a potential issue on these lines.",
        "why_it_matters": (
            "Addressing code warnings before merging reduces security exposure "
            "and maintenance bugs."
        ),
        "suggested_correction": (
            "Inspect the flagged code snippet and update it to follow secure coding practices."
        ),
        "classification": _default_classification(domain, category, severity),
    }


def describe_finding(
    *,
    rule_id: str,
    category: str,
    severity: str,
    raw_message: str,
    raw_suggested_fix: str = "",
) -> dict[str, str]:
    """Produce redacted, structured finding guidance shared across GitHub & Dashboard."""
    tpl = rule_template(rule_id, category, severity.upper())
    clean_msg = redact_secret_text(raw_message.strip())
    clean_fix = redact_secret_text(raw_suggested_fix.strip())
    explanation = clean_msg or tpl["explanation"]
    domain = classify_finding_domain(category)
    return {
        "title": tpl["title"],
        "category_label": friendly_category(category),
        "domain": domain,
        "domain_label": _DOMAIN_LABELS.get(domain, "General Code Quality"),
        "classification": tpl["classification"],
        "explanation": explanation,
        "problem_description": explanation,
        "why_it_matters": tpl["why_it_matters"],
        "technical_impact": tpl.get("technical_impact") or tpl["why_it_matters"],
        "recommendation": clean_fix or tpl["suggested_correction"],
    }


def extract_code_context(
    lines: Sequence[str],
    *,
    line_start: int,
    line_end: int,
    context_radius: int = 3,
    max_line_chars: int = 220,
) -> list[dict[str, Any]]:
    """Return bounded, secret-redacted source context lines around a finding span."""
    total = len(lines)
    if total == 0 or line_start < 1 or line_start > total:
        return []
    hi_target = max(line_start, min(total, line_end if line_end >= line_start else line_start))
    lo = max(1, line_start - max(0, context_radius))
    hi = min(total, hi_target + max(0, context_radius))
    return [
        {
            "line": idx,
            "code": redact_secret_text(str(lines[idx - 1])).rstrip("\r\n")[:max_line_chars],
            "highlight": line_start <= idx <= hi_target,
        }
        for idx in range(lo, hi + 1)
    ]


def build_github_file_url(
    repo: str | None,
    head_sha: str | None,
    file_path: str,
    line_start: int,
    line_end: int = 0,
) -> str | None:
    """Build a direct GitHub blob permalink for an analyzed PR file and line span."""
    repo_clean = (repo or "").strip()
    sha_clean = (head_sha or "").strip()
    path_clean = file_path.replace("\\", "/").lstrip("./")
    if (
        not repo_clean
        or "/" not in repo_clean
        or repo_clean.startswith("local/")
        or not sha_clean
        or sha_clean == "working-tree"
        or not path_clean
        or line_start < 1
    ):
        return None
    owner, name = repo_clean.split("/", 1)
    if not owner or not name:
        return None
    encoded_path = quote(path_clean, safe="/")
    end_ln = line_end if line_end > line_start else line_start
    anchor = f"L{line_start}-L{end_ln}" if end_ln > line_start else f"L{line_start}"
    return f"https://github.com/{quote(owner)}/{quote(name)}/blob/{quote(sha_clean)}/{encoded_path}#{anchor}"
