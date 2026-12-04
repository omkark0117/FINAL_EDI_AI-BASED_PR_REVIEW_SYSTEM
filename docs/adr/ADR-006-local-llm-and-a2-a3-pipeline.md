# ADR-006: Local Ollama LLM Provider, Context Retrieval, and A2/A3 Arms

- **Status:** Accepted
- **Date:** 2026-12-04
- **Phase:** Phase 4

## Context
Phase 3 established deterministic static PR analysis (Arms A0 and A1). Phase 4 adds local CPU-only LLM review capability (Arms A2 and A3) within the 15.69 GiB Windows laptop envelope established in ADR-001 while preserving strict zero-cloud-exfiltration, zero-host-execution, single-orchestrator, and single-cache invariants.

## Decision
1. **Single `LLMProvider` Interface (`llm/provider.py`) & Local `OllamaProvider` (`llm/ollama.py`):**
   - `OllamaProvider` communicates exclusively with local loopback Ollama endpoints (`localhost`, `127.0.0.1`, `::1`), rejecting external cloud LLM hosts with `ConfigError` (`CLOUD_LLM_FORBIDDEN`) and never auto-pulling missing models.
   - Streaming `/api/chat` enforces ADR-001 timeouts (`llm_connect_sec`, `llm_ttft_max_sec`, `llm_stall_sec`, `llm_total_cap_sec`) bounded by the shared `Deadline`, immediately closing HTTP streams on abort/timeout/stall.
   - One resident model and one concurrent LLM slot (`llm_slots=1`, queue `4`) are enforced via `PriorityTaskScheduler` and `ResourceManager`; optional `deep_model` swap requires both explicit configuration (`allow_model_swap=True`, `deep_model` installed) and RAM admission.
2. **Additive Configuration (`config/settings.py`):**
   - `LLMSettings` adds `default_review_depth` (`"A1"`), `one_resident_model_only` (`True`), `allow_model_swap` (`False`), `a3_num_predict` (`500`), and `deep_model_ram_gib` (`4.80`), keeping `num_ctx=4096`, `num_thread=8`, `temperature=0.0`, `seed=42`, and `keep_alive="10m"`.
   - Prompt caps remain anchored in `BudgetSettings` (`a2_prompt_token_cap=1200`, `a3_prompt_token_cap=3000`, `max_findings_per_unit=3`).
3. **Structured Output & Untrusted Validation (`llm/structured.py`, `llm/prompts/`, `validation/findings.py`):**
   - Prompts wrap repository code and docs in boundary markers (`<<<BEGIN_UNTRUSTED_*>>>`) and prohibit following instructions embedded inside PR text.
   - Raw LLM JSON undergoes strict Pydantic parsing, optional 1-shot bounded JSON repair, and full `validate_findings` + changed/context path verification before entering `deduplicate_findings` (where deterministic scanner findings keep precedence) or `SQLiteStore.put_llm_findings(..., validated=True)`.
   - A3 comment-only test suggestions use `Finding(category="test_suggestion", severity=Severity.INFO, rule_id="llm/test-suggestion")` without modifying Phase 1 frozen `Finding` / `ReviewResult` schemas or executing generated code.
4. **Lightweight Deterministic Retrieval (`retrieval/code_index.py`, `retrieval/docs.py`):**
   - Uses Phase 3 Tree-sitter `ChangedUnit` / `SymbolIndex` definitions plus SQLite FTS5/BM25 (`repo_docs_fts`) rather than introducing a vector database, strictly enforcing token/passage caps and secret redaction.

## Consequences
- Arms `A0`, `A1`, `A2`, and `A3` execute through the single `ReviewOrchestrator` without breaking any A0/A1 workflows when Ollama is stopped or denied by memory pressure.
- No PR code leaves localhost, and Phase 5 learned escalation policy remains cleanly decoupled.
