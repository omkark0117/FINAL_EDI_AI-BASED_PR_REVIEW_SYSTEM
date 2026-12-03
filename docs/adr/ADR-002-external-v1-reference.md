# ADR-002: External Read-Only V1 Reference Strategy (Amending D1)

- **Status:** Accepted
- **Date:** 2026-12-03
- **Amends:** Binding Decision D1 (Master Build Prompt §2)
- **Context Reference:** `docs/baselines/v1_audit.md`

---

## 1. Context

Binding Decision D1 originally assumed ReflexiGuard V2 would be built inside the existing V1 Git repository (`v1-baseline` tag + `src/` moved into `legacy/` on `v2/dev`).

Phase 0 repository inspection revealed that:
1. The canonical V2 repository (`C:\Users\DELL\Desktop\FINAL_EDI_AI-BASED_PR_REVIEW_SYSTEM`, remote `https://github.com/omkark0117/FINAL_EDI_AI-BASED_PR_REVIEW_SYSTEM.git`) starts cleanly with only `README.md` (`1b6c4c9`, `68c62e8` on `main`) and does **not** contain the V1 Git commit history.
2. The active V1 codebase resides externally at `C:\Users\DELL\ReflexiCode-Guard` (remote `https://github.com/vivekkhiratkar001-hub/ReflexiCode-Guard.git`, branch `feat/semantic-validation-and-dashboard` at `70e9db4` plus uncommitted local edits/tests passing `463 passed, 8 subtests passed`).

Creating a `v1-baseline` tag in the V2 repository without V1's commit history would be misleading, and copying uncommitted/scratch V1 files into `legacy/` would pollute the clean V2 repository.

---

## 2. Decision (Option A — Clean V2 with External Read-Only V1 Reference)

1. **Keep V1 untouched:** `C:\Users\DELL\ReflexiCode-Guard` is maintained strictly as an external, read-only V1 reference. No files, branches, or Git history in `C:\Users\DELL\ReflexiCode-Guard` will be modified or deleted.
2. **Canonical V2 repository & branches:** All V2 development happens on branch `v2/dev` (branched from `main` at `68c62e8`) in `https://github.com/omkark0117/FINAL_EDI_AI-BASED_PR_REVIEW_SYSTEM.git`. `main` remains untouched until human-approved merge in Phase 7.
3. **No `v1-baseline` tag and no `legacy/` copy:** Neither a synthetic `v1-baseline` tag nor a `legacy/` directory will be created in the V2 repository.
4. **Parity & test porting:** `docs/baselines/v1_audit.md` preserves the audited V1 inventory and V1-to-V2 parity matrix. Desired V1 behaviors and regression tests will be ported cleanly into V2's `tests/` suite as each corresponding phase is implemented, and verified against the parity matrix in Phase 7.
5. **No un-gated pushes:** Nothing is pushed to GitHub except through the `scripts/ship.py` gate (starting in Phase 1).

---

## 3. Consequences

- **Positive:** V2 starts with a clean Git history, zero legacy scratch/patch bloat, zero dual-tree maintenance inside `FINAL_EDI_AI-BASED_PR_REVIEW_SYSTEM`, and full preservation of the working V1 reference on disk.
- **Trade-off:** Phase 7 V1 parity checks will reference `docs/baselines/v1_audit.md` and read-only comparisons against `C:\Users\DELL\ReflexiCode-Guard` rather than an in-repo `legacy/` tree; since no `legacy/` tree exists, Phase 7 will skip deleting `legacy/` and instead verify full parity matrix coverage.
