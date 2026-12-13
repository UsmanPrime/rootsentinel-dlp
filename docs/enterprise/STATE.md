# RootSentinel Enterprise state

| Item | Checkpoint |
|---|---|
| Academic baseline | `339103dfa9decac34b07f1c5015ef69e1924361e`. Protected `main`, seven phase tags, 195 recovery refs and the fourteen authoritative deliverables are preserved. Existing deployment and policy configuration are untouched. |
| Enterprise workflow | The owner creates `academic-v1.0.0` and `enterprise/integration` at the academic commit, and starts with `enterprise/chunk/e1-detection-baseline`. Publish the integration base and tag with the first substantive feature branch so that reviewed PRs have a destination. Merge only through reviewed PRs. GitHub CI has unrestricted `push` and `pull_request` triggers. Render targets `main` after checks pass. |
| Environment | Native Python 3.13.4 in `E:\RootSentinel-Dev\venv`. Backend test lock installed with hashes and cache disabled. Fresh test directories under `E:\RootSentinel-Dev\pytest`, temporary runtime work under `E:\RootSentinel-Dev\tmp`. Cache budget 4 GiB. Docker and its optional 8 GiB budget are outside E1.1. |
| Active scope | E1.1 defines a bounded-view contract and an independent evaluation baseline. There is no activation path, schema migration, parser dependency or change to v1–v6. See [roadmap](ROADMAP.md) for dependencies, contracts, gates and ownership. |

## Work packages and changed files

| Owner | Reviewable package |
|---|---|
| UsmanPrime | `backend/app/content_views.py`, `backend/app/profile_readiness.py` and `backend/tests/test_enterprise_content_views.py`. The contract reserves aggregate budgets, records deterministic lineage, fails closed and verifies original bytes before future backfill. Transfer tests exercise the real gateway through a test-local adapter. |
| alishba-1805 | `fixtures/enterprise-e1-manifest.json`, `scripts/evaluate_enterprise.py` and `backend/tests/test_enterprise_evaluation.py`. The 34-case corpus is frozen by source split. Reporting separates detection, false blocks, false negatives and defensive refusals. The existing v6 scanner supplies the reference observations. |
| Joint review | `docs/enterprise/STATE.md` and `docs/enterprise/ROADMAP.md`. Both packages are prepared for review. Individual reviews, Git authorship and publication are pending. |

## Development mode

**Current mode is DAY.** Target the strongest verified enterprise release by December 16, 2026, before access expires on December 17. Prioritize E1 detection and evidence, then E2 streaming, E3 workers and isolation, E4 independent trust, E5 managed channels, E6 administration and E7 qualification. Qualify only the scope supported by evidence. Commercial infrastructure, credentials, driver signing and external approvals are separate dependencies.

- **DAY.** Work sequentially, with one test worker and a target of 500–750 MB additional memory. Prefer coherent implementation packages, review and integration with small correctness and security tests. Use GitHub Actions for the full matrix once branches are published. Defer local full regression, load tests, native compilation, Chromium automation, OCR and Docker infrastructure. Check available physical memory before expensive work. Below 2.5 GB, launch no heavy subprocesses. Below 2 GB, continue only lightweight inspection and documentation. Use below-normal priority for CPU-intensive project subprocesses where supported.
- **NIGHT.** Activate only on explicit owner request. Work through the verification backlog. Allow required Docker, PostgreSQL, browser automation, OCR, native builds and benchmarks. Start with at most two test workers and two native build jobs. Measure CPU and physical memory and aim to leave at least 2.5 GB of headroom. Bound timeouts and retries and avoid memory, disk or thermal exhaustion. Continue independent checks after failures. Stop at unsafe dependencies, security blockers, destructive operations or required owner approval.
- **Storage and isolation.** Reuse `E:\RootSentinel-Dev\venv` and put generated data, temporary runs and caches on E: where supported. Preserve the 4 GiB cache budget and seek approval before exceeding infrastructure storage budgets. Use the canonical checkout and a minimal, verified file handoff if contributor isolation requires it. Leave historical directories, Academic Deliverables, hosted-secrets and Private Recovery alone. Preserve concise evidence, then remove disposable output. Keep Windows power, paging and security settings and unrelated processes untouched. Avoid continuous polling and persistent development processes.

## Verification and next action

- Lock installation and dependency consistency passed. The virtual environment occupies about 92 MiB. All three disposable run directories were cleared after recording results. The manifest digest is `3af26145d32c8eed081fdfd718f3a586e6d4baee05f36d90ff79f2edbfa7fcfa`.
- The legacy fixture and CDC checks passed. The standalone 24-case v6 pilot reproduced its tracked result bytes with SHA-256 `1f33c40c7c93fc9408eb9ddaa114bf6c46427b3a0a6064f86bda11df9b9d7b9b`.
- The targeted SQLite run passed 285 tests and 602 subtests, including the 79-case academic evaluation, v1–v6 policies, gateway enforcement and receipts. After the final edits, both E1.1 modules passed all 23 tests. The locked TestClient reported one Starlette/httpx deprecation warning per run. PostgreSQL and the remote enterprise CI run are pending.
- On the new corpus, v6 recorded 4 detections, 7 true clears, 4 false negatives, 0 false blocks and 2 defensive refusals in each 17-case split. The missed categories are BOM-less UTF-16, wrapped hex, wrapped Base32 and the separator-altered canary. These counts are independent of both academic evaluations.
- Prepare the two genuine contributor work packages for sequential review and PRs into `enterprise/integration`. Each contributor verifies their own Git and GitHub identity, accepts the work they commit, and gets peer approval and CI for the exact reviewed head. Preserve the prohibition on Co-Authored-By trailers.
- The canonical tree contains the eight prepared E1.1 paths. The proposed local and remote enterprise refs are absent. The owner starts publication with the reviewed systems package, then the evaluation package. Start dependent E1 work on the approved feature branch after both E1.1 PRs merge and exact integration CI passes. Independent work may continue during remote CI. Record any provisional dependency and its lightweight check before proceeding.

## E1 implementation order

1. **A. Extended transformed views.** Start with strict wrapped hex as a vertical slice through the bounded inspection contract. Charge recognition before scanning, reserve decoded bytes before allocation, distinguish ambiguous and malformed recognized input, and reuse exact-match and canary lookup. Commit provenance to the raw parent and keep node occurrences distinct from content-level matching deduplication. Extend the same package to wrapped Base32, confidence-gated BOM-less UTF-16 and supported text normalization. Test aggregate budgets, recursion, duplicates and cycles before exposing the package through an opt-in policy. Preserve v1 through v6 unchanged.
2. **B. Bounded extraction.** Add bounded gzip and tar, reuse ZIP handling where justified, and define isolated document and OCR adapter contracts. Keep dependency-heavy execution for NIGHT. Cover unsupported, malformed, encrypted, incomplete and exhausted input with explicit decisions.
3. **C. Source-code-aware detection.** Add versioned, language-aware token normalization and Winnowing with separately qualified match and coverage thresholds. Define structural fingerprints within supported syntax. Keep identifier normalization explicit and avoid semantic equivalence claims.
4. **D. Canary and registry integration.** Add canonical canary and supported separator matching with view-relative evidence, authenticated original-byte backfill, and profile readiness bound to registry revision. Keep originals transient. Enable only through a new opt-in policy after security gates pass.

## Verification backlog

IMPLEMENTED means the code exists. LOCALLY VERIFIED means targeted checks pass. CI VERIFIED requires the matrix for the exact commit. QUALIFIED requires the applicable release gates. BLOCKED means a named dependency prevents progress. Security-critical changes require qualification before merge or promotion.

| Feature or invariant | Required check | Local lightweight result | Remote CI | NIGHT work | Release-blocking |
|---|---|---|---|---|---|
| E1.1 inspection, backfill and evaluation foundation | Aggregate budgets, deterministic lineage, fail-closed transfer, frozen corpus and legacy verification | LOCALLY VERIFIED. Use the recorded E1.1 results without repetition. | BLOCKED pending owner publication and reviewed PRs | Run only targeted diagnostics if CI exposes an environment-specific issue. | Yes, both packages need review and exact-commit CI. |
| A. Extended transforms and release integrity | Recognition, ambiguity, cap boundaries, view deduplication, raw commitments and zero delivered bytes on refusal | BLOCKED pending E1.1 integration | Pending | Measure worst-case scan time and memory on the fixed corpus if the release gate requires it. | Yes, qualify before opt-in policy promotion. |
| B. Archive and extraction safety | Expansion bounds, partial reads, nested and encrypted input, parser isolation | Pending implementation | Pending | Qualify any approved external parser or OCR dependency in isolation. | Yes for each enabled adapter. |
| C and D. Detection quality and registry integration | Legacy compatibility, detection versus refusal, tenant and visitor scope, backfill integrity and stale revision rejection | Pending implementation | Pending | Run the frozen held-out corpus once after tuning on development data. Measure accuracy by supported category. | Yes for each enabled profile. |
