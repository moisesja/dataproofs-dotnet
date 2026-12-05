---
name: dataproofs-verify
description: The dataproofs-dotnet done gate, a local mirror of the build-and-test job and the PR-time ac jobs in ci.yml (ac-1 to ac-4, ac-6 to ac-10, ac-12), with honest reporting of what ran and what did not. Use before calling any change done, before opening or updating a PR, after fixing review or adversarial findings, or when asked to verify, prove it works, or run the tests or gates.
---

# dataproofs-dotnet verification gate

`main` requires 12 CI checks (ruleset `main: required CI`; re-verify with the `gh api …/rules/branches/main`
command in `RELEASING.md`). This runs their local equivalents so a PR lands green. Commands are copied from
`.github/workflows/ci.yml`. Where they disagree, `ci.yml` wins and this file gets fixed. (ac-5 is retired; ac-11
runs only in `publish.yml`.)

## Always

1. Build with zero warnings:
   `dotnet build DataProofsDotnet.sln --configuration Release /warnaserror`
   Add `--no-incremental` after analyzer, `PublicAPI` or source-generator changes.
2. Tests: `dotnet test DataProofsDotnet.sln --configuration Release --no-build`.
   - Report passed / failed / skipped per project. The bar is **0 failed**.
   - Every skip is reported with its reason. Only `[BbsFact]` / `[BbsTheory]` tests (Rdfc) may skip, and only
     when the native BBS library is missing for the RID. On the RIDs NetCrypto ships it for (osx-arm64, osx-x64, linux-x64,
     linux-arm64, win-x64) expect 0 skipped.
   - Never add a skipped test (CONTRIBUTING.md).
3. Gate tools, after step 1:
   - ac-6: `dotnet run --project tasks/dependency-hygiene --configuration Release --no-build`
   - ac-7: `dotnet run --project tasks/api-surface-scan --configuration Release --no-build`
   - ac-9: `dotnet run --project tasks/samples-coverage --configuration Release --no-build`, then every sample
     to exit 0:
     ```bash
     set -euo pipefail
     for proj in samples/DataProofsDotnet.Samples.*/; do
       echo "=== ${proj} ==="
       dotnet run --project "${proj}" --configuration Release --no-build
     done
     ```
   The ac-6 / ac-7 reflection gates live in `tests/DataProofsDotnet.ApiSurface.Tests`, already run in step 2.
4. Whitespace on the whole branch, not only the working tree:
   `git fetch origin main && git diff origin/main...HEAD --check && git diff --check`

## When the change touches them

- **bbs-2023 or RDFC output (ac-1).** The pinned JavaScript stack verifies the .NET disclosures:
  `npm ci --ignore-scripts --prefix tasks/check-bbs-interop && npm test --prefix tasks/check-bbs-interop`
- **Key-store signing (ac-8).** Two filters must pass:
  - the Core `KeyStoreSigning` filter;
  - the Rdfc `Bbs2023KeyStoreTests` filter, with `Skipped: 0`. Its tests are `[BbsFact]` / `[BbsTheory]`, so they
    skip without the native BBS library, and CI fails on any skip.
- **Serialization, public paths or a dependency (ac-12).** Run the steps of the `ac-12` job in `ci.yml` locally,
  with your RID instead of `linux-x64` (needs clang). Each leg is explained in `tasks/aot-smoke/README.md`, but
  `ci.yml` is the full set:
  - four emits, each with its `jq -e` runtime check;
  - the compare;
  - all four cross-verifies;
  - the IL scan, `--self-test` first.

  Zero analyzer warnings from our own build say nothing about unannotated dependencies (lessons 2026-10-26).
- **Packaging, dependencies or versions (ac-10).** CI packs all six packages at `0.0.0-smoke.<run>.<attempt>`
  and installs each one that has a smoke app in `tasks/smoke/` (five; Legacy has none) into a clean console app.
  - For a local smoke install, pack at a unique version, never a release version: a package cache that holds a
    published package at that version serves it in place of yours (#50).
  - `dataproofs-release`'s pack-only check is the one exception, and it cleans the cache afterwards.

## On the PR

`gh pr checks <N>` must show every job green on the **current head**. Record the run.

## Reporting rules

- Report numbers: warnings and errors, per-project test counts, each gate's exit code, and what was **not** run
  and why.
- A build or test run that stalled, was killed or timed out is not a pass. Say so.
- Use `set -o pipefail` whenever output goes through `tee`: a piped `tee` hides the failure. macOS has no
  `timeout`; use a background run instead.
- Sandbox named-pipe or socket failures (MSBuild nodes, test hosts): re-run outside the sandbox and say that
  you did.
- State environment limits (e.g. `NuGetAudit=false`, SourceLink warnings in an archive copy); don't hide them.
- Nothing goes under "what held" unless it was run on this head.
