# Plan — issue #67 BBS presentation headers

Branch: `feat/issue-67-bbs-presentation-header`. Predecessor: PR #87 at
`67b8e1846e7976621be6b659f67f85218c31913d`. Owner approved the 2.2.0 milestone workflow.

## Owner intent and evidence

A verifier can read a BBS-derived proof's authenticated presentation header or
require a verifier-supplied byte sequence through the suite and pipeline.
The current derived-proof parser reads the byte string and BBS verification
authenticates it, but successful results discard it. The September BBS draft
§3.3.4 step 2.1 and §3.3.5 step 6.1 supply it to baseline proof generation and
verification. The pinned Digital Bazaar verifier uses an optional
`expectedPresentationHeader` in `lib/verify.js`; our public result only exposes
the authenticated value after successful verification.

## Decisions

0. Target the 2.2.0 milestone (strike if wrong). Use the separate release
   process for versioning and publication.
1. Add nullable byte memory to pipeline options and per-proof results. Null
   means unfurnished or unchecked as appropriate, and empty is a byte sequence.
   The existing three-argument suite call remains. A required fourth
   `ReadOnlySpan<byte>` argument gives the direct call the same check without
   extending the third-party suite interface.
2. Compare only successful outcomes using the same fixed-time comparator on
   both paths. A non-matching or missing authenticated header yields
   `PROOF_VERIFICATION_ERROR` with a specific reason and fixed message. In the
   pipeline each proof must meet a supplied expectation, consistent with other
   per-proof expectations.
3. Snapshot the expectation before code supplied by the caller runs. Preserve
   other verification failures and their reasons. Keep freshness and one-time
   use with the application that issues the header.

## Checklist

- [x] Confirm published and pinned reference behavior, base and owner intent.
- [x] Add matching, incorrect, empty, absent, resolver and proof-set checks.
- [x] Implement the additive surface and one comparison policy.
- [x] Update API baselines, PRD, changelog, and sample.
- [x] Prove targeted controls, full local gates and independent defensive review.
- [ ] Open the stacked PR and hand off monitoring.

## Review

The issue diff implements the options, authenticated result and direct overload,
one shared comparer, and coverage in the BBS sample and AOT smoke. Existing
typed calls and the suite interface retain their signatures. Reflection on the
BBS verification method by name alone now requires signature selection.

The targeted tests on predecessor 67b8e18 reported missing API symbols. Isolated
runtime controls retained the added API while changing the policy, using the
published valid BBS fixture and normally signed local proofs.

| Control | Failed | Passed |
| --- | ---: | ---: |
| Skip the byte comparison | 3 | 2 |
| Permit a missing authenticated header | 1 | 4 |
| Treat a required empty value as unset | 1 | 4 |
| Reject matching authenticated bytes | 4 | 1 |
| Snapshot direct expectation after the canonicalizer | 1 | 1 |
| Snapshot pipeline expectation after resolution | 1 | 1 |
| Return a header on ordinary cryptographic failure | 1 | 1 |

Release build had zero warnings and errors. Test runs passed with zero failures
or skips: API surface 7, Core 745, COSE 129, dependency injection 11, JOSE 2,071,
Legacy 609, and RDFC 1,339 (4,911 total). The Core and BBS key-store filters
passed 4 and 132 tests, respectively. Dependency, public API, sample coverage,
all 16 samples, and the pinned JavaScript interoperability check passed.
The four local macOS arm64 AOT parity legs, artifact verification, and IL
warning allowlist passed after retrying sequentially following a file-based
assembly resolution failure during the concurrent run. Both independent static
defensive passes found no blocker. Hosted CI runs on retarget to main.

## Sync with main after #87 merged (2026-12-07)

The owner merged #87 as 6d07084, and GitHub retargeted #88 to `main`. On 2026-12-07 the owner pointed out that #88
was stacked on #87. `main` (6d07084) was merged into the branch, by merge and not rebase, as b560483. Git reported
no textual conflicts.

- Auto-merged files that both sides changed:
  - `CHANGELOG.md`: this branch's #67 entry sits beside the #71 entry under Added.
  - `dataproofs-prd.md`: this branch's FR-12 presentation-header paragraph and main's edits are both kept.
  - The BBS sample README, the Core `PublicAPI.Unshipped.txt` and `Bbs2023ConformanceTests` also auto-merged.
- bbs-2023 verification, checked by hand:
  - #75's message limit still returns before the BBS verifier.
  - #86's two scoped data-loss returns are unchanged.
  - #87's reasons are still on the parse failure and on the verifier's false.
  - This branch's header policy wraps only the verified result.
- Verification at b560483:
  - Release build with `--no-incremental /warnaserror`: 0 warnings, 0 errors.
  - 5,075 tests passed, 0 failed, 0 skipped: ApiSurface 8, DI 11, COSE 129, JOSE 2,071, Core 789, Legacy 617,
    RDFC 1,450. The four presentation-header tests are among them.
  - ac-6, ac-7 and ac-9 exit 0, and all 16 samples run. The regenerated coverage report adds this branch's four
    public members.
  - Key-store filters: RDFC 147 and Core 4 passed, 0 skipped. The pinned JavaScript stack verifies four
    disclosures. Branch whitespace is clean.
  - The ac-12 AOT legs and the ac-10 package install were left to CI.
