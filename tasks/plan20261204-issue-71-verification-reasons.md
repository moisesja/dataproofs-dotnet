# Plan — issue #71 verification reasons

Stack on PR #86, `fix/issue-66-canonicalizer-exceptions` at
`db45d2d6618514b25f1b81999e7c24c235f95fa6`. Work on
`feat/issue-71-verification-reasons`.

## Owner intent

Keep `PROOF_VERIFICATION_ERROR` and allow a caller to distinguish the five
conditions in issue #71 without retaining message text or document content.
The milestone plan and its stacked implementation were approved.

## Evidence

The pipeline reaches the same W3C code for expired proofs and unsupported
suite dispatch. BBS verification also uses it for parser refusals and for a
provider rejection. The [September CRD](https://www.w3.org/TR/2026/CRD-vc-di-bbs-20260910/)
§§3.2.2 and 3.2.4 distinguish baseline headers 02 and 03 and six optional
feature headers 04 through 09. The current decoder verifies the bounded
multibase envelope once and the derived verification surface recognizes
only baseline derived proofs. Headers for pseudonyms in some vendored
examples use the same bytes as the combined optional feature.

## Decisions

0. Target milestone 2.2.0 (strike if wrong). No version or release change.
1. Add nullable `ProofProblem.Reason` and stable string constants to
   `ProofProblemCodes`. Preserve the existing factory signature and use a
   separately named additive factory for newly classified failures. The analyzer
   rejects a longer overload beside the existing optional arguments.
2. Classify unsupported suite dispatch, expiry, incompatible baseline kind,
   unsupported BBS feature, and actual cryptographic verification failure.
   A BBS provider rejection can also represent its configured limit.
3. Classify BBS from the existing bounded decode, before reading unsupported
   payloads. Only use a kind or feature reason for a recognized header
   followed by payload bytes. Unrecognized headers and failed envelope decoding stay unclassified.
4. Issue #68 can use the same proof-kind reason when introducing explicit
   base verification. Issue #67 can define a presentation-header reason.
   The separate #75 budget diagnostic can remain distinguishable.

## Verification

- [x] Show focused reason assertions fail when the feature surface exists
  but results still follow predecessor behavior.
- [x] Run the focused tests again, then the full applicable local gates.
- [x] Audit all new public names, examples and docs.
- [x] Complete two independent static defensive review passes.
- [x] Prepare the verified changes for the stacked PR.

## Review

On `db45d2d` with only the new data declarations and test assertions added,
both pipeline rows and all nine BBS reason rows failed on absent reasons.
The unknown-header control passed. In a separate worktree, dropping reasons
from the new factory failed 15 rows. Keeping the new factory and deliberately
overclassifying short or unknown headers and a legacy context refusal failed
six guard rows. These controls did not modify the verification verdict.

Independent static review checked the bounded decoder, both header guards,
legacy fallback, binary API continuity, and public claims in two passes.
The review prompted the header-only and pre-cryptography context-refusal
controls. No remaining findings.

Release build passed with zero warnings and errors. The solution passed all
4,907 tests with zero skips across API surface (7), DI (11), Cose (129),
Jose (2,071), Core (745), Legacy (609), and Rdfc (1,335).
Dependency hygiene, API scan, sample coverage, and all 16 samples passed.
The pinned JavaScript verifier checked four BBS disclosures. The macOS
arm64 Native AOT gate compared 29 deterministic values across four reports
and completed cross-verification and both IL-scan checks. Package installation
smoke runs in GitHub CI when the stack targets main. No dependency changed.

## Sync with main after #86 merged (2026-12-07)

The owner merged #86 as 4dff0aa, and GitHub retargeted #87 to `main`. On 2026-12-07 the owner asked to sync #87.
`main` (16c2972) was merged into the branch, by merge and not rebase, as 6359543.

- Conflicts:
  - `CHANGELOG.md`: kept the #71 entry and main's rewritten #70 entry.
  - `PipelineErrorPathTests.Verify_MalformedTimestamps_FailWithoutThrowing`: kept main's four-row theory and
    added this branch's assertion that a malformed timestamp carries no `Reason`.
- Auto-merged files checked by hand where both sides changed behaviour:
  - Legacy verification: #85's proof-context refusal returns before the signature check, so
    `signatureRejected` stays false and that refusal gets no reason.
  - bbs-2023 verification: #75's message limit returns before the BBS verifier, #86's two scoped data-loss
    returns are unchanged, and `FailureWithReason` covers only the parse failure and the verifier's false.
  - `Bbs2023ProofValue`: main's `UndisclosedMessageCount` and limit comment sit outside this branch's
    `TryParseDerivedProof` refactor.
- Verification at 6359543:
  - Release build with `--no-incremental /warnaserror`: 0 warnings, 0 errors.
  - 5,071 tests passed, 0 failed, 0 skipped: ApiSurface 8, DI 11, COSE 129, JOSE 2,071, Core 789,
    Legacy 617, RDFC 1,446.
  - ac-6, ac-7 and ac-9 exit 0, and all 16 samples run. The regenerated coverage report adds this branch's
    seven public members.
  - Key-store filters: Core 4 and RDFC 147 passed, 0 skipped. The pinned JavaScript stack verifies four
    disclosures. Branch whitespace is clean.
  - The ac-12 AOT legs and the ac-10 package install were left to CI.

### PR #87 review, round 1 (review 6221288760 on 21e7be9, 2026-12-07T12:34:10Z)

One nonblocking finding and no merge blocker. The reviewer reported all 5,071 Release tests passing on 21e7be9
with zero skips.
On 2026-12-07 the owner asked for the small requests to be added.

- **Finding (test gap):** the bbs-2023 message-limit tests check the W3C code and message of the refusal, not its
  `Reason`. If that refusal acquired `CRYPTOGRAPHIC_VERIFICATION_FAILED`, a consumer that reads only the code and
  reason (#71) would report a valid proof as a cryptographic failure, and every test would still pass.
- **Reproduction:** mutant M1 below makes the limit refusal carry that reason. All 76 `Bbs2023ConformanceTests`
  pass with it on 21e7be9. M2, M3 and M5 show the same gap for the sweep below.
- **Fix (tests only, no `src` change):**
  - `HasVerificationFailure` now also requires a null `Reason`, by delegating to the file's `AssertReason`.
  - `DerivedRevealVector_WithWrongKeyRetainsOrdinaryVerificationFailure` used the same helper for a real verifier
    rejection, so it now asserts `CRYPTOGRAPHIC_VERIFICATION_FAILED` through `AssertReason`.
  - Same-class sweep, meaning refusals that a consumer could mistake for a cryptographic failure:
    - `VerifyProof_ReportsDataLossOnlyForTheCanonicalizersTypedFailure` now requires a null `Reason` for the
      bbs-2023 data-loss result (#86) and for its unexpected-failure result.
    - `EddsaJcs2022VectorTests.ProofPurposeFieldMismatch_FailsWithProofVerificationError` now requires a null
      `Reason`. The pipeline refuses a validly signed proof whose purpose differs, with the same
      `PROOF_VERIFICATION_ERROR` code.
    - Legacy #85's proof-context refusal was already pinned (`ConstructedVariantOnlyTests`). Domain and challenge
      refusals carry their own W3C codes.
- **Mutants:** each was applied to the suite or pipeline and run against the reviewed tests and the new tests.

  | # | Mutant | Reviewed tests (21e7be9) | New tests |
  |---|---|---|---|
  | M1 | Message-limit refusal carries `CRYPTOGRAPHIC_VERIFICATION_FAILED` | pass (gap) | 7 fail |
  | M2 | bbs-2023 data-loss result carries it | pass (gap) | 2 fail |
  | M3 | bbs-2023 unexpected-failure result carries it | pass (gap) | 2 fail |
  | M4 | The verifier's false loses the reason (control) | 1 fails | 2 fail |
  | M5 | Pipeline purpose refusal carries it | pass (gap) | 1 fails |

  M1 to M4 ran the 76 `Bbs2023ConformanceTests`, and M5 ran the 36 Core `W3c` tests. `src` was restored after
  each mutant run.
- **Adversarial pass:** skipped. The change touches only tests, and no `src` file changed.
- **Verification:**
  - Full gate on the BBS edits, before the purpose pin was added:
    - Release build with `/warnaserror`: 0 warnings, 0 errors.
    - 5,071 tests passed, 0 failed, 0 skipped.
    - ac-6, ac-7 and ac-9 exit 0, and all 16 samples run.
    - Key-store filters: RDFC 147 and Core 4 passed, 0 skipped.
    - Whitespace clean.
  - After the purpose pin, on the final tree:
    - The Release build was rerun with 0 warnings.
    - All 5,071 tests passed again, 0 skipped.
    - Whitespace clean.
  - The pinned JavaScript stack was not rerun, because no bbs-2023 or RDFC output changed. ac-12 and ac-10 are
    left to CI.
- **Not folded in (owner's call):** none.
