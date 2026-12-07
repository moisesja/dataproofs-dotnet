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
   *Amended 2026-12-07 (PR #88 review 6227469727, P2):* the fourth argument made a
   second `VerifyProof` overload, which broke `var verify = suite.VerifyProof;`
   (CS8917) and name-only reflection. The direct check is now a separate method,
   `VerifyProofWithPresentationHeader`, and `VerifyProof` keeps its one signature.
   *Amended 2026-12-07 (PR #88 review 6230122884, P2):* "nullable byte memory" became
   `byte[]?` on both properties. With `ReadOnlyMemory<byte>?`, a null `byte[]`
   converted to a present empty header. Null now means absent, and only an empty
   array means an empty header. The bytes are copied on set and on get. The direct
   method takes `byte[]` and refuses null.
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
*Correction 2026-12-07:* the overload also broke method-group conversion of
`VerifyProof`. Round 1 below renamed the new entry point, so name-only reflection
binds again.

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

### PR #88 review, round 1 (review 6227469727 on f3df259, 2026-12-07T18:42:38Z)

One thorough review (one P2, two P3), with no PR comments or inline comments. The owner asked for the review's
fixes and also for FR-3's general description of verification reasons to name the new reason.

**Review findings, reproduced on f3df259**

| # | Finding | Reproduction on f3df259 | Fix | Proof |
|---|---|---|---|---|
| R1 [P2] | The second `VerifyProof` overload breaks `var verify = suite.VerifyProof;` | `Bbs2023SourceCompatibilityTests` fails to compile with CS8917. With an explicitly typed delegate it compiles, and then `GetMethod("VerifyProof")` throws `AmbiguousMatchException` | 3c9260b: the new entry point is `VerifyProofWithPresentationHeader`. The call sites, the API baseline, the samples-coverage report, the CHANGELOG, FR-12 and the sample README follow | The test passes from 3c9260b |
| R2 [P3] | The mixed-set test runs in one order only | M1 (check only the last proof) passes the original order | c7d0bd2: a theory over both orders that asserts the suite at each position, each result and the verdict | M1 fails the reversed order, and M2 (check only the first proof) fails the original order |
| R3 [P3] | The sample's fixed header has no label | Wording | 7b712cc: the value is the W3C vector's header (`BBSDeriveMaterial.json`, `presentationHeaderHex: 113377aa`), and a live verifier generates a fresh header per request and accepts it once | `DerivedProof_RequireOrReadPresentationHeader` reads `11 33 77 aa` from the vector |
| O1 | FR-3 does not name `PRESENTATION_HEADER_MISMATCH` | The PRD at f3df259 names it only in FR-12 | b51f635, narrowed in 41e1d35 | See the claim audit |

Claim audit after b51f635: FR-3 names both pipeline entry points, but the raw-key `Verify` on a proof without a
header was untested. 41e1d35 adds that test; M3 (the raw-key `Verify` drops the expectation) fails both theory cases.
41e1d35 also replaces FR-3's "whatever its suite" with the tested scope, and fixes the compatibility test's statement
of the natural-type rule.

**Adversarial pass 1** (fresh agent at b51f635, whole PR against main). I reproduced every row with the agent's
probes, run myself.

| # | Finding | Severity | Introduced? | Disposition |
|---|---|---|---|---|
| A1 | FR-12 said the verifier "snapshots the expectation before invoking caller-supplied code", but the document copy reads a caller's `MemoryManager<byte>` first | P3 | PR | 6049c42 states only what the tests pin |
| A2 | A null `byte[]` converts to an empty `ReadOnlyMemory<byte>`. On the options it requires an empty header. I found the same conversion on a result, which then reports one, in my own fake suite, and also for `cond ? memory : null` | P3 | PR | 2d351ad test and XML docs; 6049c42 PRD, CHANGELOG, README. Type kept; see "Not folded in" |
| A3 | Two successful `VerifyProof` results for one BBS proof stopped being equal (`ReadOnlyMemory` compares references) | P3 | PR | 2d351ad: `ByteContent` owned copy, compared by content |
| A4 | Surviving placements: later header-carrying proofs unchecked after a match; the direct-path copy after the extension dictionary; the pipeline copy after `KnownContexts` | P3 | PR | 2d351ad tests. M29′ and M30 each fail only their new test. M31 failed its test before the owned copy; after it, the public API gives caller code no way to change the options' bytes, so M31 has no effect a test can observe |
| A5 | This plan still described the overload | P3 | Repair | The dated amendments above and this section |

**Adversarial pass 2** (fresh agent at 7cbdc31). Its findings were fixed by rewriting the unpushed 5ad5461 and 7cbdc31 as 2d351ad and 6049c42.

| # | Finding | Severity | Introduced? | Disposition |
|---|---|---|---|---|
| B1 | Content equality read the caller's memory at every comparison: a caller's `MemoryManager` could throw from `==`, and a hash key moved when the caller changed its array | P3 | Repair | 2d351ad copies the bytes when the property is set. `TheRecordsKeepTheirOwnCopyOfTheHeader` fails without the copy (mutant C1) |
| B2 | A one-sided null branch in `ByteContent.Equals` survived | P3 | Repair | Reverse-order null comparisons; mutant C2 fails both equality tests |
| B3 | The 7cbdc31 message claimed the tests pin "after the document" | P3 | Repair | The message and FR-12 no longer claim it |
| B4 | "Two results for the same proof stay equal" overclaimed: other members still compare by reference | P3 | Repair | FR-12 now says the header does not make otherwise equal records unequal |

Mutant C3 (the copy without its nullable cast, so a null becomes empty) fails three tests. No pass 3: the pass-2
fixes are small, and each is backed by a test that fails without it.

**Verification at 6049c42** (the plan commit after it changes only this file):

- The Release build with `--no-incremental /warnaserror` had 0 warnings and 0 errors.
- 5,083 tests passed, 0 failed, 0 skipped: ApiSurface 8, DI 11, COSE 129, JOSE 2,071, Core 795, Legacy 617,
  RDFC 1,452.
- ac-6, ac-7 and ac-9 exit 0, and all 16 samples run. The key-store filters pass (RDFC 147 and Core 4, 0 skipped).
  The pinned JavaScript stack verifies four disclosures. Branch whitespace is clean.
- The ac-12 AOT legs and the ac-10 package install are left to CI. Pass 2 reported a local osx-arm64 AOT publish and
  parity run on 7cbdc31; I did not re-run it.

**Not folded in (owner's call)**

- The header properties' type. `ReadOnlyMemory<byte>?` (Decision 1) lets a null `byte[]`, `cond ? array : null` or
  `cond ? memory : null` become an empty header. The alternatives that remove the conversion trade it for other costs:
  - `byte[]?`: a mutable array.
  - `IReadOnlyList<byte>?`: unidiomatic for bytes.

  The type is kept, the behaviour is pinned by tests, and the docs state it.

  *Resolved in round 2:* the reviewer kept the finding as P2. The owner had me challenge it, and the type changed
  to `byte[]?`.

### PR #88 review, round 2 (review 6230122884 on 64e41a5, 2026-12-07T21:41:50Z)

One thorough review (one P2, two P3s). It confirms the three round-1 findings are resolved. All 12 CI jobs passed
on 64e41a5. The owner asked for the findings to be addressed. The owner first asked whether I had challenged the P2,
so the challenge and the reviewer's answer are recorded here.

- **My challenge:**
  - Released 2.1.0 COSE options use `ReadOnlyMemory<byte>?` for optional bytes (`DetachedPayload`, both `KeyId`
    properties, `CwtId`, the `keyId` parameter of `EnvelopeCredentialAsync`), with the same conversion.
  - No built-in suite assigns a null header; bbs-2023 assigns the parser's non-null array.
  - On the options, `byte[]?` would turn a missed nonce lookup from "require empty" into "unchecked". Neither stops
    an attacker, because a holder can derive with an empty header.
- **The reviewer's answer, which I accepted:** whether a header is absent or authenticated as empty is a trust
  signal a registered suite reports to the pipeline. On the options, the same distinction decides whether the
  check runs. That is unlike COSE's optional fields, where absence and emptiness are only two encodings. The
  reviewer also accepted an explicit header type or an absence-preserving setter as alternatives.

| # | Finding | Reproduction on 64e41a5 | Fix | Proof |
|---|---|---|---|---|
| S1 [P2] | A null `byte[]` became a present empty header on both properties | `ANullArrayIsAnEmptyHeader_NotAnUnsetOne` passes there, asserting both conversions. In round 1 the fake suite needed an explicit cast to report no header | 85d6ff3: both properties are `byte[]?`, with `ByteContent` copying in and out and keeping content equality. Same-class sweep, which is my addition and not the reviewer's: `VerifyProofWithPresentationHeader` takes `byte[]` and throws `ArgumentNullException` for null | Each mutant fails a test: N4 (null to empty again), N2 (no copy in), N3 (no copy out), N5 (direct method reads null as empty), N6 (one-sided null in `Equals`) |
| S2 [P3] | No successful proof-set test under an expectation | N1b keeps the per-proof results but fails the document verdict for any proof array under an expectation. It fails only the two new tests, so the earlier tests let it through | dad90e7: a third-party-suite set and a set of two separately derived BBS proofs; per-proof results and the verdict are asserted | N1b, and N1 (every proof in an array fails), which the earlier set tests also catch |
| S3 [P3] | The `KnownContexts` test name claimed an ordering it does not observe | Wording | dad90e7: renamed `TheOptionsOwnTheirExpectation_SoCallerCodeDuringVerificationCannotChangeIt`. Its comment says it shows ownership, not when the pipeline reads the option. The PRD makes no pipeline-order claim | n/a |

**Adversarial pass on the repair:** a fresh agent at dad90e7 was still running when the owner asked to push; its results will be recorded in a follow-up.

**Verification at dad90e7** (the plan commit after it changes only this file):

- The Release build with `--no-incremental /warnaserror` had 0 warnings and 0 errors.
- 5,085 tests passed, 0 failed, 0 skipped: ApiSurface 8, DI 11, COSE 129, JOSE 2,071, Core 796, Legacy 617,
  RDFC 1,453.
- ac-6, ac-7 and ac-9 exit 0 (the coverage report is unchanged), and all 16 samples run. The key-store filters
  pass (RDFC 147 and Core 4, 0 skipped). The pinned JavaScript stack verifies four disclosures. Branch whitespace
  is clean.
- The AOT legs and the package install are left to CI.
