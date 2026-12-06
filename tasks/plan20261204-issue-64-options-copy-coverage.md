# Plan — issue #64

Branch `test/issue-64-options-copy-coverage` stacks on PR #83 at
`fb5c918a802decf074b1ee39273b0896a66329c6`. The owner approved the milestone workflow.

## Intent and decisions

The owner asks to pin six coverage gaps from PR #62 and remove misleading rows.
The original R6GapRows scratch artifacts are absent from the checkout, reachable
history, and available scratch storage. The final review and issue describe the
intended cases.

0. Target milestone 2.2.0 (strike if wrong). Release versioning and tags stay with the release procedure.
1. Use public proof and reference entry points with the existing controlled caller
   fixtures. Record the RDFC hash argument because the current document canonicalizes
   identically under both candidate hashes. A count comparison and the actual
   non-generic enumerator test the two distinct read-only-list contracts.
2. Use ordinary valid BBS vector pointers and finite alternate enumerations. Use a
   disposed caller-owned JSON document for the proof-chain copy guard. Exercise
   dictionary enumeration with a negative reported count, retaining the zero-count control.
3. Put test cases on the classes that provide the behavior they exercise. Keep
   separate legacy JCS chain-refusal coverage. Keep production code and release
   metadata outside the committed diff.

## Checklist

- [x] Trace gaps and false rows to the predecessor. Check artifact availability.
- [x] Implement focused tests and put test discovery on applicable fixture classes.
- [x] Verify each named defensive fault in an isolated local control without editing the candidate source.
- [x] Run solution build, full tests, local gates, and independent defensive review.
- [x] Open the stacked PR for external review (PR #84).
- [x] Round 1: answer review 6211167095 (see below).
- [x] Round 2: answer review 6212036733 (see below).

## Review

- Release build completed with zero warnings and errors. The solution passed
  4,870 tests with zero failures or skips (API surface 7, Core 745, COSE 129,
  dependency injection 11, JOSE 2,071, Legacy 592, RDFC 1,315).
- The dependency hygiene, API surface, and sample coverage gates passed.
  All 16 samples exited successfully. The diff contains tests and this plan.
- Test discovery retains 16 applicable shared canonicalizer callback rows
  plus two existing BBS rows, four shifting-key rows, and 18 chain snapshot
  rows. The original 34 misleading rows are absent. Two explicit Legacy
  JCS chain refusal cases take the place of six rejection-only theory rows.
- Independent static defensive review reported no blocker. The source
  controls ran in a separate worktree and never entered the candidate branch.

### Defensive controls at fb5c918

| Local change | Rows that detected it |
| --- | ---: |
| Re-read the signing key type for the RDFC hash | 2 |
| Check mandatory pointers on the caller's collection | 2 |
| Check selective pointers on the caller's collection | 1 |
| Find existing proofs in the original caller document | 1 |
| Return the original options object when context and extensions are absent | 3 |
| Use the caller's extension count as dictionary capacity | 16 |
| Return a previous-proof count one short | 1 |
| Yield an empty non-generic previous-proof enumerator | 1 |

The same 37 focused rows passed on the candidate. On the control builds, the
27 rows above failed and 10 controls passed, including the eight zero-count
cases and the two JCS key-type snapshots.

### PR #84 review, round 1 (review 6211167095 on 60f47dd, 2026-12-06T14:18:29Z)

The round holds one thorough review with two findings. There were no PR comments or inline comments.
PR #83 merged into main as 2474e5b at 14:09. The branch took main by merge (a4800d1) before this
round's commits.

**Findings**

1. The ecdsa-rdfc-2019 key-type rows started only from P-256, so a suite that canonicalized with
   SHA-256 for every key passed them.
2. The shared canonicalizer-callback verification rows asserted only a verdict. That verdict is the
   same when the caller's canonicalizer never runs.

**Reproduction at 60f47dd** (isolated control worktree, one mutant at a time)

| Mutant | Rows run | Failed |
| --- | ---: | ---: |
| `EcdsaRdfc2019Cryptosuite.CanonicalizationHash` returns SHA-256 for every key | all 1,315 RDFC | 0 |
| The four RDFC and Legacy fixtures' `CreateSuite` return the ordinary suite | 16 shared callback rows | 0 |
| `Bbs2023Cryptosuite` ignores an injected canonicalizer (same-class sweep) | 129 `Bbs2023KeyStoreTests` | 1 |

**Fix**

- 503c66c (both findings):
  - The key-type row now starts from P-256 or from a real P-384 key, directly and through the
    pipeline. After the first read, the signer reports the other curve.
  - The test canonicalizer records each JSON-LD input with its hash. The row asserts that the proof
    configuration and the document each get the key's hash. The proof configuration is the input
    that carries `cryptosuite`.
  - The shared helper takes an optional signer, and the pipeline verifies with that signer's key.
  - `AssertVerifyProofSnapshotsDocumentAsync` sets a flag inside the callback and asserts it after
    `VerifyProof`, alongside the verdict.
- 8f11ad6 (same-class sweep, separable):
  - The key-type row also asserts that every recorded hash matches the key. That covers the
    pipeline's own verification. (Correction, 2026-12-06, round 2: only when verification reaches the
    recorder. Review 6212036733 showed that a verification bypassing it still passed, because the
    signing calls alone satisfied the check. Fixed in a8f32ab.)
  - `HookedCanonicalizer` in `Bbs2023KeyStoreTests` counts its calls. The five hooked tests whose
    expected result is the same whether or not the hook runs now assert the count.
- At 503c66c, before the sweep commit, both sweep gaps were still open:
  - With verification forced to SHA-256 for every key, 0 of 1,380 RDFC rows failed.
  - With bbs-2023 ignoring an injected canonicalizer, 1 of 134 key-store rows failed.

**Mutants at 8f11ad6** (isolated control worktree, one mutant at a time)

| Mutant | Rows run | Failed |
| --- | ---: | ---: |
| None (control) | 146 RDFC + 8 Legacy focused | 0 |
| SHA-256 for every key | all 1,380 RDFC | 2 (both P-384 key-type rows) |
| Signing re-reads `signer.KeyType` for the canonicalization hash | 4 key-type rows | 4 |
| Signing sends the proof configuration to the injected canonicalizer twice and the document to a separate SHA-256 one | 4 key-type rows | 4 |
| `CreateSuite` returns the ordinary suite | 16 shared callback rows | 16 |
| Verification canonicalizes with SHA-256 for every key | all 1,380 RDFC | 1 (P-384 pipeline key-type row) |
| `Bbs2023Cryptosuite` ignores an injected canonicalizer | all 1,380 RDFC | 15, all six hooked key-store tests among them |

Limit: the bbs-2023 witness counts calls to the hook, so it detects a suite that bypasses the hook. It
does not detect a hook that counts but skips its callback. With the callback disabled inside the hook
at 01d4066, 1 of 134 key-store rows failed. That case is a defect in the test's own three-line helper.

**Adversarial pass** (one fresh sub-agent on 01d4066 with the review text and the diff, not my
results; stopped early at my request with 10 production mutants run, all caught)

| # | Finding | Severity | Introduced? | Disposition |
| --- | --- | --- | --- | --- |
| 1 | The hash records did not show which input got which hash, so a document that bypassed the injected canonicalizer passed | P3 | Yes (01d4066) | Fixed in 503c66c: each call is tagged by input. Reproduced: the document-bypass mutant passed 4 of 4 key-type rows at 01d4066 and failed 4 of 4 at 503c66c and 8f11ad6 |
| 2 | No test observes the ecdsa-rdfc-2019 P-384 canonicalization hash without an injected recording canonicalizer; the fixture and the W3C P-384 vectors canonicalize the same under either hash | P3 | No | Not folded in (owner's call, below). Reproduced: SHA-256 for every key fails only the injected-canonicalizer rows |
| 3 | The verification flag and the bbs-2023 count prove at least one call, not every call | P3 | No | Reported, not reproduced. No change. Untested reasoning: one callback run before the suite reads the caller's input still tests the copy |
| 4 | The 01d4066 commit message read as if the counter detected a hook that skips its callback | P3 | Yes (01d4066) | Fixed: the unpushed commit was rewritten as 8f11ad6, whose message states the limit |
| 5 | Duplicate comment above `HookedCanonicalizer` | P3 | Yes (01d4066) | Fixed in 8f11ad6 |
| 6 | No test passes a canonicalizer to `DataProofsBuilder.AddRdfcSuites` or `AddBbs2023`. `CreateWithRdfcSuites(canonicalizer)` gets one only in `ContextValidationRdfcTests` | P3 | No | Not folded in (owner's call, below). Confirmed by `git grep`; no mutant run |

**Verification at 8f11ad6**

- The Release `/warnaserror --no-incremental` build had zero warnings and zero errors.
- 4,980 tests passed, with zero failed or skipped: API surface 8, dependency injection 11, COSE 129,
  JOSE 2,071, Core 789, Legacy 592 and RDFC 1,380.
- ac-6, ac-7 and the ac-9 coverage gate exited 0, and all 16 samples exited 0.
- `git diff --check` was clean on the branch against origin/main and on the tree.
- Not run: ac-1, ac-10 and ac-12. This round changes only tests and the plan. The merged main
  changes already passed CI on main.

**Not folded in (owner's call)**

- Adversarial finding 2, an end-to-end check of the P-384 hash on the default canonicalizer.
  - Today, `RdfcCryptosuite` hands its selected hash to whichever canonicalizer it holds, so the
    recording rows cover that selection.
  - The risk is a future built-in fast path that skips the injected canonicalizer, as bbs-2023
    already has.
  - Cost: one RDFC test, about 30 lines. It would sign a hash-sensitive document with a P-384 key
    on the default suite, then verify it with a suite whose canonicalizer forces SHA-384, and with
    one that forces SHA-256.
  - Proposed home: this PR or a follow-up issue.
- Adversarial finding 6, DI and registration wiring of a custom canonicalizer.
  - It is a different area from options snapshots, and it predates this PR.
  - Cost: about four small tests in the DI and RDFC test projects, each asserting that a counting
    canonicalizer is called by every registered suite.
  - Proposed home: a follow-up issue.

### PR #84 review, round 2 (review 6212036733 on 72d1151, 2026-12-06T17:14:22Z)

The round holds one thorough review, with no PR comments or inline comments. It confirms both round-1
findings fixed at 72d1151 and leaves both owner's-call items as follow-ups.

**Findings**

1. On pipeline rows, the all-hashes check passed when verification contributed no calls, because the
   two signing calls satisfied it.
2. The presentation-header test checked only that the derived proof verified, so a proof carrying
   another header passed.

**Fix (a8f32ab)**

- The shared key-type helper takes an optional callback, which `IssueAsync` invokes just before the
  pipeline verifies. The row records the call count there to separate signing from verification.
  - Signing must include the proof configuration and the document, each with the key's hash.
  - On pipeline rows, verification must include both of them again, with the same hash.
  - Every recorded call must use the key's hash.
- The header test parses the derived proofValue and requires `PresentationHeader` to equal
  `113377aa`. It keeps the hook count and the verification check.

**Mutants** (isolated control worktrees, one mutant at a time; 4 key-type rows unless named)

| Mutant | Failed at 72d1151 | Failed at a8f32ab |
| --- | ---: | ---: |
| None (control): 158 RDFC and 295 Legacy `Issue61` rows | not run | 0 |
| Review item 1: the pipeline row verifies with the ordinary suite | 0 | 2 (both pipeline rows) |
| Verification sends the document to a fresh canonicalizer with the right hash | 0 of these rows; 3 `ContextValidationRdfcTests` of all 1,380 | 2 (both pipeline rows) |
| Signing canonicalizes both inputs twice, and verification bypasses the injected canonicalizer | 0 | 2 (both pipeline rows) |
| Signing bypasses the injected canonicalizer for both inputs | 2 (direct rows only) | 4 |
| Review item 2: derive with `223377aa` (header test) | 0 | 1 |
| `DeriveProof` uses the caller's header array instead of a copy (all 1,380 RDFC) | 2 | 2, measured at the pre-amend 4e9cb49 |
| SHA-256 for every key | not run | 2 |
| Signing re-reads `signer.KeyType` for the canonicalization hash | not run | 4 |
| Verification with SHA-256 for every key | not run | 1 |
| Signing sends the document to a separate SHA-256 canonicalizer | not run | 4 |

The no-copy header mutant was already caught at 72d1151. The hook runs between the suite's two reads
of the header, so the proof does not verify. Only the test-side mutant shows the new header assertion's
added detection.

**Adversarial pass** (one fresh sub-agent on the pre-amend 4e9cb49 with the review text and the commit,
not my results; 2 mutant builds with many switched variants)

| # | Finding | Severity | Introduced? | Disposition |
| --- | --- | --- | --- | --- |
| 1 | "After signing" was "after the first two recorded calls". A suite that canonicalized more than twice while signing could bypass the recorder in verification and pass | P3 | No (open at 72d1151 too; 4e9cb49 did not close it) | Fixed in a8f32ab with the boundary callback. Reproduced: 4 of 4 rows passed at 72d1151; both pipeline rows fail at a8f32ab |
| 2 | The 4e9cb49 commit message said "after signing" for a position-based check | P3 | Yes (4e9cb49) | Fixed: the unpushed commit was amended as a8f32ab, with a message that describes the boundary |
| 3 | On pipeline rows, a signing bypass passed the signing check on verification calls and failed only at the verification check | P3 | No (72d1151 hid it on pipeline rows) | Fixed by the same boundary. Reproduced: at 72d1151 only the direct rows failed; at a8f32ab all four fail |
| - | The recorder sees the requested hash, not which canonical form is used | P3 | No | The hash-sensitive fixture is the owner's accepted follow-up |

The agent reported that every other variant was caught, including both single-input verification
bypasses, a constant or empty header, and a header read once after the hook. The table above re-runs
the ones it lists; the rest are reported, not re-run.

**Verification at a8f32ab**

- The Release `/warnaserror --no-incremental` build had zero warnings and zero errors.
- 4,980 tests passed, with zero failed or skipped: API surface 8, dependency injection 11, COSE 129,
  JOSE 2,071, Core 789, Legacy 592 and RDFC 1,380.
- ac-6, ac-7 and the ac-9 coverage gate exited 0, and all 16 samples exited 0.
- `git diff --check` was clean on the branch against origin/main and on the tree.
- Not run: ac-1, ac-10 and ac-12. This round changes only tests and the plan.

**Not folded in (owner's call)**

- The owner accepted both round-1 items as follow-ups: the default-canonicalizer P-384 hash test, and
  the DI and registration canonicalizer wiring tests. No issues are opened yet.
