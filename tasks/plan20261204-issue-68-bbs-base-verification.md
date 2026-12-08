# Plan for issue #68

Branch `feat/issue-68-bbs-base-verification` starts from PR #88 at `adc5a72d19cbc9d4d7b36c05a69a8e4c2dbee7a6`. The approved milestone workflow covers this change.

## Intent

Let a holder verify an issuer's `bbs-2023` base proof with the authorized verification method, learn its kind and mandatory pointers without a CBOR API, and validate the signed W3C vector.

## Evidence

The predecessor's BBS `VerifyProof` parses derived proofs. `DeriveProof` verifies a base signature with the public key inside the base proof. It does not have the target verification method or a policy clock. The ordinary pipeline already checks proof options, including expiry and purpose, and its resolver path checks verification method identity and controller authorization.

The [September 2026 W3C candidate draft §1](https://www.w3.org/TR/2026/CRD-vc-di-bbs-20260910/#introduction) describes holders checking an issuer's original signature with BBS Verify. [§3.1 step 3.2](https://www.w3.org/TR/2026/CRD-vc-di-bbs-20260910/#instantiate-cryptosuite) assigns the regular suite verifier to the derived-proof algorithm. [§3.3.2 steps 1–4](https://www.w3.org/TR/2026/CRD-vc-di-bbs-20260910/#base-proof-serialization-bbs-2023) establish the base header and use the non-mandatory statements as its BBS messages.

## Decisions

0. Target milestone 2.2.0 (strike if wrong). Versioning, tagging, and publishing belong to the release procedure.
1. Add explicit holder-facing base verification with an already trusted key or a resolver. Adapt the suite to the existing pipeline for the base-only call so the resolver and proof-option policies apply unchanged. The regular verifier remains derived-only. Duplicating policy checks or implicitly accepting base proofs would weaken the existing boundary.
2. Compare the embedded key to the trusted key and verify using the trusted key. Recompute the header and ordered messages using the existing transformation, grouping, context snapshot, and proof-option binding. Share these computations with derivation. Report malformed input and failed checks through the verification result while preserving cancellation and native capability exceptions.
3. Inspect bounded baseline proof values with the existing structural parsers. Return read-only mandatory pointers for a base proof and an empty list for a derived proof. Inspection does not verify a proof; do not expose any crypto-material or CBOR types.
4. Preserve the existing derivation contract. Holder code can verify a base explicitly before deriving. The ordinary presentation-header requirement still applies where requested, so a base proof cannot satisfy it.

## Checklist

- [x] Trace the issue and the BBS/pipeline contracts against the predecessor and the W3C CRD.
- [x] Add legitimate test vectors and policy controls, then verify them.
- [x] Add base-only verification and metadata, update API records, docs and the BBS sample.
- [x] Run focused controls, full local gates and independent static defensive review.
- [ ] Open the stacked PR and hand off external review.

## Review

### Verification

- The predecessor build at `adc5a72` failed on the new tests because both holder verification APIs and the metadata API were absent.
- An isolated control delegated the holder call back to the predecessor's ordinary derived verifier, which failed the positive W3C base check. Separate controls for embedded-key equality, option forwarding, and proof kind each failed their corresponding test. Removing strict complete-value consumption failed both new parser checks. Six expected test failures across five controls.
- Final warnings-as-errors Release build had zero warnings or errors. All 4,918 tests passed with zero skips (API 7, Core 745, COSE 129, DI 11, JOSE 2,071, Legacy 609, RDFC 1,346).
- Dependency hygiene, public API scan, and sample coverage passed. The 16 samples completed, with every public member covered or allowlisted (649 covered and two allowlisted).
- Key-store filters passed with four Core tests and 132 RDFC tests. The pinned JavaScript verifier accepted all four .NET disclosures. The four local macOS arm64 AOT legs, artifact parity and verification, and IL warning allowlist passed.
- Independent static review identified two defensive improvements. Use one copy of the trusted key for equality and signature verification, and require one complete CBOR array in the new holder and metadata parsers. The follow-up pass confirmed both repairs. Hosted CI and external review are pending.

## Sync with main after #88 merged (2026-12-07)

The owner merged #88 as 6c4bf9b and noted that #89 was stacked on it. GitHub had already retargeted #89 to
`main`. This branch sat on #88's first head, adc5a72. `main` was merged in, by merge and not rebase, as 5895533.
Git reported no textual conflicts.

- **Auto-merged files that both sides changed:** CHANGELOG, README, PRD, the BBS sample's `Program.cs` and README,
  `Bbs2023Cryptosuite`, `Bbs2023ProofValue`, the Rdfc `PublicAPI.Unshipped.txt`, the AOT smoke `EmbeddedPaths.cs`,
  and `Bbs2023ConformanceTests`.
- **One semantic fix, inside the merge commit:** #88's round 2 made `ExpectedPresentationHeader` a `byte[]?`. So
  `BaseProof_AppliesPurposeExpiryAndPresentationHeaderPolicies` sets the empty expectation as `[]`, where it
  had `ReadOnlyMemory<byte>.Empty` (CS0029).
- **Checked by hand:**
  - Base verification runs through the pipeline, so #88's `PresentationHeaderVerification` applies to it.
  - A base proof reports no header. Any expectation, an empty array included, therefore fails it with
    `PRESENTATION_HEADER_MISMATCH`; the test above covers the empty-array case. A null array leaves the header
    unchecked.
  - `VerifyProofWithPresentationHeader` remains derived-only.
  - #89's doc additions do not mention the header API.
- **Verification at 5895533:**
  - The Release build with `--no-incremental /warnaserror` had 0 warnings and 0 errors.
  - 5,092 tests passed, 0 failed, 0 skipped: ApiSurface 8, DI 11, COSE 129, JOSE 2,071, Core 796, Legacy 617,
    RDFC 1,460.
  - ac-6, ac-7 and ac-9 exit 0, and all 16 samples run. The regenerated coverage report lists this branch's seven
    public members: 652 members, 649 covered, 3 allowlisted.
  - The key-store filters pass (RDFC 147 and Core 4, 0 skipped). The pinned JavaScript stack verifies four
    disclosures. Branch whitespace is clean.
  - The AOT legs and the package install are left to CI.

## PR #89 review, round 1 (review 6230942070 on a919319, 2026-12-07T22:44:34Z)

One thorough review, no inline or PR comments (all three endpoints listed). The owner asked to address it
thoroughly. Every finding is confirmed by reading the code on `a919319`; the failing tests come first after approval.

### Findings, as confirmed

1. **`created` is not validated.** `VerifyBaseProofCore` never checks it, and the pipeline checks `expires` only.
   `DeriveProof` and the derived verifier refuse a malformed `created`, so `base-invalid-created.json` (signed,
   `created = "yesterday"`) can pass both holder APIs and then fail derivation. CHANGELOG #72 already states
   "Derivation and verification also validate the format of both timestamps".
2. **Binding mismatch → wrong code.** `HashProofConfig` throws `ProofGenerationException(mismatch)` and
   `VerifyBaseProofCore` maps it to `PROOF_TRANSFORMATION_ERROR` with a fixed message. FR-3 requires
   `PROOF_VERIFICATION_ERROR`, and the derived verifier returns the member-specific message.
3. **Caller faults read as data loss.** `ProofGenerationException` is sealed and public. The suite's own
   transformation wraps data loss as `ProofGenerationException(…, JsonLdDataLossException)`, and a custom
   canonicalizer can throw the same shape. The catch filter cannot tell them apart. Same class, also found:
   - a custom canonicalizer's `ProofGenerationException` without that cause becomes `PROOF_TRANSFORMATION_ERROR`, where
     the derived verifier says "Verification failed unexpectedly (ProofGenerationException)";
   - the BBS provider's `Verify` runs inside the same catch scope.
   The built-in canonicalizer is not affected: it reports a loader's own failure as `RdfCanonicalizationException`
   (`DocumentLoaderTests.ALoadersOwnFailure_IsACanonicalizationFailure_WhateverItsCauses`).
4. **Malformed pointer escapes accepted.** `JsonPointer.Parse` replaces `~1` and `~0` and keeps a lone `~` or `~2`.
   Only the BBS suite uses `JsonPointer`. The same parser gates issuance, derivation, base verification and
   metadata.
5. **Docs.** README says to treat the metadata as unverified "before checking the credential". The signature binds
   the hash of the mandatory statements. It does not bind the pointer strings or their order.

### Plan (for approval)

- **F1.** One shared timestamp check (`created`, `expires`) used by both verifiers. Base verification refuses a
  malformed `created` with the derived verifier's message and `PROOF_VERIFICATION_ERROR`. The pipeline already
  refuses a malformed `expires` first, with the same code and message.
  Test: `base-invalid-created.json` and `base-invalid-expires.json` through `VerifyBaseProof` and
  `VerifyBaseProofAsync`, with the W3C base vector as the positive control. Sweep: `base-legacy-array-index.json`
  is refused by both holder APIs, as derivation refuses it.
- **F2.** Base verification canonicalizes the proof configuration as the derived verifier does: in verifying mode,
  then `ProofOptionsBinding.Mismatch`, and a mismatch returns `PROOF_VERIFICATION_ERROR` with the member message.
  Creation and derivation keep `HashProofConfig`'s exception. Test: `CanonicalizerOmittingDomain` on a signed base
  with a `domain` asserts the code and "The proof's domain does not match its canonical form.".
- **F3 (design decision D3, owner chose the wrapper 2026-12-07).** When the suite has a custom canonicalizer, base verification runs on a
  sibling suite whose canonicalizer is a private wrapper. The wrapper passes through `RdfCanonicalizationException`
  (the typed contract, data loss included) and `OperationCanceledException`, and wraps anything else in a private
  caller-fault exception. The verifier reports that exception as "Verification failed unexpectedly (<type>)", the
  derived verifier's result. The BBS signature check moves out of the classification scope, so a provider's
  exception is unexpected too. Creation, derivation and the built-in canonicalizer path are unchanged.
  Tests: the derived test's four rows (base document or proof configuration, typed or wrapper) on the base vector,
  plus a provider row.
- **F4 (scope decision D4, owner chose the shared parser 2026-12-07).** Enforce RFC 6901 escapes in the shared `JsonPointer.Parse`, so issuance,
  derivation (selective and stored mandatory pointers), base verification and metadata all refuse `~` not followed
  by `0` or `1`. This follows the 2026-12-05 strict RFC 6901 policy for BBS. It also changes released issuance and
  derivation: a pointer such as `/a~2` was accepted and matched a member literally named `a~2`. That needs a CHANGELOG
  line. Tests: public metadata cases for `/a~`, `/a~2` and the valid `/a~02b`; issuance and derivation refusals; a
  base verification refusal; a parser decode check (`~01` gives `~1`).
- **F5.** README, FR-12 and the `TryGetProofMetadata`/`MandatoryPointers` XML docs say what success establishes.
  Tests pin it: a reordered pointer list in a re-encoded base verifies, and a list that selects other statements
  fails.
- Then: test-proof (each test fails on `a919319`, mutants), dataproofs-verify, adversarial-review of the repair,
  claim-audit, separable commits, push, reply naming review 6230942070, PR body, record of this round, watcher.

### Not folded in (owner's call)

- `DeriveProof` parses the stored base without the complete-value check, so derivation accepts trailing CBOR
  that both holder APIs refuse. In that case holder verification is the stricter check, the opposite of the
  review's concern.
- A document carrying two `bbs-2023` base proofs: the pipeline verifies each one, and `DeriveProof` refuses a proof
  set.

### As implemented (commits 8b7e366, 1e5a522, 43b5a57, d7f6d36)

Two choices differ from the plan text above. Both give the same results:
- **F2** canonicalizes the proof configuration as issuance does, not in verifying mode. Mutant M15 showed the
  modes give the same results here: a typed `JsonLdDataLossException` becomes the suite's data-loss wrapper either
  way. Dropping the mode also dropped the extra catch arm.
- **F3**'s wrapper carries out only `ProofGenerationException`. That is the one type the transformation also uses for
  its own refusals. Every other exception a custom canonicalizer throws already reached the verifier's generic catch
  as "Verification failed unexpectedly (<type>)". `OperationCanceledException` and `BbsUnavailableException`
  propagate, as in derived verification.

### Reproduction on a919319

The new tests ran on `a919319` before any source change. Of the 29 new rows, 17 failed and 12 passed. Each of the
17 failed for the reason the finding gives:
- `created` was accepted;
- the binding mismatch was reported as `PROOF_TRANSFORMATION_ERROR`;
- a caller's wrapper was reported as data loss or transformation;
- the provider's wrapper was reported as data loss;
- the escapes were accepted at the parser, the metadata API and issuance.

The 12 that passed are the guards and sweeps:
- the typed data-loss rows (2 for `CanonicalizeJsonLd`, 2 for the N-Quads methods, 1 for the provider);
- the three decode rows and the `/a~02b` metadata row;
- the `expires` row (the pipeline already refused it);
- the array-index sweep;
- the pointer-order test, which pins existing behaviour for the F5 docs.

Later rows added by the claim audit (d7f6d36): duplicate and superset lists, metadata for a list that does not
verify, the relative pointer `a`, and the suite's own data-loss finding through both canonicalizer paths. They are
guards or pins of existing behaviour, except the `a` metadata row, which also passes on `a919319` because the parser
already required a leading `/`.

### Mutants (full RDFC suite each)

| # | Mutant | Failing tests |
|---|---|---|
| M1 | base verifier skips the timestamp check | 1 (`created` row) |
| M2 | shared check covers `created` only | 1 (derived `expires` row; base `expires` is refused by the pipeline first) |
| M3 | over-reject: any `created` | 177 |
| M4 | base verifier skips the binding check | 1 |
| M5 | binding mismatch as transformation error | 1 |
| M6 | wrapper does not carry the caller's exception out | 6 |
| M7 | no wrapper for a custom canonicalizer (rerun in a compiling form) | 6 |
| M8 / M9 | wrapper skips `CanonicalizeNQuads` / `CanonicalizeNQuadsToMap` | 1 / 1 |
| M10 | over-wrap typed canonicalizer exceptions | 4 |
| M11 | over-wrap cancellation | 1 |
| M12 | unexpected message names the private wrapper | 6 |
| M13 | (verifying-mode arm, removed with M15's simplification) | n/a |
| M14 | provider called inside the classification scope | 2 |
| M15 | proof configuration canonicalized as issuance does | 0, an equivalent mutant; the code was simplified to it |
| M16 | parser accepts any `~` | 4 at first; 9 after the test fix below |
| M17 | over-reject: every `~` | 15 |
| M18 | over-reject: only `~0` | 11 |
| M19 | lone trailing `~` accepted | 0 at first; 4 after the test fix below |

M16 and M19 first survived on the trailing-`~` rows. The loop's next `IndexOf('~', i + 2)` ran past the end and threw
`ArgumentOutOfRangeException`, which `Throw<ArgumentException>` accepted. The loop now steps by `i + 1`, and the
parser tests assert `ThrowExactly<ArgumentException>` and the message. With that change both mutants fail.

### Claim audit

| Claim | File | Kind | Evidence | Verdict |
|---|---|---|---|---|
| Both holder APIs refuse a malformed `created` or `expires`, as derivation does | README, FR-12, CHANGELOG | behaviour, 2 APIs × 2 members | `StoredBaseWithInvalidTimestamp_IsRefusedByBothHolderVerifiers`, `StoredBaseWithInvalidTimestamp_IsRefusedAtDerivation` | holds |
| Unbound option → `PROOF_VERIFICATION_ERROR` naming the member | FR-12, CHANGELOG | behaviour, 2 APIs | `Bbs_BaseVerificationReportsAnUnboundOptionAsAVerificationError` | holds |
| Data loss = typed exception or own finding; caller `ProofGenerationException` → unexpected | FR-12, CHANGELOG | behaviour | `BaseProof_ReportsDataLossOnly…`, `…ClassifiesEach…`, `…OwnDataLossFinding` | test added (own finding) |
| Metadata lists pointers in wire order and verifies nothing | README, FR-12, XML, CHANGELOG | behaviour | `BaseProof_BindsTheMandatoryStatementsNotThePointerList` (metadata for passing and failing lists) | test added |
| Metadata returns false for a pointer RFC 6901 does not allow | FR-12, XML | absolute | metadata rows `/a~`, `/a~2`, `a`; RFC 6901 §3 ABNF (read through a fetch sub-agent: `escaped = "~" ( "0" / "1" )`, `~` excluded from `unescaped`) | holds |
| Pointers select exactly the signed mandatory statements; reordered or other lists selecting the same statements verify | README, FR-12, XML, CHANGELOG | behaviour, absolute | reordered and duplicate lists verify; missing-one and superset lists fail with `CRYPTOGRAPHIC_VERIFICATION_FAILED` | test added |
| Issuance and derivation refuse a bad `~` "as RFC 6901 requires" | CHANGELOG | citation | §3 grammar disallows it; §7 leaves handling to the application | narrowed to "which the RFC 6901 §3 grammar does not allow" |
| Earlier versions read a bad `~` literally | CHANGELOG | behaviour | `JsonPointer.Parse` identical in v2.0.0 and v2.1.0; on `a919319` issuance with `/credentialSubject/a~2` signed member `a~2` | holds |
| "so a base that passes here can be derived from" | code comment | absolute | only timestamps are shown | narrowed |
| "The provider is the caller's code" | code comment | behaviour | the default provider is the library's; tests substitute one | narrowed |
| A custom canonicalizer's exceptions are "not read as the suite's own refusals" | code comment | behaviour | only `ProofGenerationException` is carried out | narrowed |

### Verification at d7f6d36

- The Release build with `--no-incremental /warnaserror` had 0 warnings and 0 errors.
- 5,125 tests passed, 0 failed, 0 skipped: ApiSurface 8, DI 11, COSE 129, JOSE 2,071, Core 796, Legacy 617,
  RDFC 1,493.
  - An earlier run at 43b5a57 printed Legacy 599/599 and exited 1. The adversarial agent was building at the same
    time, but the cause was not established.
  - The run at 43b5a57 was repeated with full logs, and Legacy passed 617 with exit 0. At d7f6d36 Legacy ran three
    times, 617 each time.
- ac-6, ac-7 and ac-9 exit 0. All 16 samples run, and coverage is unchanged (652 members, 649 covered, 3
  allowlisted).
- Branch whitespace is clean. The pinned JavaScript stack verifies the four .NET disclosures and rejects tampering.
- The key-store filters ran inside the full suites with 0 skipped.
- The AOT legs and the package install are left to CI.

### Adversarial pass 1 over the repair (43b5a57)

A fresh sub-agent attacked a919319..43b5a57 in a detached worktree. It reported no forgery or verification bypass.
I re-ran its probes on 43b5a57 and on a919319, and ran the released-code check on v2.1.0 myself. "Introduced"
means relative to the repair: every row except the timestamp change already behaved this way on a919319.

| # | Finding | Severity | Introduced? | Disposition |
|---|---|---|---|---|
| A1 | Base verification and `DeriveProof` copy the selected value once per stored pointer copy, before the signature check. On v2.1.0, `DeriveProof` with 80,000 copies of `/n` over 50 KB took 4.7 s and ~23 GiB. At 43b5a57, `VerifyBaseProof` took 25.9 s at 1.2 MB | P1 (unbounded resource use) | no: released in `DeriveProof`, and new in this PR's holder APIs | owner chose to fix it here, publicly (2026-12-07). `SelectJsonLd` selects each distinct pointer once |
| A2 | A custom canonicalizer's plain `RdfCanonicalizationException` on the skolemized-document call is reported as data loss, while the other calls report a transformation failure | P3 | no (this PR's API) | fixed: the wrapper carries it out, and it is a transformation failure on every call. FR-2's data-loss sentence is now scoped to derived verification |
| A3 | An invalid stored pointer is a transformation error, while metadata rejects the same proof value | P3 | partly: the repair made metadata reject it | fixed: one holder parse checks pointer syntax for verification and metadata, giving "not a valid bbs-2023 base proof" |
| A4 | Base verification accepts a proof array or set that `DeriveProof` refuses. `DeriveProof` accepts trailing CBOR that base verification refuses | P3 | no | owner chose to fix both here. The holder APIs refuse a non-object `proof` (document-level). `ReadBaseProof` always requires the complete value. CHANGELOG lines added |
| A5 | The `expires` row of the timestamp test passes without the fix | P3 (test) | n/a | no change: recorded as a guard above. The pipeline refuses it first |
| A6 | `ArgumentNullException` and `ObjectDisposedException` escape the holder APIs undocumented | P3 | no | XML docs added. The null check is now on the public parameter name. A test covers both exceptions |
| A7 | The provider's `ArgumentException` and `CryptographicException` are read as a signature that does not verify, not as "unexpected" | P3 (claim) | n/a | the code comment is narrowed. The reply 7502501607 overstated this, and the next comment corrects it |

Revert proof of the adversarial-pass tests against 34dde51's source: 9 fail and 5 pass. The 5 are exactly the
guards: plain failures on calls 0, 2 and 3, the typed failure on call 1, and the well-formed but unresolvable
pointer. `RepeatedStoredPointer_IsSelectedOnce` measured 6.16 GB for verification at 34dde51 and 142 MB at the fix,
against a 256 MiB bound.

Fixes: 98a6cf5 (distinct pointers), 7dfe065 (complete base proofValue at derivation), 67c5e32 (holder-side fixes,
docs). Later rows, added for the claim audit, are guards that pass on 34dde51 too:
- a plain failure from each N-Quads method, reported as a transformation failure;
- a `proof` that is a string.

| # | Mutant | Failing tests (full RDFC suite) |
|---|---|---|
| N1 | every copy of a pointer is selected | 1 (`RepeatedStoredPointer_IsSelectedOnce`) |
| N2 | wrapper lets a plain canonicalization failure through | 1 (the call-1 row) |
| N3 | a carried canonicalization failure is not a transformation failure | 4 |
| N4 | over-wrap: typed data loss carried too | 5 |
| N5 | holder parse skips pointer syntax | 6 |
| N6 | base parse accepts trailing CBOR | 3 |
| N7 | proof arrays pass the holder check | 2 |
| N8 | over-reject: every document refused as a proof array | 35 |
| N9 | async path skips the holder check | 2 |

Verification at 67c5e32:
- The Release build with `--no-incremental /warnaserror` had 0 warnings and 0 errors.
- 5,141 tests passed, 0 failed, 0 skipped: ApiSurface 8, DI 11, COSE 129, JOSE 2,071, Core 796, Legacy 617,
  RDFC 1,509.
- ac-6, ac-7 and ac-9 exit 0, and all 16 samples run. Coverage is unchanged.
- Branch whitespace is clean, and the pinned JavaScript stack verifies the four disclosures.
- The AOT legs and the package install are left to CI.

## PR #89 review, round 2 (review 6233762437 on 3c3b411, 2026-12-08T03:18:32Z)

A thorough review found all five round 1 findings addressed and raised three follow-ups. No inline or PR comments
from others (all three endpoints listed). The owner asked to address them.

1. **Derived-proof framing.** Ordinary derived verification accepted trailing bytes after the CBOR value, and
   `TryGetProofMetadata` refused them. Owner's choice: one rule. Every proofValue read, base or derived, requires the
   complete value. This changes released verification, so it has a CHANGELOG line (Fixed).
   Test: `DerivedProofValue_WithTrailingCbor_IsRefusedByVerificationAndMetadataAlike` covers the direct API, the
   pipeline and metadata, with the vector as the control.
2. **Double input-check scan.** Owner's choice: a fast path in the suite. The input check runs only when `proof` is
   not an object.
   - I had first offered an internal pipeline flag and said that Core exposes its internals to Rdfc. It does not:
     Rdfc compiles its own `JsonInputCheck`, and the two ship as separate packages. I corrected this before any code
     was written.
   - `ProofArrayCheck_LeavesTheDocumentsThePipelineRefusesToThePipeline` pins the pipeline's result for six
     documents that also carry a proof array: a JSON-array root, `default`, a duplicate `proof` in either order, an
     escaped lone surrogate, and nesting past 64.
3. **CHANGELOG wording.** It now says that a custom canonicalizer's `JsonLdDataLossException` is data loss.

### Adversarial pass 2 over 34dde51..67c5e32

The pass reported no P1. It re-ran the repeated-pointer case: 80,000 copies took 118 ms at 67c5e32 and 4,082 ms at
34dde51. Its findings:

| # | Finding | Severity | Introduced? | Disposition |
|---|---|---|---|---|
| B1 | Selecting many elements of a large array took time quadratic in the array's length, because the sparse-array compaction removed one hole at a time (released code) | performance | no | fixed (owner's choice). The compaction is one pass. The fastest of 3 runs was 3.42 s at 3c3b411 and 0.27 s at the fix. The test is now a scaling ratio, below |
| B2 | With a custom canonicalizer, a failure on the skolemized document became a transformation error in base verification, while issuance and derivation report data loss | P3 | yes (67c5e32) | reverted to match issuance (owner's choice). Only a `ProofGenerationException` is carried out. `APassThroughCanonicalizer_GetsTheSameDataLossAtIssuanceDerivationAndBaseVerification` |
| B3 | The holder check's deference to the pipeline was untested | P3 | yes (67c5e32) | covered by the six-document precedence test above |
| B4 | What reading the canonicalizer's returned map throws was not classified | P3 | no | the wrapper copies the map inside its classification. `BaseProof_ClassifiesWhatTheCanonicalizersMapThrowsWhenRead` |
| B5 | CHANGELOG custom-canonicalizer wording | P3 | yes | same fix as review 2, finding 3 |

The derivation allocation bound had about 50 MiB of headroom, so `RepeatedStoredPointer_IsSelectedOnce` now uses
512 MiB.

Revert proof of the round 2 tests against 3c3b411's source: 7 fail and 11 pass. The 11 are the guards:
- 4 rows of the call-by-call test (plain failures on calls 0, 2 and 3, and the typed failure on call 1);
- the 6 precedence rows;
- the repeated-pointer bound.

### Not folded in (owner's call)

- Derived verification and base verification classify a failing context loader on the built-in canonicalizer
  differently ("unexpected" and transformation). No document claims they match. Derived verification's mapping
  predates this PR (PR #86).

| # | Round 2 mutant | Failing tests (full RDFC suite) |
|---|---|---|
| R1 | derived reads accept trailing CBOR | 2 |
| R2 | sparse arrays compacted one hole at a time | 1 (`SelectJsonLd_CompactsAPartlySelectedArrayInOnePass`) |
| R3 | proof-array check skips the input check | 3 (duplicate `proof`, lone surrogate, nesting) |
| R4 | over-reject: object proofs refused | 41 |
| R5 | returned map not copied | 3 |
| R6 | plain canonicalization failure carried as unexpected | 7 |

Round 2 commits:
- a7e8498: derived proof values must be the complete value.
- 6c735bc: sparse arrays are compacted in one pass.
- 7346046: the holder fast path, the wrapper revert and the map copy, with the tests and docs.

There is no third adversarial pass. Each pass-2 fix is small, and a mutant that fails without it (R1–R6) backs each
one, which is this repo's rule for skipping pass 3. The claim audit of the round 2 sentences added one test row: a
plain failure while reading the returned map, reported as a transformation failure, as the method's own plain failure
is.

Verification at 7346046:
- The Release build with `--no-incremental /warnaserror` had 0 warnings and 0 errors.
- 5,154 tests passed, 0 failed, 0 skipped: ApiSurface 8, DI 11, COSE 129, JOSE 2,071, Core 796, Legacy 617,
  RDFC 1,522.
- ac-6, ac-7 and ac-9 exit 0, and all 16 samples run. Coverage is unchanged.
- Branch whitespace is clean, and the pinned JavaScript stack verifies the four disclosures.
- CI on the previous head, 3c3b411, passed all 12 checks, AOT and package install included.

### CI on 57a0081

`build + test (windows-latest)` failed on `SelectJsonLd_CompactsAPartlySelectedArrayInOnePass`: the fastest run took
1.72 s against the 1.5 s bound. The other 11 checks passed. An absolute bound depends on the runner: the fixed code
took 0.27 s here and 1.72 s on the loaded Windows runner. The test is replaced by
`SelectJsonLdScalingTests.SelectJsonLd_CompactsAPartlySelectedArrayInLinearTime`:
- it times 50,000 and 200,000 elements alternately, keeping the fastest of 3 runs of each;
- it requires the ratio to be below 8 (linear about 4, quadratic about 16);
- it runs in its own collection with parallelization disabled.

The ratio measured 3.6–3.9 on the fixed code and 13.8–14.8 with the one-hole-at-a-time compaction restored.

## PR #89 review, round 3 (review 6240829776 on 57a0081, 2026-12-08T12:48:03Z)

A thorough review of the full diff from 6c4bf9b found the earlier findings addressed and held the merge on three
items. The PR has no inline comments; the only other new item was my CI correction comment.

1. **Timing assertion.** The reviewer asked for a deterministic test in place of the wall-clock bound, which had
   failed on Windows. 5899b59 had replaced the bound with a scaling ratio, which was still a timing test. Now:
   - the one-pass compaction is a helper, `JsonPointer.CompactInOnePass<T>(IList<T>, IReadOnlySet<int>)`, which
     `SelectJsonLd` calls for each sparse array;
   - `SelectJsonLdCompactionTests` is deterministic. It checks exact output and order: holes at the start, middle
     and end, a null hole, pointers out of order, a partly selected element, and a fully selected array. Its work-count
     theory on a counting `IList<T>` requires no `RemoveAt`, `Remove`, `Insert` or indexer write, one `Clear`, and one
     `Add` and one read per kept item, for 0, 1, 500 and 1,000 of 1,000 items;
   - the timing test is gone. The measurements stay above as evidence for the CHANGELOG line.

   Mutants:
   - (a) the old remove-one-at-a-time loop inside the helper fails all 4 work-count rows;
   - (b) items in the kept set's order fails both output tests, and an existing nested-selection regression test.

   A mutant that inlines a quadratic loop in `SelectJsonLd` instead of calling the helper would pass these
   deterministic tests. The reviewer accepted that trade-off by offering a work-count test of the compactor.
2. **Issuer trust assumption.** The pipeline checks the method id, that the controller controls it, and the purpose
   relationship. It never checks that the credential's issuer controls the method. The sample now:
   - pins the credential's issuer to the method it trusts for that issuer, read after verification, with a `Check`;
   - states the assumption beside the calls.

   The sample README, the main README and FR-12 say that the issuer-to-method policy is the caller's.
3. **#66 CHANGELOG sentence.** It now says "derived-proof verification", as the PRD does.

No adversarial pass: the only `src` change is a behaviour-preserving extraction, pinned by the deterministic tests
above and the full suite.

Verification of round 3:
- The Release build with `--no-incremental /warnaserror` had 0 warnings and 0 errors.
- 5,159 tests passed, 0 failed, 0 skipped: ApiSurface 8, DI 11, COSE 129, JOSE 2,071, Core 796, Legacy 617,
  RDFC 1,527.
- ac-6, ac-7 and ac-9 exit 0. All 16 samples exit 0, including the BBS sample's new issuer pin, whose `Check` exits 1
  on failure. Coverage is unchanged.
- Branch whitespace is clean, and the pinned JavaScript stack verifies the four disclosures.

Round 3 commits:
- 7d5c566: the issuer trust assumption and the #66 wording. It also removed the scaling test by mistake: a failed
  `git add` skipped the compaction-test commit, and the staged deletion went into the next commit.
- 79b4554: the compaction helper and the deterministic tests.

Pushed history was not rewritten. The head equals the tree the gate above verified.
