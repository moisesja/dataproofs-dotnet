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
