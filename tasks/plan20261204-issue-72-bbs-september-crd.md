# Plan — Issue #72

Branch `fix/issue-72-bbs-september-crd`, initially stacked on PR #80 at
`1ee0e0533e6804a53e2218f48c4060f982f289be`. Main at start is
`c4e1ff6fbef1c72f1cb3bab505cc7bcb80584c24`. The owner approved the milestone workflow.

## Intent and evidence

Check the September BBS CRD, assert the W3C base proof and derivation, and resolve the two
validation gaps. The September snapshot's appendices reproduce the April fixtures. Commit
`495310858ad0b54c4b6cb1423c59a90a22091459` changes no file in the TestVectors tree compared
with `d1036535bc9da24919548831db3ddd487dfce83f`. Section 3.3 delegates to common Data Integrity
proof and selective-disclosure functions. Review the steps that feed baseline serialization.

The Data Integrity 1.1 working draft dated 2 September, proof properties §2.1, requires a
Data Integrity proof's optional `created` to be a dateTimeStamp when included. RFC 6901 §4 defines
the array index as `"0" / (%x31-39 *(%x30-39))`. Existing issuance checks both base request forms
through one method. Existing pointer resolution and selection share `JsonPointer.Step`.

## Decisions

0. Target the 2.2.0 milestone (strike if wrong). Keep publishing in the release procedure.
1. Use the existing Core XML timestamp validator through a linked source file, following the
   Legacy proof-binding link pattern. This avoids adding a public API or granting access to
   unrelated Core internals. Restrict the check to the reported issuance boundary.
2. Enforce ASCII digit-only array tokens and reject leading zeroes in shared lookup. Parse the
   validated indexes invariantly when mirroring the selection. Object-property tokens remain literal.
3. Keep unchanged fixture bytes and record their upstream revision. Document the optional feature
   discrepancies from W3C #216 and #217 without changing those examples.

## Checklist

- [x] Compare both published drafts and fixture snapshots.
- [x] Run the vector and validation tests against the predecessor.
- [x] Fix timestamp and array index validation and update PRD, provenance, and comments.
- [x] Run focused tests and local acceptance checks, and complete independent static review.
- [x] Prepare the verified branch for the stacked PR and external review.

## Review

- Provenance: compared the April and September baseline proof configuration, transformation,
  hashing, disclosure and proof-verification steps and their baseline CBOR field layouts. Compared
  all 104 upstream vector files via the Git tree comparison, the three published Appendix A.2 JSON
  objects against their committed equivalents, and the six unchanged inline examples across both
  published snapshots. The September common steps distinguish configuration and date errors.
- The first focused test run at the predecessor was 6 passed and 10 intended failures. After
  splitting creation from derivation assertions, the two derivation rows also failed independently
  on the predecessor. The fresh candidate suite passed all tests including both rows.
- Release build passed with 0 warnings and 0 errors. Full suite passed 4,858 tests with 0 skips and
  0 failures. Per project: API Surface 7, DI 11, COSE 129, JOSE 2,071, Core 747, Legacy 603, RDFC 1,290.
- Static review pass one confirmed shared validation and requested independent derivation coverage
  and current specification section references. Both were addressed. Pass two confirmed the final
  paths and draft digests, with a changelog wording refinement applied.

- Dependency, API and sample gates passed, as did all 16 local samples. The pinned JavaScript
  verifier accepted both .NET disclosures and rejected a changed disclosure.
- All four local osx-arm64 AOT parity legs and their runtime checks passed. The IL scan found
  12 known warnings and its canary. The platform linker reported two missing debug module cache
  entries. Package-install smoke was left to hosted CI since this diff changes no dependencies or
  package version. Hosted CI and external review are handled by the milestone orchestrator.

### PR #81 review, round 1 (review 6204674113 on b09c70701e1ee5e0408b5ffcef3f79686f9020a2, 2026-12-05T17:28:02Z)

PR #81 now targets main after PR #80 merged. At the reviewed merge commit, 4,908 local tests
passed, without failures or skips, and all 12 hosted checks passed. Native AOT and JIT parity,
BLS loader-configuration checks, API and dependency scans, all 16 samples and the pinned
JavaScript verifier also passed. The local linker reported two debug module-cache warnings.

- [x] Correct the algorithm comparison. Trace September's date rule at BBS verification, the
  selective-index conflict with the contemporaneous Data Integrity WD, and the later W3C
  correction. Set an explicit scope for the shared primitives compared and correct stale citations.
- [x] Record the decisions on verification and derivation of earlier BBS proofs with invalid
  creation times, and on stored mandatory-pointer compatibility. Test each selected boundary.
- [x] Check rejection of malformed expiry at BBS issuance, the shared parser's end anchor, and
  the scope of the other RDFC timestamp contracts.
- [x] Preserve the pushed history and separate any new behavior changes by concern.
- [x] Account for the full review round, complete static review, and re-run the local gates.

The 2 September 2026 Working Draft of VC Data Integrity 1.1 was current when the September
BBS CRD was published. Its selective-index instruction conflicts with the BBS examples.
Applying the two algorithms to `derivedGroupIndexes.json` gives `[3,4,5,8,9,10]` for
non-mandatory message positions and `[0,1,3,4,5,6,7,11,12,13]` for combined positions.
The first array is the published vector's `adjSelectiveIndexes`. The W3C editor identified
the same mismatch on 21 September in [W3C #370](https://github.com/w3c/vc-data-integrity/issues/370#issuecomment-5764705284).
The 30 September WD uses the corrected iteration group. The 4 December WD also clarifies
which positions that group represents. Existing BBS vector behavior is retained.


Owner decision on 2026-12-05. Enforce the September creation-date rule at BBS verification
and derivation. Apply RFC 6901 array-index grammar to stored mandatory pointers. The owner reported no
legacy credentials and chose no prerelease compatibility exception for those BBS inputs.
Treat valid proof options and canonical pointers as positive controls. Validate BBS
`expires` at issuance and correct the shared timestamp parser's final-newline handling.


The same creation-time gap in `eddsa-rdfc-2022` and `ecdsa-rdfc-2019` is in scope for this
review round. Both 1.0 Recommendations require the date check in §3.2.5 step 3. Use the shared
suite and timestamp validator, maintain its proof-copy boundary and existing error types, and
limit the new validation in those suites to `created`. Keep that change independently revertible.

The revised BBS timestamp tests and stored pointer diagnostic failed seven assertions on the exact
reviewed head and passed their three existing controls. The focused shared parser failed the
trailing-newline row on the reviewed head. The two RDFC suites each failed their issuance and
verification assertions on the old implementation. The prior-library fixture generator issued
the stored-base and RDFC cases and verified the signed output at the reviewed base.

The focused fixed runs passed 16 Core parser checks, 11 BBS timestamp and vector checks,
14 BBS and JSON Pointer checks, and 15 RDFC suite checks. The first defensive pass verified
the error and snapshot boundaries. The second verified fixture behavior and claim scope.
A plan wording change limits the pointer claim to RFC 6901 array indexes.

### PR #81 review, round 1 follow-up (review 6204807843 on b09c70701e1ee5e0408b5ffcef3f79686f9020a2, 2026-12-05T17:42:04Z)

- The prior issuer’s stored base with a `01` mandatory array token is covered by the committed
  fixture and the holder-side rejection diagnostic names the base proof’s mandatory pointer.
- Rejected `02023` as a year in the shared timestamp parser. The parser’s four-digit ASCII year
  profile matches its `DateTimeOffset` range, and coverage includes `0001` with an explicit timezone.
  The Core and BBS rows failed after the newline-only fix and before the year restriction.
- Corrected the `createShuffledIdLabelMapFunction` reference to Data Integrity 1.1 §4.7.4.
- Added public create and derive cases with a non-digit token that the integer parser otherwise
  accepts. Added key-store issuance cases for that token and `01`, checking that the store receives
  no calls. The invariant numeric parser keeps the intended semantics after the explicit ASCII filter.
- Malformed `~` escapes predate this PR and are outside the array-index correction. The parser’s
  handling of escape syntax remains a separate scope decision.

The final code at `4874409` passed the Release warnings-as-errors build and 4,927 tests
with no failures or skips (API 8, DI 11, COSE 129, JOSE 2,071, Core 788, Legacy 603,
RDFC 1,317). Dependency hygiene, API surface, sample coverage, all 16 samples and
JavaScript BBS interoperability passed. All four local arm64 Native AOT parity legs
passed their runtime and cross-verification checks, including the BLS resolver probes.
The IL warning canary and allowlist passed. Native linking reported two local debug
module-cache warnings. The second review round's final static pass found no blockers.
The six published fixture comparisons and branch whitespace checks passed.
GitHub runs package-install smoke, the hosted build matrix and CI for the pushed head.

### PR #81 review, round 2 (review 6205054035 on 74a7c559804122adddfa1ae7cdf53ec6130a9817, 2026-12-05T18:14:01Z)

The owner asked to address the three remaining P3 findings. The reviewer confirmed that the
prior P2 findings were resolved. The exact reviewed head passed all 12 hosted checks.

- [x] Reject malformed supplied `expires` at shared RDFC issuance and at BBS derivation
  and direct derived-proof verification. The pipeline retains its verification-time comparison.
- [x] Add existing-signer controls and prior-issuer BBS fixtures. Prove the new tests fail
  for lexical-acceptance reasons before implementing the checks.
- [x] Distinguish the EdDSA and ECDSA verification steps in FR-11 and describe the timestamp
  profile by what `DateTimeOffset` parses.
- [x] Independently verify the revised boundaries and run the local gates.
- [ ] Check the announced follow-up before publishing for hosted CI and external review.

The four targeted assertions failed on `74a7c55`, with five passing controls. Both shared
RDFC issuers signed malformed expiry values. The BBS holder derived from the older base and
the direct verifier accepted its disclosure. The new fixtures were issued at `fa9e0a4`;
its pipeline already refused the malformed expiry. All ten focused candidate cases passed.
The well-formed past-expiry control verifies directly and verifies through the pipeline
before the specified expiry. It fails through the pipeline after the specified expiry.


Code at `cef6ae9` passed a zero-warning Release build and 4,932 tests without failures
or skips (API 8, DI 11, COSE 129, JOSE 2,071, Core 788, Legacy 603, RDFC 1,322).
Dependency hygiene, API and sample coverage, all 16 samples, and pinned JavaScript
interoperability passed. Four local arm64 Native AOT legs passed parity, cross-verification,
the BLS resolver probes, and the IL warning checks. Native linking reported two local debug
module-cache warnings. Independent static review confirmed the snapshot, failure, and
configured-time boundaries without a blocking finding.

### PR #81 review, round 2 follow-up (review 6205170480, 2026-12-05T18:29:49Z)

GitHub attaches the review to `dc3f526`. The review body scopes its verdict to
`74a7c55` and reports a replay of the expiry fixes on `dc3f526`. The replay
confirmed both RDFC issuers and both BBS boundaries reject malformed expiry.

- [x] Make the stored mandatory-pointer diagnostic describe the resolution failure.
  Test a previously issued noncanonical array index and a canonical pointer to an absent member.
- [x] Make the release note explicit about third-party timestamps without an offset.
- [x] Exercise JCS creation-time parsing and pipeline expiry parsing through the existing
  malformed-timestamp test. Existing callers retain the shared parser.
- [ ] Collect all review surfaces, independently check the scope, run the build and full tests,
  and deliver the additive patch.

The review's Legacy `Ed25519Signature2020` observation is outside the approved BBS and shared
RDFC scope.


Both stored-pointer assertions failed on `dc3f526` because of the extra array-index sentence.
The fixture issued at `fa9e0a4` and the published W3C base missing its canonical `/issuer`
member both require the same resolution diagnostic. The Core theory's four inputs passed;
the suffix-newline cases assert the timestamp error itself. Its configured verification
time follows the malformed expiry date, so trimming the newline in the pipeline would
produce an elapsed-expiry error instead.

The two diagnostic regressions and the published-base derivation control passed after the
wording change. Static review noted that a JSON null value can be located by RFC 6901 but is
not selectable in this suite. The final diagnostic describes the mandatory pointer's failure
to reach a selectable value. The follow-up reply records full results for its exact head.
