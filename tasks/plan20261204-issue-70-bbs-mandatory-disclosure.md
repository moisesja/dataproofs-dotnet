# Plan — issue #70 mandatory-only BBS disclosure

Branch `fix/issue-70-bbs-mandatory-disclosure` stacks on PR #81 at
`5a4753fad97a9d4917f55015346859db1b9d53e8`. Remote main at milestone kickoff
was `c4e1ff6fbef1c72f1cb3bab505cc7bcb80584c24`. The owner approved the
milestone plan on 2026-12-04.

## Intent and evidence

Allow issuance when every statement is mandatory, and allow holder disclosure
of just the mandatory statements. Verify both shapes across raw-key and
key-store issuance and verify them with the pinned JavaScript implementation.

The September CRD §§3.3.2 step 4.1 and 3.3.4 step 2.1 pass non-mandatory
messages and selective indexes to the baseline Sign and ProofGen algorithms.
The BBS draft-10 §§3.5.1 and 3.5.3 give the message list and disclosed-index
list empty defaults. NetCrypto 1.9.1 exercises both shapes against
`@digitalbazaar/bbs-signatures` in `BbsEmptyShapesTests.cs`. Its
`CapableInMemoryKeyStore.SignBbsAsync` accepts a count of zero and signs
through the same provider. The predecessor's `PrepareBaseProof` and
`CreateDisclosureData` still enforce the former provider constraints.

## Decisions

0. Target the 2.2.0 milestone (strike if wrong). Release numbering, tagging,
   and publishing belong to the separate release procedure.
1. Admit empty BBS messages in the common issuance path when the mandatory
   statements are present. Admit empty selective indexes when the reveal
   carries mandatory statements. Preserve empty input and empty disclosure
   checks. No changes to CBOR or the public surface.
2. Exercise the existing vector in tests. Inspect the encoded selective list
   and the key-store sign request so an unintended non-mandatory disclosure
   or padded message cannot satisfy the new cases.
3. Export the two additional shapes via the existing sample and verify their
   presence on the existing cross-stack runner. This exercises the same
   reference verifier and offline loader used by the normal cases.

## Checklist

- [x] Verify predecessor, relevant algorithms, and upstream provider support.
- [x] Prove the added lifecycle tests fail on the predecessor and the no-reveal guard passes.
- [x] Lift the legacy requirements and document the boundary.
- [x] Run the pinned JavaScript reference check, BBS key-store filter, full suite and applicable gates.
- [x] Complete static defensive review and audit the public claims.
- [x] Open stacked PR and hand off external review.

## Review

The initial focused run on the unmerged predecessor had five failures and
two passes. All five new positive cases stopped at a former restriction.
Both no-reveal controls in that filter passed. The fixed focused run passed
nine cases. An initial guard-control filter detected omission of the
zero-statement issuance and disclosure guards in two test cases. The first
full run also found two older assertions of the former restrictions. The revised root-pointer test checks raw signature
verification over zero BBS messages. The revised store-preflight case checks
that a zero-RDF document is refused before accessing the store.

The final Release build completed with zero warnings or errors. All 4,862
tests passed with zero skips. Counts by project were Core 747, Rdfc 1,294,
Legacy 603, Jose 2,071, Cose 129, DependencyInjection 11, and ApiSurface 7.
The targeted key-store tests passed (Core 4, Rdfc 126) with zero skips.
Dependency and API gates, sample coverage, and all 16 sample runs passed.
The pinned JavaScript stack verified all four disclosures and rejected a
modified mandatory value in each. All four local osx-arm64 AOT and JIT parity
legs passed. The IL scan accepted the existing allowlist and passed its
self-test. The package-install smoke remains for GitHub CI because neither
packaging nor dependencies changed in this PR.

Independent static review confirmed shared guard placement and both reference
cases. It found a duplicate test owner for an imported key and an imprecise
sample precondition. Both were corrected. The independent final pass on the
updated tests had no findings.


### Main integration — 2026-12-05

[PR #82](https://github.com/moisesja/dataproofs-dotnet/pull/82) now targets main.
Merged the owner's PR #81 merge at `799a66871eb21a27b3a73d17c698f05d511fa0bf`.
The only conflict was in FR-12. The resolution keeps the merged September
specification, timestamp boundaries, and stored mandatory-pointer diagnostic
and replaces the prior disclosure limitations with the behavior in #70.
The diff from that main commit covers the original 13 issue paths.
Independent defensive static review found no integration defect.

The integrated Release build passed with zero warnings and zero errors.
All 4,940 tests passed with zero skips. Counts by project were Core 791,
Rdfc 1,327, Legacy 603, Jose 2,071, Cose 129, DependencyInjection 11,
and ApiSurface 8. The targeted key-store gates passed 4 Core and 129 Rdfc
tests. Dependency and API checks, sample coverage, and all 16 sample runs
passed. The JavaScript verifier accepted all four disclosures and rejected
each modified issuer value. All four macOS arm64 AOT and JIT parity modes,
both BLS host-resolver checks, and the IL scan passed.

### PR #82 review round 1 — 2026-12-05

Reviews 6205352879 and 6205396050 assessed
`30784b64300589fa18d843bee3494dd50c3a55ff`. The follow-up requested production
verification regression coverage for both zero-disclosure shapes before merge.
The review found the verifier already returns a failed result for mismatched
reveals. It also identified stale PR numbers and descriptions, missing public
API documentation, and the holder upgrade consequence. [Initial review](https://github.com/moisesja/dataproofs-dotnet/pull/82#pullrequestreview-6205352879),
[follow-up](https://github.com/moisesja/dataproofs-dotnet/pull/82#pullrequestreview-6205396050).

The review's run of the fully committed tests on main at `799a668` reported
eight failures. The zero-RDF test was one of those eight because main used
the old diagnostic for the same rejection. The review's complete
guard-control runs covered three cases across the two guards: both
zero-statement issuance tests and the empty-selection derivation test.
These are different runs and filters from the initial checks above.

The new tests exercise ordinary signed disclosures through the production
suite and pipeline. The cases cover a changed issuer, a missing mandatory
statement, and an independently generated public key. The raw and stored
base proofs also match with the whole-document pointer. A zero-message
request is refused when the store supplies another key's legitimate signature.
A verifier with limit zero accepts an all-mandatory proof with zero messages
and gives the message-limit diagnostic for a proof with 14 hidden messages.
The 13 focused tests passed with zero skips.

A local compatibility check against the published Rdfc 2.1.0 package
confirmed the holder refusal and both verification results through NetCrypto
1.7.1 and 1.9.1. The Unreleased entry explains the holder upgrade and the
verification behavior on 2.1.0. The historical limitation text is restored.
The public XML documents empty selections, the whole-document mandatory
pointer, the zero-message store request, and the four interoperability cases.
Independent defensive static review confirmed that the production change in
this round consists only of XML comments and checked the new coverage.

The fresh Release build passed with zero warnings and errors. All 4,942
tests passed with zero skips, including 1,329 Rdfc tests. The targeted
key-store filters passed 4 Core and 131 Rdfc tests. Dependency, API, and
sample coverage checks passed, as did all 16 sample runs, the four-case
JavaScript interoperability check, all four macOS arm64 AOT/JIT parity
modes, both BLS host-resolver checks, and the IL scan. Native linking
reported local debug module-cache warnings. The package-install gate
runs in hosted CI.

### PR #82 review round 2 — 2026-12-05

Reviews 6205599029 and 6205691611 both assessed
`01eeb636bf39d4cf29d5a82f7104bbf9f7b400fa`. The final review held its
ready verdict and raised N1 through N6. [Re-review](https://github.com/moisesja/dataproofs-dotnet/pull/82#pullrequestreview-6205599029),
[follow-up](https://github.com/moisesja/dataproofs-dotnet/pull/82#pullrequestreview-6205691611).

- N1 and N3. A dated note closes the historical limitation for the
  forthcoming 2.2.0 release. The upgrade entry names the verified published
  versions, 2.0.0 and 2.1.0. The local 2.0.0 probe used the actual released
  package and both NetCrypto 1.7.1 and 1.9.1. Both holder flows were refused
  and both new disclosure shapes verified through the suite and pipeline.
  The isolated 2.0.0 restore reported the released CBOR dependency's audit
  warning.
- N2. Removing a statement while retaining the original mandatory indexes
  now asserts the exact index-range diagnostic. Changing the issuer on a
  well-shaped reveal still asserts the BBS verification diagnostic. No proof
  encoding is changed by these assertions.
- N4 and N6. The XML treats an empty message list as a supported BBS signing
  request under NetCrypto 1.9.1. Both issuance overloads explicitly document
  the exception for a mandatory pointer selecting part of a value and keep
  the whole-document pointer example.
- N5. A delegating holder provider records the base signature check for both
  shapes and confirms that a legitimately issued base paired with a changed
  issuer is rejected before any BBS call. Unmodified signed presentations
  verify with matching purpose, domain, challenge, and time. Mismatches are
  rejected through their specific pipeline diagnostics. A test-only
  canonicalizer that loses the domain statement also triggers the proof
  configuration binding diagnostic directly and through the pipeline.

The focused suite passed 10 tests with zero skips. The changes under
`src/` are XML comments only.
Independent defensive review confirmed the diagnostic and coverage claims.
The final Release build passed with zero warnings and errors. All 4,946
tests passed with zero skips, including 1,333 Rdfc tests. The targeted
key-store filters passed 4 Core and 131 Rdfc tests. Dependency, API, sample
coverage, all 16 samples, four JavaScript disclosures, four macOS arm64
AOT/JIT modes, both BLS host-resolver checks, and the IL scan passed.
