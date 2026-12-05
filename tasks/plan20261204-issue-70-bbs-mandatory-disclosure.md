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

The focused predecessor run had five failures and two passes. All five
new positive cases stopped at a former restriction. Both no-reveal controls
passed. The fixed focused run passed nine cases. Disabling the zero-statement
issuance and disclosure guards in a temporary copy made only the two matching
negative controls fail. The first full run also found two older assertions
of the former restrictions. The revised root-pointer test checks raw signature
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
