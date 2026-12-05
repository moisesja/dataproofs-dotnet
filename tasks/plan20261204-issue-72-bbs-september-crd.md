# Plan — Issue #72

Branch `fix/issue-72-bbs-september-crd`, stacked on PR #80 at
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
