# Plan for issue #69

Branch `feat/issue-69-bbs-proof-set-derivation` starts at
`7a84b7c5b6543d149de99eadc1faebc4af4ee40c` from PR #89. The milestone
workflow is approved.

The owner wants a holder to derive from an independent BBS base proof in a
Data Integrity proof set, optionally selecting its ID, and to receive only
the derived proof. A one-element proof set should work like a proof object.

## Evidence

The predecessor's `SplitProof` requires an object and cannot select from
an array. The BBS Candidate Recommendation Draft of 10 September 2026
§3.3.3 takes a single base proof. In steps 3–6 it copies that proof, replaces
its proof value, and sets the reveal's proof member. VC Data Integrity 1.0
§2.1.1 defines a proof set as unordered. Its §4.3 separates the unsecured
document from its independent proofs and re-embeds only the matching proof
graphs when constructing a chain.

## Decisions

0. Target the 2.2.0 milestone (strike if wrong). Versioning and publication
   follow the separate release procedure.
1. Keep the three-parameter public method and add a four-parameter overload
   accepting a nullable proof ID with an ordinal comparison. Changing the
   existing signature would break compiled callers. Choosing the first
   match would make an unordered set depend on its serialization order.
2. Filter by BBS cryptosuite and optional ID, using the baseline base header
   to distinguish competing BBS proofs. Fully parse and check the selected
   proof at the existing validation boundary. Preserve the single-entry
   parsing diagnostics. A proof header alone does not establish validity.
3. Document that selective disclosure supports independent proof sets.
   BBS derivation does not reconstruct a chain whose validity depends on
   preceding proof graphs. Keep signed proof options, including existing
   standalone handling of previousProof, rather than emitting altered
   proof options that would invalidate their issuer binding.
4. Keep the existing independent BBS issuance and EdDSA pipeline paths.
   Adding BBS issuance to the single-message pipeline requires a separate
   signing contract that this issue does not request.

## Checklist

- [x] Prove ordinary proof-set rows fail on the predecessor.
- [x] Implement selection, optional ID, exceptions and usage documentation.
- [x] Run focused controls, complete local gates and review the diff.
- [ ] Open the stacked PR and hand off external review.

## Review

- On predecessor `7a84b7c`, the original five rows all failed at the
  existing single-object requirement. The genuine EdDSA sibling verified
  independently before derivation reached that boundary.
- The first complete Release candidate built without warnings or errors and
  passed 4,930 tests with no skips. Pinned JavaScript verified four
  disclosures, including the exact-ID array derivation.
- The first independent static pass found no blocking issue. The API remarks
  document how a base header contributes to ambiguity before payload validation.

- Ordinary negative controls on a detached candidate checkout proved the
  new tests detect three lost behaviors.

  | Removed behavior | Expected failures | Other tests passing |
  | --- | ---: | ---: |
  | Exact proof ID filtering | 4 | 8 |
  | Base and derived header distinction | 1 | 11 |
  | Refusal to choose the first ambiguous base proof | 2 | 10 |

- The second independent static pass found no blocking issue. It verified
  the precise legacy XML reference, the proof-set AOT smoke path and the
  RDFC proof-set documentation.
- Release results included ApiSurface 7, Core 745, Cose 129, DI 11, Jose
  2,071, Legacy 609 and Rdfc 1,358. The dependency, API and coverage
  gates passed. The coverage report shows 652 public members, 650 covered,
  two allowlisted and zero uncovered on the full stack. All 16 samples
  exited successfully. The four macOS arm64 JIT/AOT legs, deterministic
  comparison, artifact cross-verification and the IL warning scan passed.
- Hosted CI and external review follow stacked PR creation.
