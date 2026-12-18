# Plan — bbs-2023: selection copies only non-blank node identifiers (VC Data Integrity 1.1 §4.7.14)

Branch `fix/bbs-selection-blank-node-ids`, worktree from `origin/main` at `749876e21d9b5f5e3e2ce8b646bb495da5f70fd4`
(2026-12-18, after PR #105). No GitHub issue: a milestone 2.2.0 item; for this run the PR review is the gate.
Independent of the open PRs #106, #107 and #108, none of which touches `JsonPointer.cs`.

## Owner's intent

bbs-2023 selection must not copy blank node identifiers into a reveal. VC Data Integrity 1.1 §4.7.14
(createInitialSelection) step 2 copies a node's `id` into the selection only when it is not a blank node identifier.

Done when:
1. A reveal derived through `DeriveProof`, `DeriveProofById` and `DeriveHolderBindingProof` (and, after PR #106
   merged, `DerivePseudonymProof`) no longer carries a blank
   node identifier on the nodes along a pointer's path, under `id`, `@id` or an alias of `@id`, the root included.
2. The reveal canonicalizes to the same RDF dataset as before, and still verifies here and on the pinned Digital Bazaar
   stack; the W3C vectors and the pinned Grotto fixtures still pass.
3. The skolemized selection (`urn:bnid:`), the expanded layout path and the keyword-alias path are unchanged.

## Evidence

### Specification text

VC Data Integrity 1.1, W3C Working Draft 16 December 2026 (<https://www.w3.org/TR/vc-data-integrity-1.1/>, SHA-256 of
the fetched page `7c9b8f21b7c35d23…`, the copy the bbs-2023 CBOR plan cites):

- §4.7.14 createInitialSelection: "1. Initialize selection to an empty object. 2. If source has an id that is not a
  blank node identifier, set selection.id to its value. Note: All non-blank node identifiers in the path of any JSON
  Pointer MUST be included in the selection, this includes any root document identifier. 3. If source.type is set, set
  selection.type to its value."
- §4.7.15 selectPaths, after the walk: "If value is a literal, set selectedValue to value. If value is an array, Set
  selectedValue to a copy of value. In all other cases, set selectedValue to an object that merges a shallow copy of
  selectedValue with a deep copy of value". So a value selected whole keeps all its members, and a pointer that
  addresses an identifier itself selects it as a literal.
- §4.7.16 selectJsonLd: "Initialize selectionDocument to an initial selection passing document as source to the
  algorithm in Section 4.7.14", so step 2 applies to the root too. It "assumes … a JSON-LD context that aliases @id and
  @type to id and type".

Digital Bazaar `@digitalbazaar/di-sd-primitives` 3.3.0 `lib/select.js` `_initSelection`:
`if(source.id && !source.id.startsWith('_:')) { selection.id = source.id; }`; `_selectPaths` ends with
`selectedValue = {...selectedValue, ...klona(value)}`. `@digitalbazaar/bbs-2023-cryptosuite` 2.0.1 `lib/disclose.js:117`
builds the reveal with `selectJsonLd({document, pointers: combinedPointers})` from the document as given.

### Where the identifiers come from

`JsonPointer.SelectJsonLd` → `SelectPath` → `CopyNodeKeywords` copies every identity and type keyword of each node on
the path (`@id`, `id`, `@type`, `type` on the compact path; the resolved keyword roles from
`ExpandedSkolemization.KeywordsAt` on the expanded path) with no blank node check. Derivation selects the reveal from
the document as given (`CreateDisclosureData`, `SelectJsonLd(document, combinedPointers, layout)`), so a source
`_:` identifier is copied verbatim. Deskolemization adds none: it rewrites only canonical N-Quad terms, and the reveal
JSON is never selected from the skolemized document. The skolemized selection (`SelectionNQuads`) uses the same
function, but its identifiers are `urn:bnid:` IRIs, not blank node identifiers.

### Reproduction

A scratch console (scratchpad `bbs-blank/repro`) issues a base proof and derives through the public API, on `749876e`
(project reference) and on the published 2.1.0 packages; `DeriveHolderBindingProof` exists only on `749876e`. Reveal
`id`/`@id`/alias members whose value starts with `_:` (both versions give the same rows where both ran):

| Shape (pointers) | 749876e and 2.1.0 reveal | Digital Bazaar `selectJsonLd` |
| --- | --- | --- |
| subject `id` `_:holder-42`; `/credentialSubject/name` | `/credentialSubject/id` | none |
| plus nested `_:addr-7`; `/credentialSubject/address/city` | `/credentialSubject/id`, `/credentialSubject/address/id` | none |
| same; `/credentialSubject/address` (whole) | `/credentialSubject/id`, `/credentialSubject/address/id` | `/credentialSubject/address/id` |
| subject and nested `@id` | `/credentialSubject/@id`, `/credentialSubject/address/@id` | none |
| alias `identifier` of `@id` (2.1.0 refuses this shape) | `/credentialSubject/identifier`, `…/address/identifier` | none |
| root `id` `_:cred-1` (and root `@id`) | `/id` (`/@id`), `/credentialSubject/id` | none |

Every reveal above verifies, and still verifies with the blank identifiers removed or renamed consistently: they are
not part of the signed statements. The mandatory-only case (`/credentialSubject/name` mandatory, no selective
pointers) gives the same result on `749876e` through both derive methods.

### Co-reference

When the selection names one blank node in two places, the identifier is what makes them one node:

| Shape | 749876e | identifiers removed | Digital Bazaar derives from our base; its own reveal verifies |
| --- | --- | --- | --- |
| `_:x` on `credentialSubject` and on `relatedTo`, both on paths | verifies | does not verify | false |
| `_:x` on a path node and inside a value selected whole | verifies | does not verify | false |
| the same, both pointers mandatory | verifies | does not verify | false |
| `_:x` on a path node and inside an array element | verifies | does not verify | false |
| `_:x` on two nodes, only one selected | verifies | verifies | true |

So following step 2 literally splits one node into two, and the reveal canonicalizes to another dataset.

## Decisions

0. **Version: 2.2.0, a minor** (strike if wrong). The reveal JSON that derivation emits changes: identifiers that
   §4.7.14 step 2 leaves out are no longer copied. That brings emitted output into conformance with the selection
   algorithm (RELEASING.md "Minor"); it is not a patch, because the output changes for inputs that succeeded before.
   The reveal canonicalizes to the same dataset, verification code is not touched, and no public API changes.
1. **One shared point: `JsonPointer.SelectJsonLd`.** Every derivation entry point and the per-selection dataset check
   (`Group`) select through it, so the reveal and the check stay the same selection. Filtering only the derived reveal
   in `Bbs2023Cryptosuite` lost: two selections that must agree would differ.
2. **Identity keywords only, however spelled.** A blank node identifier is left out under `id`, `@id` and any keyword
   the expanded path resolves to `@id` (`ExpandedSkolemization` now reports each keyword's role). Types are copied as
   before (step 3). Digital Bazaar reads only `id`, because §4.7.16 assumes `id` aliases `@id`; reading only `id` here
   lost, because `@id` and its aliases name the same identifier.
3. **Keep an identifier the selection uses elsewhere.** After every pointer is selected, a blank node identifier copied
   onto a path node is removed unless the same string occurs elsewhere in the selection (another path node, a value
   selected whole, or any string in the selection, which over-approximates and so only ever keeps). Leaving it out
   there would split one node into two (table above). Alternatives: follow step 2 literally (lost: those reveals stop
   matching their signed statements, so derivation refuses or verification fails where it succeeds today); relabel
   with a fresh label (lost: a step the specification does not have). Copy-then-remove keeps a retained identifier in
   its original member position.
3b. **Keep the root's blank node identifier when the root's selection has no type** (added after the adversarial
   review, finding 1; Decision 3 as first written left the root out). JSON-LD 1.1 Processing Algorithms and API §9.1
   `expand()` step 8.1: "If expanded output is a map that contains only an @graph entry, set expanded output that
   value." A root with a blank `id` that holds `@graph` names a graph; without its identifier, a root whose selection
   holds only `@graph` becomes the default graph, so issuance, base verification and derivation refused it on the first
   version of this change, and a caller's canonicalizer derived a reveal that did not verify. A type keeps the root a
   node; an empty type array does not count (adversarial pass 2: jsonld.js drops it and reads such a root as the default
   graph), as the expanded path's keyword roles already require a non-empty type. Alternatives: keep it only when every
   other member is a spelling of `@graph` (lost: the compact path, used with
   a caller's canonicalizer, cannot resolve an alias of `@graph`, and `@nest` can carry `@graph` too, so it would need
   alias plumbing on one path and still guess on the other); keep every root identifier (lost: a typed root, every VC
   and VP, would keep a blank identifier step 2 leaves out). A root without a type keeps its identifier even when it
   also has ordinary members; that is the earlier output, and such a root is not a VC or VP.
4. **Unchanged:** a value selected whole and the empty pointer keep their members, blank node identifiers included
   (§4.7.15); a pointer to the identifier itself selects it; `urn:bnid:` identifiers in the skolemized selection are
   kept.
5. **Verification is unchanged**: a reveal with or without these identifiers verifies.

## Out of scope

None.

## Checklist

- [x] Tests first (unit over `JsonPointer.SelectJsonLd`, live over every derive method), failing on `749876e`
- [x] Fix in `JsonPointer` (+ keyword roles from `ExpandedSkolemization`)
- [x] Update `Bbs2023_CarriesAnAliasedIdentityAndKeepsTheTypeScope` (its `_:service` case asserted the old output)
- [x] Revert proof and mutants
- [x] Before/after RDF dataset comparison over the reproduction shapes; 2.1.0 and `749876e` reveals verify on the fix
- [x] Digital Bazaar interop (`tasks/check-bbs-interop`) and a reveal JSON comparison with Digital Bazaar (scratchpad)
- [x] CHANGELOG, PRD FR-12, XML docs
- [x] dataproofs-verify, adversarial review (two passes), claim audit
- [x] PR: [#109](https://github.com/moisesja/dataproofs-dotnet/pull/109)
- [ ] CI

## Verification

At `e39060f` (before the adversarial fix) and again after it:

- Revert proof: with `JsonPointer.cs` and `ExpandedSkolemization.cs` at `749876e`, 32 of 253 tests in the new class and
  `Issue36DataLossTests` fail (the new expectations); with the fix all pass.
- Mutants of the changed lines, each run against the new class, `Issue36DataLossTests` and `Bbs2023HardeningTests`:
  17 of 17 killed (identity check on `id` only; always remove; never remove; remove shared; an identifier a pointer
  addresses removed too; member names or values not counted; types filtered too; `@id` not an identity on the compact
  path; layout roles ignored; omission not called; `_` instead of `_:`; counting only the copied identifiers; no root
  rule; always keep the root; identity counted as type; the root rule ignoring the layout's roles), and the empty-type
  case fails on the code before its fix.
- Before/after over the reproduction shapes (18 shapes × `DeriveProof` and `DeriveHolderBindingProof`): every reveal's
  canonical N-Quads (proof removed) are byte-identical to `749876e`'s, and the 18 deterministic `DeriveProof` base
  proofs are byte-identical.
- The 11 reveals the 2.1.0 packages derived and the 28 that `749876e` derived over the first 14 shapes verify with
  the fix.
- Digital Bazaar (`di-sd-primitives` 3.3.0, `bbs-2023-cryptosuite` 2.0.1), deriving from our base proofs over the first
  14 shapes: for the 9 shapes without a shared blank node, its reveal JSON equals ours (proof removed), and each stack
  verifies the other's reveal. In the 4 shared shapes it verifies our reveal and not its own, and in one shape whose
  literal equals a blank node label it verifies neither ours nor its own, on `749876e` as on the fix (it rewrites
  labels inside literals).
- Gate at `e39060f`: Release build 0 warnings; tests 5,976 passed, 0 failed, 0 skipped (ApiSurface 9, DI 11, Cose 228,
  Jose 2,156, Legacy 633, Rdfc 1,996, Core 943); ac-6, ac-7, ac-9 exit 0 and all 16 samples exit 0; ac-1's
  `tasks/check-bbs-interop` from a scratch copy with `npm ci --ignore-scripts` (4 disclosures; holder binding both
  directions); ac-12 on osx-arm64 (four emits, compare, four cross-verifies, IL scan with self-test); whitespace clean.

Final gate on `2d6fa5f` (after merging `main` at `77da290`): Release build 0 warnings and 0 errors; tests 6,439
passed, 0 failed, 0 skipped (ApiSurface 9, DI 11, Cose 228, Jose 2,156, Legacy 633, Rdfc 2,449, Core 953); ac-6, ac-7
and ac-9 exit 0 and all 16 samples exit 0; ac-1's `tasks/check-bbs-interop` from a fresh scratch copy with
`npm ci --ignore-scripts` (`verify.mjs`, `holder-binding.mjs`, `pseudonym.mjs`); ac-12 on osx-arm64 (four emits,
compare, four cross-verifies, IL scan with self-test); whitespace clean against `origin/main`. ac-10 (packaging) not
run: no package, dependency or version changes.

## Adversarial review

Pass 1, an independent sub-agent on `e39060f` (66 hand-built shapes and 380 generated ones, both canonicalizer paths,
every entry point, head against `749876e` and the 2.1.0 packages). I reproduced findings 1 and 3 on head and base and
checked 2, 4 and 5 against the text and the code (issuance, base verification and derivation each call `Group`); the
surviving mutant in 6 is as reported.

| # | Finding | Severity | Introduced? | Disposition |
| --- | --- | --- | --- | --- |
| 1 | A root with a blank identifier that holds `@graph` (or an alias of it) and has no type: its selection lost the identifier and became the default graph, so issuance, base verification and derivation refused it with the data-loss error, and with a caller's canonicalizer derivation returned a reveal that did not verify | P2 | yes | Fixed: Decision 3b, tests over the three derive methods × both canonicalizer paths with base verification, and unit cases |
| 2 | The CHANGELOG's "same RDF dataset" and "base proofs are unchanged" were false for finding 1 | P2 (claim) | yes | True again after the fix (the before/after comparison above) |
| 3 | "2.1.0 copied it" was wrong for aliases of `@id`, which 2.1.0 refuses, and aliases are resolved only with the built-in canonicalizer | P3 | yes | Reworded in the CHANGELOG, the PRD and the test comment |
| 4 | The CHANGELOG named only the derive methods; issuance and base verification select the same way for their checks | P3 | yes | Added |
| 5 | The class XML remark omitted the value selected whole and the identifier a pointer addresses | P3 | yes | Reworded, with the root rule |
| 6 | No test covered graph objects; a mutant counting before `@context` is copied survived | P3 | – | Graph roots tested. The mutant differs only when the context holds a string equal to the label without the selection's data referring to it, such as an unused term; a term used to name a blank node is refused before selection (reported, the generated case `P2`). Both outputs have the same statements, so no test pins the conservative one |

Pass 2, the same agent on `2988195` (the root rule): the 66 hand-built shapes, 23 new attack shapes, the 380 generated
shapes and 220 new root shapes, both canonicalizer paths, every entry point. Against `749876e` it reports zero
differences in accept/refuse, base `proofValue` bytes, base and holder-binding base verdicts, canonical N-Quads of
every reveal and every derived-proof verdict (1,332 case and canonicalizer runs), and 1,607 of 1,619 earlier reveals
verifying, the same verdicts as on `749876e` (the 12 others never verified on the build that made them).

| # | Finding | Severity | Introduced? | Disposition |
| --- | --- | --- | --- | --- |
| 7 | With a caller's canonicalizer, a root with a blank identifier, `type: []` and `@graph`: the empty type counted as a type, so the identifier was left out; dotNetRDF keeps the graph named, but jsonld.js drops the empty type and reads the default graph, so Digital Bazaar refused the reveal | P3 | yes | Reproduced (the code dropped it; jsonld.js `toRDF` gives the default graph without the identifier and `_:b0` with it). Fixed: a type must be a string or a non-empty array; unit case, which fails on the previous code |
| 8 | "Kept because leaving them out would change the statements" was overbroad for a root without a type and without `@graph` | P3 | yes | Reworded in the CHANGELOG, the PRD and the class remark: the root keeps its identifier whether or not it holds `@graph` |

### Merge of `main` after PR #106

PR #106 (pseudonyms) merged to `main` as `77da290` while this branch was open, and `dataproofs-prd.md` FR-12
conflicted: `main`'s pseudonym wording is kept and the selection sentences are inserted after the reveal-document
sentence. #106 added `DerivePseudonymProof`, which derives through the same selection, so the live tests now cover five
derivations: `DeriveProof`, `DeriveProofById`, `DeriveHolderBindingProof`, and `DerivePseudonymProof` with and without
holder binding (base proofs from `CreatePseudonymBaseProofAsync` and `CreateHolderBindingPseudonymBaseProofAsync`, base
verification with `VerifyPseudonymBaseProof`). With the selection code at `main`'s, 56 of 307 tests in the new class
and `Issue36DataLossTests` fail, each of the five derivations among them.

## Claim audit

| Claim | Where | Kind | Evidence | Verdict |
| --- | --- | --- | --- | --- |
| The four derive methods (`DerivePseudonymProof` for both pseudonym features) leave out a path node's blank identifier spelled `id`, `@id` or (built-in canonicalizer) an alias of `@id` | CHANGELOG, PRD, XML remark | behaviour × 5 derivations | `Reveal_LeavesOutBlankNodeIdentifiersOnPathNodes` (5 shapes × 5 derivations), `ExpandedLayout_*`, unit cases | holds |
| 2.1.0 copied one spelled `id` or `@id` | CHANGELOG | behaviour | the 2.1.0 packages in the reproduction table; 2.1.0 refuses the alias shape | narrowed (was "copied it", aliases included) |
| One whose string occurs elsewhere in the reveal is kept; a shared node would otherwise become two | CHANGELOG, PRD, XML remark | behaviour | `Reveal_KeepsABlankNodeIdentifierItNamesInMoreThanOnePlace` (4 shapes × 5 derivations, removing it fails verification), unit cases incl. a string value and a member name | narrowed ("because leaving them out would change the statements" was overbroad for a label that only appears as data) |
| The root's is kept when its selection has no type, an empty one included, whether or not it holds `@graph`; JSON-LD reads a top-level object holding only `@graph` as the default graph | CHANGELOG, PRD, XML remark | behaviour + citation | JSON-LD 1.1 API §9.1 `expand()` step 8.1, read at the W3C Recommendation (list position 8.1 counted); `Reveal_KeepsTheIdentifierOfARootWithoutATypeThatNamesItsGraph` (3 shapes × 5 derivations × 2 canonicalizer paths, base verification included), unit cases | holds |
| Types, non-blank identifiers, a value selected whole and an identifier a pointer addresses are selected as before | CHANGELOG, PRD, XML remark | behaviour | unit cases at the shared `SelectJsonLd` (each passes on `749876e` except where a path node's blank identifier is in the expectation) | holds |
| Issuance and base verification select the same way for their checks | CHANGELOG | code fact | `PrepareBaseProof`, `PrepareBaseVerification` and `CreateDisclosureData` call `Group` | holds |
| The reveal canonicalizes to the same RDF dataset as before | CHANGELOG | scope | 36 reveals over 18 shapes byte-identical to `749876e`; the live test's canonical comparison; the adversary's generated corpus (reported) | holds, scoped by those runs |
| Base proofs are unchanged | CHANGELOG | scope | 18 deterministic base proofs byte-identical; the W3C base vector test; the adversary's corpus (reported) | holds, scoped by those runs |
| Reveals derived by 2.1.0 still verify | CHANGELOG | behaviour | 11 reveals from the 2.1.0 packages and 36 from `749876e` verify on the current code; the live test verifies each earlier reveal | holds |
| The test's earlier reveals are what `749876e` derived | test comment | fact | the revert run printed all 15 (5 shapes × the 3 derive methods then on `main`), equal to the strings | holds (2.1.0 removed from the comment) |

PR #107 (docs) merged to `main` as `5119a51`; merged in as `36e2275`. FR-12 conflicted again on one line: `main`'s
result-reuse sentence is kept and the selection sentences are inserted after the same reveal-document sentence. A
word diff of the resolved PRD against each parent shows only the other parent's changes. #107's README, CHANGELOG
and XML changes (presentation identity, result reuse, COSE deduplication) do not touch which identifiers selection
keeps, and read consistently with it. The Release build (0 warnings), the Rdfc tests (2,449 passed), ac-9 and all 16
samples pass on the merge.

### README and sample text from PR #106

PR #106's README, its sample README, the sample's comment, a test comment and the PRD's FR-12 pseudonym paragraph said
selection keeps "the identifier" of every node on the path to a disclosed claim. Each now says what it keeps: the type,
and any identifier that is not a blank node identifier. The README lists the four cases in which a blank node
identifier is kept. The sample signs no blank node identifier and removes the subject's DID before signing its
holder-binding and pseudonym credentials, so its `CarriesNoLinkingId` checks are unaffected; the sample exits 0.

| Claim | Where | Evidence | Verdict |
| --- | --- | --- | --- |
| An identifier that is not a blank node identifier on the path to a disclosed claim, the credential's own included, stays visible to holder-bound presentations | README, holder binding | unit "non-blank identifiers are kept"; `SelectionKeepsEveryIdOnTheDisclosedPath…` (urn:uuid root, DID subject); the same selection serves `DeriveHolderBindingProof` | holds |
| The type, and any identifier that is not a blank node identifier, of every node on the path; a non-blank credential `id` is in every presentation, and a subject's when a subject claim is disclosed | README, PRD FR-12 pseudonyms | unit "types are kept" and "non-blank identifiers are kept"; `SelectionKeepsEveryIdOnTheDisclosedPath…` | holds |
| A blank node identifier is kept in four cases: its string occurs elsewhere in the reveal, a root without a type, inside a value selected whole, a pointer addresses it | README | `Reveal_KeepsABlankNodeIdentifierItNamesInMoreThanOnePlace`, the string and member-name unit cases; `Reveal_KeepsTheIdentifierOfARootWithoutATypeThatNamesItsGraph` and the typeless and empty-type root unit cases; "a value selected whole keeps its identifiers"; "a pointer to the identifier selects it" | holds |
| Disclosing `gpa` alone would disclose the subject's `id`, `did:example:abcdefgh` | sample README | the sample's credential; non-blank identifiers are kept | holds |
| A subject id in the signed credential, such as its DID, reaches every presentation that discloses a subject claim | sample comment, test comment | as above | holds |

## Review
