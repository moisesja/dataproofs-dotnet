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

### PR #109 review, round 1 (review 6416200686 on `ea7f82a`, 2026-12-18T18:43:28Z)

One thorough review, no PR or inline comments.

**[P2] The compact selector must preserve existing base proofs.** With a caller's canonicalizer the compact path treated
both `@id` and `id` as node identifiers by name. A scoped context can make `id` an ordinary property beside `@id`
(`"detail": {"@id": "urn:x", "id": "_:s"}` with `detail`'s context `{"id": "urn:literal"}`). The literal `"_:s"` was then
left out of every selection through `detail`:
- of the mandatory group, so base proofs issued at `5119a51` failed `VerifyBaseProof` and `DeriveProof` (BBS header
  mismatch), and the deterministic base proof changed;
- of the reveal, which lost `<urn:x> <urn:literal> "_:s" .`

*Reproduction.* I issued base proofs at `5119a51` (and with the 2.1.0 packages) over 24 selection cases across 18
distinct documents, each run with both canonicalizers, using the new generator `tasks/generate-bbs-selection-fixtures`, and pinned them in
`tests/fixtures/generated/bbs-2023-selection/`. On the reviewed code (the Rdfc sources at this branch equal
`ea7f82a`'s), `Bbs2023SelectionCompatibilityTests` failed 7 cases, all on the caller's path and in the reviewer's
class:
- issuance bytes differ;
- `VerifyBaseProof` of the `5119a51` base is false;
- the reveal loses the literal statement;
- 2.1.0 bases give verdicts other than `5119a51`'s.

Two new unit cases failed too. The built-in path held.

*Cause and fix.* The compact skolemizer (`JsonLdSkolemizer`) names a node by `@id` when it has one and by `id`
otherwise. Selection now leaves out only that member (`JsonPointer.NamesTheNode`), so an `id` beside `@id` is handled
as before and kept. On the built-in path an alias of `@id` cannot stand beside `@id` (JSON-LD refuses colliding
keywords), so one rule serves both paths. An `id` without `@id` that is an ordinary property, with a `_:` value, is
refused at issuance by both `5119a51` and the fix with a caller's canonicalizer: the compact skolemizer would rewrite
the literal, and the dataset check refuses that. A fixture case pins it.

*The class, swept:*
- types are never left out;
- the root rule's type check requires a string or non-empty array, as before;
- aliases are copied only on the built-in path, whose roles the processor resolves;
- a root whose `type` aliases `@graph` is refused at issuance on both builds, because the proof configuration shares
  the document's context (fixture case);
- the group checks at issuance and base verification are covered by the byte-identical issuance and the base
  verification of every pinned base.

*Tests and proof.*
- `Bbs2023SelectionCompatibilityTests` covers 48 `5119a51` entries (byte-identical issuance or the same refusal; base
  verification; derivation; reveal N-Quads equal) and 48 2.1.0 entries (the same verdicts and reveal N-Quads as
  `5119a51`).
- Also two compact-path unit cases, and a test that the reveal from a `5119a51` base keeps the scoped `id` and leaves
  out the blank `@id` and a blank `id` elsewhere.
- All three fixture files regenerate byte for byte from the final generator source.
- Mutants: 22 of 22 killed, including stripping by name only, `@id` precedence reversed, `@id` only, no `@id` clause,
  and the earlier 17 plus the empty-type rule.

*Docs.*
- CHANGELOG and FR-12 say which member names a node on each path.
- The compatibility sentence is now scoped to what the tests pin: `CreateBaseProofAsync` base proofs over 24 selection cases
  across 18 distinct documents, each run with two canonicalizers, against `5119a51` and 2.1.0, and for the other derive methods a comparison with the reveal derived before this
  change. All five derivations at `5119a51` produce the tests' earlier reveals (25 of 25, checked with `5119a51`'s
  selection code).

*Merged in:* `origin/main` at `e9840a1` (PR #108), without conflicts.

*Adversarial pass 1 on `7fdd2e6`* (a fresh agent, briefed on the regression class): about 3,600 generated documents
× both paths at `5119a51` and the head, plus 300 with 2.1.0 bases and 150 × 3 features for holder binding and
pseudonyms.

| # | Finding | Severity | Introduced? | Disposition |
| --- | --- | --- | --- | --- |
| 1 | The README's four cases omit that a caller's canonicalizer keeps an `id` beside `@id` | P3 | – | Not changed: that `id` is not a blank node identifier, and the README sentence is about identifiers |
| 2 | "otherwise it is its `id`" was overbroad for the built-in path | P3 | yes | Reworded in the CHANGELOG and FR-12 |
| 3 | The compatibility pin covered `CreateBaseProofAsync` only, the claim named every derive method | P3 | yes | Claim narrowed to what each test pins |
| 4 | Pre-existing (5119a51 and 2.1.0): with a caller's canonicalizer, a root without identifier or type that holds a property and `@graph` can derive a reveal that does not verify; the built-in path refuses | P3 | no | Follow-up proposed (the compact path has no per-selection dataset check) |

No regression-class difference in any run; no forgery or verification bypass.

*Adversarial pass 2 on `039a854`* (the same agent): holder-binding, pseudonym and holder-binding-pseudonym base proofs
issued at `5119a51`, with the holder state persisted through NetCrypto custody and reopened in a new process at
`5119a51` and at the head. That run covered 702 entries: 117 documents × both paths × 3 features, including the
fixtures' 24 selection cases (18 distinct documents). It reports no difference in base verification, derivation, reveal verification, reveal N-Quads or
pseudonym, and a changed reveal JSON in 72 entries per feature.

| # | Finding | Severity | Introduced? | Disposition |
| --- | --- | --- | --- | --- |
| A | The "other derive methods" comparison runs with the built-in canonicalizer over five documents only | P3 | yes | Sentence narrowed (CHANGELOG, FR-12) |
| B | "where 2.1.0 copied it" also names methods 2.1.0 does not have | P3 | yes | "where 2.1.0, and these methods before this change, copied it" |
| C | The README's four cases (pass 1's finding 1) | P3 | – | Not changed, as in pass 1 |
| D | Pass 1's finding 4 also holds for the holder-binding and pseudonym derive methods, the same on both builds | P3 | no | The same follow-up |

*Claim audit, round 1:*

| Claim | Where | Kind | Evidence | Verdict |
| --- | --- | --- | --- | --- |
| A node's identifier is its `@id` when it has one; otherwise its `id` with a caller's canonicalizer, the member resolved as `@id` with the built-in one | CHANGELOG, FR-12 | behaviour per path | `JsonLdSkolemizer.cs` line 62 (`@id` before `id`); the compact unit cases; `ExpandedLayout_*`; mutants P1–P4 | holds (narrowed after pass 1) |
| With a caller's canonicalizer an `id` beside `@id` is not an identifier and selection handles it as before | CHANGELOG, FR-12, code comment | behaviour | the compatibility tests (same reveal N-Quads as `5119a51`); `ARevealFromABaseIssuedAt5119a51KeepsAScopedIdAndLeavesOutTheBlankIdentifiers` | holds |
| For `CreateBaseProofAsync` base proofs over 24 selection cases across 18 distinct documents, each run with two canonicalizers: issuance byte-identical, earlier bases verify and derive as before, reveals have the same N-Quads, against `5119a51` and 2.1.0 | CHANGELOG, FR-12 | scope | `Bbs2023SelectionCompatibilityTests` (96 cases) | holds |
| For the other derive methods the tests compare, with the built-in canonicalizer and over five documents, each reveal's N-Quads with the reveal derived before this change | CHANGELOG, FR-12 | scope | `Reveal_LeavesOutBlankNodeIdentifiersOnPathNodes` (5 shapes × 5 derivations, built-in canonicalizer); at `5119a51`'s selection code all 25 reveals equal the tests' earlier strings | holds (narrowed after pass 2) |
| 2.1.0's built-in canonicalizer took the compact selection path; issue #38's expanded path is unreleased | fixture PROVENANCE | fact | `ExpandedSkolemization.cs` is absent at `v2.1.0`, added in `fb5c918`, which no tag contains; the #38 entries are under `[Unreleased]` | holds |
| The three fixture files regenerate byte for byte; their SHA-256 values | fixture PROVENANCE | fact | regenerated at `5119a51` and with the 2.1.0 packages (my run; the adversary's too) | holds |

**Not folded in (owner's call):** finding 4 above; three 2.1.0 base proofs issued with the built-in
canonicalizer (a scoped `id` or `type` beside `@id` on a mandatory path) that `5119a51` already does not verify, since
issue #38 (PROVENANCE.md of the fixtures).

### PR #109 review, round 2 (review 6417927663 on `299744e`, 2026-12-18T20:53:11Z)

A ready verdict. The review confirms the round-1 P2 is fixed: the reviewer replayed the three failing base proofs,
regenerated the fixtures byte for byte and verified 38 reveals from 2.1.0 with both canonicalizers. No other review,
PR comment or inline comment.

**[P3] The fixture count.** "24 documents" described 24 selection cases. Counting the fixture files:
- 48 entries each in `bases-5119a51.json` and `bases-2.1.0.json`;
- 18 distinct `document` values;
- 24 distinct `document` + `mandatory` + `selective` combinations;
- two canonicalizers.

The CHANGELOG, the fixtures' PROVENANCE.md and this plan now say "24 selection cases across 18 distinct documents,
each run with two canonicalizers", and the PR body says the same. The PRD and the tests carry no count. The SHA-256
values in PROVENANCE.md cover the three JSON files, which did not change (rehashed), not PROVENANCE.md itself.

**Not folded in:** nothing new.
