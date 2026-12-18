# Plan — bbs-2023: selection copies only non-blank node identifiers (VC Data Integrity 1.1 §4.7.14)

Branch `fix/bbs-selection-blank-node-ids`, worktree from `origin/main` at `749876e21d9b5f5e3e2ce8b646bb495da5f70fd4`
(2026-12-18, after PR #105). No GitHub issue: a milestone 2.2.0 item; for this run the PR review is the gate.
Independent of the open PRs #106, #107 and #108, none of which touches `JsonPointer.cs`.

## Owner's intent

bbs-2023 selection must not copy blank node identifiers into a reveal. VC Data Integrity 1.1 §4.7.14
(createInitialSelection) step 2 copies a node's `id` into the selection only when it is not a blank node identifier.

Done when:
1. A reveal derived through `DeriveProof`, `DeriveProofById` and `DeriveHolderBindingProof` no longer carries a blank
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
4. **Unchanged:** a value selected whole and the empty pointer keep their members, blank node identifiers included
   (§4.7.15); a pointer to the identifier itself selects it; `urn:bnid:` identifiers in the skolemized selection are
   kept.
5. **Verification is unchanged**: a reveal with or without these identifiers verifies.

## Out of scope

None.

## Checklist

- [ ] Tests first (unit over `JsonPointer.SelectJsonLd`, live over the three derive methods), failing on `749876e`
- [ ] Fix in `JsonPointer` (+ keyword roles from `ExpandedSkolemization`)
- [ ] Update `Bbs2023_CarriesAnAliasedIdentityAndKeepsTheTypeScope` (its `_:service` case asserted the old output)
- [ ] Revert proof and mutants
- [ ] Before/after RDF dataset comparison over the reproduction shapes; 2.1.0 and `749876e` reveals verify on the fix
- [ ] Digital Bazaar interop (`tasks/check-bbs-interop`) and a reveal JSON comparison with Digital Bazaar
- [ ] CHANGELOG, PRD FR-12, XML docs
- [ ] dataproofs-verify, adversarial review, claim audit
- [ ] PR, CI

## Verification

## Adversarial review

## Review
