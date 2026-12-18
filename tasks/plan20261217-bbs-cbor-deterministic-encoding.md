# Plan — bbs-2023: deterministic CBOR, ordered indexes and exact label-map keys in proof values; COSE docs on message identity

Part 1 (below, to `## Checklist`): one CBOR encoding per proof value (RFC 8949 §4.2.1). Part 2 (`## Part 2`), added on
2026-12-17 at the owner's request: derived proofs must list their indexes in ascending order and their label map must
have exactly the reveal's blank-node labels as keys, as their writers build them; and the COSE docs say what identifies
a message.

Branch `fix/bbs-cbor-preferred-encoding`, worktree from PR #104's head `7109cb9` (issue #73, unmerged; it carries PR #103,
issue #100). Evidence checked against `origin/main` at `379ab61608d4f27a96151db4767dcfe9ab3cdcb4` (2026-12-17) for the
baseline headers and against `7109cb9` for the holder-binding headers, which only exist there. No GitHub issue: the owner
approved this on 2026-12-17 as a separate PR in milestone 2.2.0, and for this run the PR review is the gate.

## Owner's intent

"Make the bbs-2023 proof-value reader accept only one CBOR encoding per value." Every bbs-2023 proof value is parsed by
the shared reader (`src/DataProofsDotnet.Rdfc/Internal/Bbs2023ProofValue.cs`): base and derived, the baseline headers
`0xd95d02`/`03` and the holder-binding headers `0xd95d04`/`05` (#73). "That reader must refuse any encoding other than
CBOR's deterministic/preferred one: definite lengths only, no indefinite-length (chunked) byte strings or arrays,
shortest-form integers and lengths, no tags where the spec has none, and no trailing bytes."

Done when:
1. Each of those forms is refused for each component of each header, with a test.
2. A refused encoding is a malformed proof value with the result each entry point already gives one
   (`PROOF_VERIFICATION_ERROR`, `ProofGenerationException`, `false`), tested on every entry point.
3. The W3C vectors, #73's holder-binding base vector, the pinned Grotto fixture, the Digital Bazaar interop (`ac-1`) and
   the library's own proofs still pass.
4. The check is one point that a later header's parser (#74, headers `0x06`–`0x09`) goes through without extra work.

## Evidence

### Current behaviour

A scratch program (scratchpad `cbor/spike2`) takes the proof value of each fixture below, rewrites one item of its CBOR
payload at a time in another encoding of the same value, and asks `Bbs2023Cryptosuite.TryGetProofMetadata`, which runs
the full reader. The fixtures: the W3C baseline base (`0x02`) and derived (`0x03`) vectors at `379ab61`, the W3C
holder-binding base (`0x04`) and the Grotto holder-binding derived fixture (`0x05`) at `7109cb9`. Accepted / generated:

| Form | `0x02` | `0x03` | `0x04` | `0x05` |
| --- | --- | --- | --- | --- |
| argument in 1 byte where shorter is possible | 3/3 | 37/37 | 4/4 | 25/25 |
| argument in 2, 4 or 8 bytes where shorter is possible | 33/33 | 113/113 | 24/24 | 77/77 |
| indefinite-length byte or text string (one chunk, two chunks) | 18/18 | 4/4 | 12/12 | 4/4 |
| indefinite-length inner array or map | 1/1 | 2/3 | 1/1 | 2/3 |
| label-map keys out of order | – | 1/1 | – | 1/1 |
| indefinite-length components array | 0/1 | 0/1 | 0/1 | 0/1 |
| a tag on any item (55799; 64 on byte strings) | 0/15 | 0/40 | 0/12 | 0/28 |
| a repeated label-map key | – | 0/1 | – | 0/1 |
| trailing byte or item | 0/2 | 0/2 | 0/2 | 0/2 |
| an extra or repeated component | 0/6 | 0/6 | 0/6 | 0/7 |

So the reader accepts every non-preferred argument width (integers, and the lengths of byte strings, text strings,
arrays and the map, including the components array's own head), indefinite-length strings and inner arrays, and an
unsorted label map. What it refuses it refuses for other reasons: the typed reads throw on a tag; `RequireCompleteValue`
refuses trailing bytes; the component count refuses an extra or repeated component and an indefinite components array
(its count is null); `CborReader`'s default Strict mode refuses a repeated map key. An indefinite label map is refused
only because its loop reads no entries and `ReadEndMap` then throws.

### Specification text

**W3C Data Integrity BBS Cryptosuites v1.0, CRD 10 September 2026** (SHA-256 `b61fcd72…a441f5`, the pin in
`tests/fixtures/w3c/vc-di-bbs/PROVENANCE.md`):

- §3.2.1 step 6 and §3.2.3 step 3: "CBOR-encode components per [RFC8949] where CBOR tagging MUST NOT be used on any of
  the components. Append the produced encoded value to proofValue."
- §3.2.2 step 4: "Initialize components to an array that is the result of CBOR-decoding the bytes that follow the
  three-byte BBS base proof header." §3.2.4 step 4 says the same for the derived header, and: "If the result is not an
  array of five, six, seven, or eight elements, an error MUST be raised and SHOULD convey an error type of
  PROOF_VERIFICATION_ERROR."
- The specification says nothing more about the encoding: it neither requires nor forbids a deterministic one.

**RFC 8949** (retrieved 2026-12-17, SHA-256 `f1164a5b…8a214a`):

- §4.1: "Definite-length encoding is preferred whenever the length is known at the time the serialization of the item
  starts." "The preferred serialization always uses the shortest form of representing the argument (Section 3)."
- §4.2: "Some protocols may want encoders to only emit CBOR in a particular deterministic format; those protocols might
  also have the decoders check that their input is in that deterministic format. Those protocols are free to define
  what they mean by a "deterministic format" and what encoders and decoders are expected to do."
- §4.2.1, core deterministic encoding requirements: "Preferred serialization MUST be used. In particular, this means
  that arguments (see Section 3) for integers, lengths in major types 2 through 5, and tags MUST be as short as
  possible"; "Indefinite-length items MUST NOT appear."; "The keys in every map MUST be sorted in the bytewise
  lexicographic order of their deterministic encodings."
- §4.2.2: a format that gives a tag and its absence the same meaning should "require that it is absent, not allow
  either one".

**IRTF CFRG Blind BBS Signatures draft-05**: no CBOR (the word does not occur); its proofs are octet strings carried in
the `bbsProof` byte string.

So the rule rests on §4.2 rather than on the W3C text: this library defines its deterministic format as one encoding
per value, the one its own serializer writes, which is the §4.2.1 core deterministic encoding with no tags (the W3C text
forbids tags on the components).

### What the writers write

- This library: every release from v1.0.0 to v2.1.0 writes definite counts (`WriteStartArray(n)`, `WriteStartMap(n)`),
  `CborWriter`'s shortest-form integers and lengths, a `SortedDictionary` label map and no tags. Its own earlier output
  is therefore §4.2.1 deterministic and is not refused.
- The W3C vectors and the Grotto fixture: a scratch scan (`cbor/scripts/detcheck.py`) of every `u2V0…` value in the
  repository finds 14 of 16 deterministic, including every `0x02`–`0x05` value. The two others are the W3C
  `Pseudonym/` and `PseudonymHB/` base vectors (header `0x08`, not implemented here), which carry
  `signer_nym_entropy` under tag 2: a question for #74, below.
- Digital Bazaar `@digitalbazaar/bbs-2023-cryptosuite` 2.0.1 (pinned by `ac-1`) writes with `cborg` 4.5.8's `encode`,
  whose defaults are fixed-length items only (README: "encoding as indefinite length is intentionally not supported"),
  the smallest integer form, and `mapSorter`, which orders integer keys by value. `holder-binding.mjs` writes the
  `0xd95d05` value with the same `cborg.encode`.

### Toolchain: `System.Formats.Cbor` 11.0.1 conformance modes

Spike (scratchpad `cbor/spike`), each form read with the typed reads the parser uses and with `SkipValue`:

- `Strict` (the reader's mode today) accepts every non-preferred width and every indefinite-length item; it refuses a
  repeated map key.
- `Canonical` and `Ctap2Canonical` refuse every form above in the typed reads. But `SkipValue` under `Canonical` accepts
  tags, and `Ctap2Canonical` refuses every tag. The same-class sweep reports that `Canonical` orders keys by RFC 7049
  (length first), refusing `{24:0,-1:0}`, which §4.2.1 sorts correctly, and that neither mode checks the shortest
  floating-point form.

## Decisions

0. **Version: 2.2.0, a minor (strike if wrong).** No public member changes and no emitted byte changes. The accept-set
   narrows: the newly refused encodings are valid CBOR (RFC 8949 §4.1: "the present specification does not put the burden
   of enforcing this preference on either the encoder or decoder"), and the W3C text requires only that the components
   be CBOR-encoded per [RFC8949] without tags, so under RELEASING.md's accept-set rule this is a spec-valid narrowing, minor or major material and
   never a patch. The 2.1.0 worked example's test decides it: "a spec-valid narrowing earns a major only when a peer
   conforming to the spec the release pins could plausibly still be sending the refused input". Every writer we can
   check writes the deterministic form (the W3C vectors, Digital Bazaar 2.0.1 and Grotto through `cborg`, this library
   since v1.0.0), and none of the refused forms has a known use, so it is a minor. Tags and trailing bytes were already
   refused. The library's own earlier output is not refused (above). 2.2.0 is a minor already (#73 adds API);
   `DataProofsVersion` is unchanged and the CHANGELOG entry goes under `## [Unreleased]`.

1. **The rule: the payload must be exactly the bytes this library's serializer writes for the components read from
   it.** That is §4.2.1 with no tags: shortest-form integers and lengths, definite lengths only, label-map keys in
   ascending order, no tag, nothing after the components array.
   - Only the forms the request lists, without key order: lost. The label map's key order is another encoding of the same
     value, and §4.2.1 sorts map keys.
   - Keep accepting any RFC 8949 encoding: lost; it is the request.

2. **Mechanism: re-encode and compare.** After the layout's reader has read the components, the serializer's own encoder
   writes them again and the result must equal the payload byte for byte.
   - A stricter `CborReader` mode (`Ctap2Canonical`): lost. It refuses every form in the spike, but the accepted set would
     be the library's rule set rather than our writer's; its key order is CTAP2's and `Canonical`'s is RFC 7049's, which
     agree with §4.2.1 only for keys like ours; and it refuses every tag, while #74 must decide how to read the W3C
     pseudonym vectors' tag 2. A mode alone would also need its own proof per form, and the modes have known gaps.
   - A hand-written §4.2.1 validator run over the payload before the typed reads: lost. It is a second CBOR parser to
     bound and keep correct, and it still needs a tag decision for #74.
   - Re-encode and compare: chosen. The accepted set is by construction the serializer's output, which is what "one
     encoding per value" means; it refuses forms nobody listed; it relies on no conformance mode. Cost: one more CBOR
     write per parse, whose label map is rebuilt and sorted (n log n in its entries). Measured on a 1 MiB proof value
     whose label map fills it, `TryGetProofMetadata` takes 86 ms and allocates 46 MiB per call, against 42 ms and
     30.5 MiB at `7109cb9` (one run each, osx-arm64; the second adversarial pass's probe).

3. **One enforcement point: `Bbs2023ProofValue.ReadComponents`.** It is the only place a `CborReader` is made over a
   proof value's payload. It takes the layout's reader and the layout's encoder (the same encoder the serializer uses),
   reads, requires nothing after the array, and compares. `ReadBaseProof` and `ReadDerivedProof`, which every parse of
   every header goes through (`ParseBaseProof`, `ParseDerivedProof`, `TryParseBaseProof`, `TryParseDerivedProof`,
   `TryReadMetadata`), call it. A new header whose layout extends those readers and the serializer is covered with no
   further check; a new reader cannot call it without an encoder.

4. **Result: a malformed proof value, unchanged per entry point.** The refusal is a `FormatException` inside the reader,
   so each entry point reports it as it reports any malformed proof value today:
   - `VerifyProof`, `VerifyProofWithPresentationHeader` and both pipeline methods: `PROOF_VERIFICATION_ERROR`, "The
     proofValue is not a valid bbs-2023 derived proof.", no reason.
   - `VerifyBaseProof(Async)` and `VerifyHolderBindingBaseProof(Async)`: `PROOF_VERIFICATION_ERROR`, "The proofValue is
     not a valid bbs-2023 base proof.", no reason.
   - `DeriveProof`, `DeriveProofById` and `DeriveHolderBindingProof`: `ProofGenerationException`, "The base proofValue is
     not a valid bbs-2023 base proof.".
   - `TryGetProofMetadata`: `false`.

   The comparison runs after the layout's own checks (sizes, the holder-binding frame and `lengthBBSMessages`), so where
   both apply the existing message stands (lessons 2026-12-06).

5. **Scope: the CBOR payload after the three header bytes.** The multibase layer already has one spelling per payload:
   NetCid 1.7.0's decoder refuses padding, the standard alphabet, whitespace and non-zero trailing bits (spike). No
   change there.

## Out of scope / follow-ups

- **#74 (pseudonyms):** the W3C `Pseudonym/` and `PseudonymHB/` base vectors both use header `0x08` and carry
  `signer_nym_entropy` as a tag-2 bignum, although §3.2.1 step 6 forbids tags on the components. With this design #74's
  encoder decides: write that form, and the vector reads; refuse it, and the vector is refused as malformed. A format
  decision for #74's plan, no cost here.
- **Same-class sweep** (other CBOR readers: COSE_Sign1, CWT): reported to the milestone orchestrator with proposed
  homes. PRD FR-19 states that those readers accept valid noncanonical encodings, as RFC 9052 allows. The owner chose a
  documentation note, which Part 2 adds; no COSE behaviour changes.

## Part 2 — derived-proof components, and COSE message identity (owner, 2026-12-17)

Owner's decision, relayed by the milestone orchestrator: "Fix these findings in this PR and branch." Base for the
delta: `6a6a83e` (this PR's head when Part 1 was opened). Evidence re-checked on `6a6a83e` and on `origin/main` at
`281c76a` (PR #103 merged).

### Evidence

**Derived proofs.** A scratch probe (scratchpad `cbor/spike2`) changes one component of the W3C derived vector (`0x03`)
and of the Grotto holder-binding reveal (`0x05`), keeps CBOR's deterministic encoding, and calls `VerifyProof`. At both
SHAs (the Grotto reveal at `6a6a83e` only, where holder binding exists):

| Change | Result before this part |
| --- | --- |
| label map with an extra entry for a label the reveal does not use (new value, or a value already used) | not checked |
| `mandatoryIndexes` reversed, or the first two swapped | not checked |
| `mandatoryIndexes` with an index repeated | "mandatory indexes do not address the reveal document" |
| `selectiveIndexes` reversed or swapped | BBS check fails |
| `selectiveIndexes` with an index repeated | "not distinct non-negative positions" (`0x03`); malformed value (`0x05`) |
| label map missing a label of the reveal | "label map does not cover the reveal document" |
| label-map values swapped, presentation header changed | BBS check fails |

**The writers.** VC Data Integrity 1.1 (W3C Working Draft, 16 December 2026, SHA-256 `7c9b8f21…3d6762`), §4.4.3
CreateDisclosureData:
- steps 6–8: "Compute the mandatory indexes. Initialize relativeIndex to zero." … "For each absoluteIndex in the keys in
  groups.combined.matching … If groups.mandatory.matching has absoluteIndex as a key, then append relativeIndex to
  mandatoryIndexes. Increment relativeIndex."
- steps 9–11: the same for `selectiveIndexes` over `groups.mandatory.nonMatching`.
- §4.7.19 canonicalizeAndGroup builds `matching` and `nonMatching` "For each element (nq) and index (index) in nquads",
  so their keys come in ascending order, and both index lists are strictly ascending.
- steps 13–15: canonicalize the combined group's deskolemized N-Quads to get `canonicalIdMap` ("This map includes the
  canonical blank node identifiers that a verifier will produce when they canonicalize the reveal document"), then "For
  each key (inputLabel) and value (verifierLabel) in canonicalIdMap: Add an entry to verifierLabelMap". So the label map
  has one entry for each canonical blank-node label of the reveal, and no other.
- §4.4.4 CreateVerifyData uses the lists as sets ("If proofData.mandatoryIndexes includes index") and the label map as a
  lookup (§4.7.3), so the specification's verifier does not check either property; its writer always has both.

`@digitalbazaar/bbs-2023-cryptosuite` 2.0.1 (`lib/disclose.js`, steps 5, 6, 9 and 10 of its `createDisclosureData`) does
the same, with `@digitalbazaar/di-sd-primitives` 3.3.0's `canonicalizeAndGroup` filling `matching` in N-Quad order. This
library's derivation, from 2.0.0 on, builds both lists with ascending loops and the label map from `CanonicalIdMap` of
the combined selection. Run, not only read: Digital Bazaar 2.0.1 signed and derived over five documents (the W3C wind
document with its pointers, a mandatory-only reveal, every sail and board, 30 items with nested blank nodes, and two
sails with the same statements); every base proof and reveal verifies here after this part, through `VerifyBaseProof`,
`VerifyProof`, `VerifyProofWithPresentationHeader` and the pipeline, and .NET derives from each Digital Bazaar base.

**Base proofs.** §3.2.1 serializes the issuer's `mandatoryPointers` as given. Issuance here keeps the caller's order and
repeats (`["/issuer", "/issuer"]` is issued and stored as given), and Digital Bazaar's `sign.js` passes its
`mandatoryPointers` option through. A rule on order or repeats would refuse both writers' output, so there is none;
`TryGetProofMetadata`'s remarks already describe how the pointers relate to the signed statements.

**COSE.** Re-encoding only the parts of a library-signed COSE_Sign1, CWT or VC-COSE envelope that are outside the
Sig_structure (the tag heads, the outer array, the unprotected header map and the length or chunking of the byte strings)
gives a byte-different message that `CoseSign1.Verify`, `Cwt.Verify` and `VcCose.Verify` verify, with the same decoded
view (the same-class sweep's probe, re-run by me on this branch). RFC 9052 §9: "The restriction applies to the encoding
of the Sig_structure, the Enc_structure, and the MAC_structure." RFC 9052 §3: the unprotected bucket "Contains
parameters about the current layer that are not cryptographically protected." RFC 8392 §3.1.7: the `cti` claim "has the
same meaning and processing rules as the "jti" claim defined in Section 4.1.7 of [RFC7519], except that the value is a
byte string."

### Decisions

6. **Version: still 2.2.0, a minor.** The specification's verifier does not check index order or unused labels, so the
   refused values are spec-valid input: minor or major material, never a patch. By the 2.1.0 worked example's test, a
   major only when a conformant peer could plausibly still send them; the specification's algorithm, Digital Bazaar and
   this library (2.0.0 and later) never write them. The COSE change is documentation only. No public member changes.
7. **The rule: two properties the writers always give derived components.** Both index lists strictly ascending, and
   the label map's keys exactly the canonical blank-node labels of the reveal (no extra and no missing ones; missing ones
   were already refused).
8. **One shared point: `CreateVerifyData`.** Every derived proof of every feature goes through it, and #74's pseudonym
   reveals will too. The label rule needs the canonicalized reveal, so it can only live there, and the order rule sits
   beside it so the component rules are in one place. The new checks run after the existing ones, so a repeated index
   and a missing label keep their messages (lessons 2026-12-06).
   - In the reader (`ReadDerivedComponents`): lost for the order rule. It would split the rules across two points and
     replace the messages of the existing repeat checks. `TryGetProofMetadata` verifies nothing, and still reads such a
     value.
9. **Base proofs: no rule** (evidence above).
10. **COSE: documentation only**, in the XML docs of `CoseSign1.Verify`, `Cwt.Verify` and `VcCose.Verify`, the README
    (new section "COSE message identity") and PRD FR-19, citing RFC 9052 §4.4, §9 and §3 and RFC 8392 §3.1.7.

### Verification (Part 2)

Files: `src/DataProofsDotnet.Rdfc/DataIntegrity/Bbs2023Cryptosuite.cs` (`CreateVerifyData`, `IsAscending`); tests in
`Bbs2023DerivedComponentsTests.cs` (new), `TestSupport/DerivedComponentVariants.cs` (new) and one test in
`Bbs2023HolderBindingTests.cs`; XML docs in `CoseSign1.cs`, `Cwt.cs`, `VcCose.cs`; README, PRD FR-12 and FR-19, CHANGELOG.

**Tests.** `TheDerivedVerifiersRefuseIndexesOutOfOrderAndUnusedLabels` runs over four reveals (the W3C vector, one derived
here, an all-mandatory one and one with two entries in each list) and the holder-binding test over the Grotto reveal.
Each rewrites the label map with an unused label (a new value, and a value in use), reverses each index list and swaps
every adjacent pair, keeps the deterministic encoding, and asserts the message on `VerifyProof`,
`VerifyProofWithPresentationHeader` and both pipeline methods, and that `TryGetProofMetadata` still reads the value.
`TheEarlierChecksKeepTheirMessages` checks the cover, repeat and count checks alone and with indexes out of order and an
unused label added. `ARevealWithIndistinguishableBlankNodesVerifies` is the positive control for blank nodes the
canonicalization cannot tell apart.

**Revert proof** (the three new checks removed, the rest at the head): 5 of the 7 tests fail; the 2 that pass are the
guards. Before the fix, on `6a6a83e`'s source, the first three tests failed and the two guards passed.

**Mutants** (the new tests, or the 888 `Bbs2023` tests where noted):

| Mutant | Failing tests |
| --- | --- |
| no mandatory order check / no selective order check / no label check (each alone, 888 tests) | 3 each (all variant tests) |
| the label check refuses equal counts / "ascending" means descending (over-rejection, 888 tests) | 165 / 163 |
| order checked on the first pair only / last pair skipped | 4 each |
| mandatory order checked only when the selective list is not empty | 1 (the all-mandatory reveal) |
| order not checked for lists of two or fewer | 1 (the two-of-each reveal) |
| the new checks moved before the count check | 1 (`TheEarlierChecksKeepTheirMessages`) |
| "ascending" allows equal neighbours | 0: equivalent, since the earlier checks already refuse a repeated index |

**Masking check:** the three new refusal branches were instrumented and the whole Rdfc suite run (1,934 tests at
`0f38334`): they fired only in the new tests. The check code has not changed since, except a comment.

**Writers, run:** Digital Bazaar 2.0.1 signed and derived over five documents (scratchpad `cbor/js/db-derive.mjs`); every
base and reveal verifies here, and .NET derives from each Digital Bazaar base.

**Gate:** see the final run in the Review section.

### Adversarial review (Part 2)

Two passes by fresh sub-agents with the request, the diff, the specification text and the review checklist, not my
conclusions. Neither found a P1 or P2: no writer output was newly refused (library, Digital Bazaar 2.0.1 sign and derive
over dozens of shapes, released 2.0.0 and 2.1.0 reveals, the W3C and Grotto vectors), no exception path is new, no
existing test is masked, and the merge of #104's size preflight kept one base encoder. I re-ran each finding before acting
on it.

| # | Finding | Severity | Introduced? | Disposition |
| --- | --- | --- | --- | --- |
| P2-1.1 | The order variants (reversed, first two swapped) let a check of the first pair only, or one that skips the last pair, or one that skips the mandatory list when the selective list is empty, pass | P3 (tests) | yes | Fixed in `e81cbb0`: every adjacent swap, and an all-mandatory reveal |
| P2-1.2 | The COSE docs named the signature and the protected header bytes among the keys | P3 (wording) | yes | Fixed in `e81cbb0`: decoded signed values, not the token bytes, the signature or the unprotected header |
| P2-1.3 | "A decoded value" also covers unprotected header values | P3 (wording) | yes | Fixed in `e81cbb0` |
| P2-1.4 | The plan's title said "canonical components"; the rule fixes index order and the label set | P3 (wording) | yes | Fixed in `e81cbb0` |
| P2-2.1 | No test used a two-element index list | P3 (tests) | yes | Fixed in `b9ed6bf`: a two-of-each reveal |
| P2-2.2 | Moving the new checks just before the count check went unnoticed | P3 (tests) | yes | Fixed in `b9ed6bf`: each earlier check, with the new problems added |
| P2-2.3 | A code comment and two test names said "any other arrangement" | P3 (wording) | yes | Fixed in `b9ed6bf`: another order or another set of labels |
| P2-2.4 | The COSE reasons read as exhaustive | P3 (wording) | yes | Fixed in `b9ed6bf`: given as examples |
| P2-2.5 | The suggested cache key left out the verification key and the external AAD | P3 (wording) | yes | Fixed in `b9ed6bf` (checked: the same bytes verify with AAD X and not with Y, and not under another key) |
| P2-2.6 | `Cwt.Verify`'s result carries the registered claims only, so "the decoded signed content" had no complete source | P3 (docs) | yes | Fixed in `b9ed6bf`: the issuer and `cti`, and the XML says which claims the result holds |

Points outside this PR's scope from both passes went to the milestone orchestrator.

### Claim audit (Part 2)

| Claim | File | Kind | Evidence | Verdict |
| --- | --- | --- | --- | --- |
| Derived verification refuses indexes out of ascending order and an unused label, on four named entry points, baseline and holder-binding | CHANGELOG, PRD FR-12 | behaviour, N entry points | the two variant tests assert each message on each entry point | holds |
| §4.4.3 steps 6–11 and 13–15 build ascending lists and one label-map entry per reveal label | CHANGELOG, PRD, code comment, plan | citation | `di11.txt`, steps counted from the HTML list | holds |
| This library's derivation in 2.0.0 and later and Digital Bazaar 2.0.1 write those properties, so their reveals are not refused | CHANGELOG | interop, absolute | code at v2.0.0, v2.1.0 and head; the Rdfc suite; Digital Bazaar sign and derive over five documents, read here | holds for the tested shapes (scope as stated in the plan) |
| A repeated index and a missing label keep their messages | CHANGELOG, PRD | behaviour | `TheEarlierChecksKeepTheirMessages`, including with the new problems added | holds |
| `TryGetProofMetadata` still reads such a value | CHANGELOG, PRD | behaviour | asserted in the variant tests | holds |
| A COSE message's bytes are not unique to its content (RFC 9052 §9, §4.4, §3 quotes) | XML docs, README, PRD FR-19, CHANGELOG | behaviour, citation | the sweep's probe re-run by me on this branch; RFC text | holds |
| Not the signature, not the unprotected header | same | behaviour | RFC 9052 §3 (the unprotected bucket is "not cryptographically protected"); probes in the scratchpad (`cbor/ecdsa`, and the sweep probe's unprotected-map rows), re-run by me | holds |
| A cached result also depends on the verification key and the external AAD | XML docs, README, PRD | behaviour | my probe: AAD X true, AAD Y false, another key false | holds |
| `CwtVerificationResult.Claims` holds the registered claims only | `Cwt.Verify` XML | behaviour | `CwtClaims` has iss, sub, aud, exp, nbf, iat and cti only | holds |
| RFC 8392 §3.1.7 `cti` | XML docs, README, PRD, CHANGELOG | citation | `rfc8392.txt` line 325 | holds |

## Checklist

- [x] Tests first: a test-side CBOR model that rewrites one item at a time; per header, form and component, the reader
      refuses; per entry point, every variant is refused with its existing result; positive controls; the serializer's
      output and the library's own proofs are deterministic.
- [x] `ReadComponents` with re-encode and compare; the serializer's encoders shared with it.
- [x] Revert proof and mutants (`test-proof`).
- [x] PRD FR-12, CHANGELOG `[Unreleased]` `### Changed`.
- [x] `dataproofs-verify` (with `ac-1` and `ac-12`), two adversarial passes, claim audit.
- [x] PR, hosted CI (PR #105; 12 of 12 on `6a6a83e` and on `be5f648`).

## Verification

Files: `src/DataProofsDotnet.Rdfc/Internal/Bbs2023ProofValue.cs` (the encoders split out of the two serializers,
`ReadComponents`, the two readers routed through it); tests in `Bbs2023DeterministicEncodingTests.cs` (new),
`Bbs2023HolderBindingTests.cs` (three tests for the holder-binding entry points and proofs) and
`TestSupport/CborEncodingVariants.cs` (new: the test-side CBOR model and the variant generator).

**Tests.** 233 new test cases. `TheReaderRefusesEveryEncodingButTheDeterministicOne` has one case per header, form and
component (204 cases over the W3C `0x02`, `0x03` and `0x04` vectors and the Grotto `0x05` fixture); each case checks
every variant of its form on that component (for example each label-map key and value), that a variant marked as the
same value normalizes to the original, and that `TryParseBaseProof`/`TryParseDerivedProof` and `TryGetProofMetadata`
both refuse it with no header reason. Five entry-point tests run every variant of a header (79, 210, 62 and 151
variants) through each entry point and assert the existing result: `VerifyBaseProof(Async)`, `DeriveProof`,
`DeriveProofById` (over a base issued with a proof id), `VerifyProof`, `VerifyProofWithPresentationHeader`,
`DataIntegrityProofPipeline.Verify(Async)`, `VerifyHolderBindingBaseProof(Async)` and `DeriveHolderBindingProof`, each with
a positive control on the unchanged value. Boundary pairs: a label at `int.MaxValue` reads and one above does not; twelve
label-map keys read in integer order and not in decimal-string order; each empty string, array and map reads in its
definite form and not in its indefinite one. Guards: the serializer's output for every header at sizes 0 to 65536 is
deterministic by the test model and by `System.Formats.Cbor`'s `Ctap2Canonical` reader, and reads back; the proofs the
library issues and derives, baseline and holder-binding, are deterministic; every vendored proof value for headers
`0x02`–`0x05` (7) is deterministic, and all but the W3C draft-02 holder-binding reveal read.

**Revert proof** (`7109cb9`'s `Bbs2023ProofValue.cs` with the final tests): 139 fail, 94 pass. The 94 are exactly the
guards: the 78 reader cases for forms the base already refused (tags 55799 and 64, trailing byte or item, extra or
repeated component, repeated map key, an indefinite components array or non-empty label map), the nine serializer sizes,
the two label cases at `int.MaxValue`, the integer-order key case, the vendored-values test, the two library-proof tests
and the coverage test. Every entry-point test fails on the base at its first variant. The tree was restored and
`git diff --stat -- src` was empty afterwards.

**Mutants** (scratch worktree; the new tests, or the whole Rdfc suite where noted):

| Mutant | Failing tests |
| --- | --- |
| no comparison | 131 of 221 (as the revert proof at that point) |
| compare lengths only | 4: the two key-order cases and the two derived entry-point tests |
| no comparison for base proofs | 65 |
| no comparison for derived proofs | 66 |
| label map written in insertion order | 10: six serializer sizes, the two key-order cases, two derived entry-point tests |
| label map written in decimal-string order | 8 of 862 `Bbs2023` tests (serializer sizes, both integer-order cases, a label case) |
| no `RequireCompleteValue` | 0: the comparison also refuses trailing bytes (a second guard, kept) |
| neither `RequireCompleteValue` nor a full-length comparison | 13: every trailing-byte and trailing-item case and the five entry-point tests |
| comparison always refuses (over-rejection) | 529 of 1,903 Rdfc tests; 218 of 221 new tests |
| mandatory pointers written with an indefinite length (over-rejection) | 112 of 221 |

**Masking check** (lessons 2026-12-06): the refusal branch was instrumented to log its stack, and the whole Rdfc suite
(1,903 tests at `b0ccb87`) run: it fired only in the new tests. No existing test reaches the new refusal, so none now
refuses earlier for another reason. The source logic has not changed since.

**Peers.** Digital Bazaar 2.0.1's own serializer (`serializeBaseProofValue`, `serializeDisclosureProofValue`, run from the
`ac-1` lockfile's packages) wrote 14 values with integers, lengths and label-map keys across the 24 and 256 boundaries and
label maps inserted in descending order; all 14 are deterministic by an independent Python check and read on this branch
(`TryGetProofMetadata`). The vendored W3C and Grotto values are covered by the test above.

**Gate** (`dataproofs-verify`):

Run on `cf6c2de` (this branch with #104's head `85ffb5a` merged), osx-arm64, .NET SDK 10.0.405:

- Build `--no-incremental /warnaserror`: 0 warnings, 0 errors.
- Tests: 5,909 passed, 0 failed, 0 skipped (ApiSurface 9, DependencyInjection 11, Cose 228, Jose 2,156, Legacy 633,
  Rdfc 1,929, Core 943).
- ac-6 dependency hygiene, ac-7 API surface scan and ac-9 samples coverage (665 public members, 662 covered, 3
  allowlisted): exit 0. All 16 samples exit 0.
- ac-8: Core `KeyStoreSigning` 9 passed; Rdfc `Bbs2023KeyStoreTests` 147 passed, 0 skipped.
- ac-1 (a copy of `tasks/check-bbs-interop`, `npm ci --ignore-scripts`, run with `--repo` on this checkout): the four
  .NET disclosures verify in the pinned JavaScript stack and tampering is refused; the holder-binding check passes in both
  directions with Grotto.
- ac-12 (osx-arm64 instead of linux-x64): the four emits with their `jq` checks, the BLS resolver leg, the compare (29
  deterministic values identical), the four cross-verifies (35 checks each) and the IL scan with its self-test all pass.
- Whitespace: `git diff origin/main...HEAD --check` and `git diff --check` clean.

## Adversarial review

Two passes by fresh sub-agents with the request, the diff, the spec sections and the review checklist, not my conclusions;
each built probes through the public API on head and on `7109cb9` and mutated the source. Neither found a P1 or P2:
every alternate encoding they built (argument widths, indefinite and zero-chunk strings and containers, key order,
labels from 2^31 to 2^32−1, tags, trailing bytes, extra components, over 22,000 random byte and head changes between
them) is refused on head at every entry point, no exception escaped an entry point, nothing valid was newly refused
(library proofs up to 262 labels and 783 indexes, Digital Bazaar sign and derive, the vendored vectors), and the cost
stays bounded. I re-ran each finding below before acting on it.

| # | Finding | Severity | Introduced? | Disposition |
| --- | --- | --- | --- | --- |
| 1.1 | Label-map key order was tested only with keys whose integer and decimal-string orders agree; a writer in string order survived all but one test | P3 (test gap) | yes | Fixed in `8bc7bd9`: keys 2, 9, 10 in the serializer test; twelve labels read in integer order only (8 tests now fail under that mutant) |
| 1.2 | PRD FR-12, the `ReadComponents` comment and Decision 0 quoted the W3C step without its tag clause ("asks only to") | P3 (wording) | yes | Fixed in `8bc7bd9`: the full sentence, with step numbers |
| 1.3 | The CHANGELOG could be read as saying every W3C vector for these headers is read; the draft-02 holder-binding reveal is refused for its missing frame | P3 (wording) | yes | Fixed in `8bc7bd9`: "are in this encoding", and a test over every vendored value |
| 2.1 | The CHANGELOG and PRD lists of newly refused forms omitted the indefinite-length map; an empty one was accepted before | P3 (wording, test gap) | yes | Fixed in `4a1ff8e`: named; each empty component tested in both forms |
| 2.2 | The serializer test's comment claimed every width boundary, but its 65535, 65536 and `int.MaxValue` entries were never written | P3 (test wording) | yes | Fixed in `4a1ff8e`: sizes 65535 and 65536; no value within 1 MiB needs an 8-byte argument |
| 2.3 | Decision 2 called the cost linear; the label map is rebuilt and sorted | P3 (plan wording) | yes | Fixed in `4a1ff8e`, with the measurement (re-run by me: 86 ms and 46 MiB against 42 ms and 30.5 MiB) |

Each pass also raised one point about component values rather than their encoding, which is outside this change; it went
to the milestone orchestrator.

## Claim audit

| Claim | File | Kind | Evidence | Verdict |
| --- | --- | --- | --- | --- |
| Proof values "must use CBOR's deterministic encoding (RFC 8949 §4.2.1), the encoding this library writes" | CHANGELOG, PRD | behaviour | serializer test (two independent checks), library-proof tests, reader theory | holds |
| Every reader of headers `0xd95d02`–`05` refuses longer arguments, indefinite strings, arrays and maps, unsorted keys | CHANGELOG, PRD, `ReadComponents` comment | behaviour, absolute | reader theory per header, form and component; empty-component theory; revert proof | holds |
| A label above 2,147,483,647 is refused | CHANGELOG, PRD | behaviour | boundary pair; the variant runs through every entry point | holds |
| Tags, an indefinite components array and trailing bytes "were refused before" | CHANGELOG | history | revert proof: those cases pass at `7109cb9` | holds (narrowed from "tag and trailing bytes" plus the array) |
| The result per entry point (`PROOF_VERIFICATION_ERROR` with the existing message, `ProofGenerationException`, `false`) for the eleven named entry points | CHANGELOG, plan Decision 4 | behaviour, N entry points | one assertion per entry point per variant in the five entry-point tests | holds |
| "Proof values written by every release of this library are in this encoding" | CHANGELOG | absolute | the serializer's write calls are identical at every tag v1.0.0–v2.1.0 (definite counts, `SortedDictionary` label map, no tags); the current writer's output is checked | holds |
| The W3C vectors for these headers are in this encoding | CHANGELOG | behaviour | the vendored-values test (7 values) | holds (narrowed in `8bc7bd9`) |
| Digital Bazaar 2.0.1's proof values are in this encoding | CHANGELOG, plan | interop | its serializer run on boundary values (14 values, read here); `cborg` 4.5.8 source (fixed lengths, minimal integers, `mapSorter`) | holds; the hosted `ac-1` job checks the other direction |
| W3C §3.2.1 step 6, §3.2.3 step 3, §3.2.2 step 4, §3.2.4 step 4 quotes; nothing about a deterministic encoding | PRD, plan, comment | citation | `crd.txt` lines 192, 206, 229, 241; grep for deterministic/canonical finds only RDF canonicalization | holds |
| RFC 8949 §4.1, §4.2, §4.2.1, §4.2.2 quotes | plan, PRD | citation | `rfc8949.txt` lines 1324–1460 | holds |
| `ReadComponents` is "the one place" a proof value's CBOR is read; every parse goes through it | comment, class remarks, Decision 3 | absolute | the only `new CborReader` in `DataProofsDotnet.Rdfc`; `HasBaseHeader`, `BaseHeaderFeature` and `IncompatibleHeaderReason` read the three header bytes only | holds |
| NetCid 1.7.0 refuses padding, the standard alphabet, whitespace and non-zero trailing bits | Decision 5 | dependency behaviour | spike, and both adversarial passes | holds |
| Mode behaviour of `System.Formats.Cbor` 11.0.1 | plan, toolchain | dependency behaviour | my spike for the typed reads and `SkipValue`; key order and floats attributed to the same-class sweep | narrowed (attributed) |
| Cost: 86 ms and 46 MiB against 42 ms and 30.5 MiB | Decision 2 | measurement | the second pass's probe, re-run by me on both builds (one run each) | holds, qualified |

## Review

### PR #105 review, round 1 (review 6411155109 on `be5f648`, 2026-12-18T13:23:29Z)

One thorough review; no inline comments. Verdict: hold merge until the COSE cache guidance is corrected; no blocker in
the bbs-2023 implementation.

- **[P2] The COSE guidance put deduplication and reusing a verification result under one key.** The README and the XML
  docs of `CoseSign1.Verify`, `Cwt.Verify` and `VcCose.Verify` suggested keying both on decoded signed values plus the
  key and the external AAD.
  - **Reproduced on `be5f648`** through the public APIs, with the RFC 8392 A.3 signed CWT and the A.2.3 key (scratchpad
    `cbor/r1`). With the last signature byte changed, the protected bytes and the payload are identical, and
    `Cwt.Verify` and `CoseSign1.Verify` return `InvalidSignature`. The unchanged token verifies at `exp − 1` and returns
    `Expired` at `exp` and at `exp + 30 s` with no skew. With 60 s of skew it verifies. A result keyed on decoded values
    could therefore be reused for a different verdict.
  - **Fix** (docs only, no code change): two separate statements in the three XML docs, the README, PRD FR-19 and the
    CHANGELOG.
    - Deduplication: after a message has verified, identify it by its decoded signed values (for a CWT, the issuer and
      `cti`), not by its bytes.
    - Reusing a result: a result applies only to exactly the same verification inputs (the encoded message, signature
      included; the key type and key; for `CoseSign1.Verify`, the external AAD and detached payload), and a CWT's `exp`
      and `nbf`, with the clock skew, are checked again against the current time on each use; otherwise verify again.
  - **Evidence for the new sentences** (probes, run by me): a changed signature byte, another key, another external AAD
    and another detached payload each change the result of the same message; `exp` and the skew change it over time.
- **[P3] "Not refused" in Part 1 of the PR body** read as if every W3C vector were read. The draft-02 holder-binding
  reveal is in the deterministic encoding but stays refused for its missing draft-05 frame, which predates this PR.
  Reworded in the PR body: "no new refusals by the encoding check".
- **Also changed:** PRD FR-12's "any other arrangement" narrowed to "another order or another set of labels", as planned
  after the second Part 2 pass.

Gate for this round (docs and PR text only): build `--no-incremental /warnaserror` 0 warnings; ac-7 and ac-9 pass; Cose
tests 228 passed; whitespace clean; claim audit over every changed sentence (above). No adversarial pass: no code
changed.

**Added in this round at the owner's request (approved 2026-12-18): a `bbs-2023` note on presentation identity**, in the
XML docs of `VerifyProof` and `VerifyProofWithPresentationHeader`, the README ("Identify a BBS presentation"), PRD FR-12
and the CHANGELOG. Evidence, on `9af2624` through the public API (scratchpad `cbor/auto`):
- two derivations with the same pointers and header give different proof values, and both verify;
- the reveal with its members and arrays in reverse order, the proof unchanged, verifies (verification canonicalizes it);
- the pipeline with another expected presentation header refuses with reason `PRESENTATION_HEADER_MISMATCH`;
- a proof with `expires` verifies before it and is refused after it with reason `PROOF_EXPIRED` (the pipeline checks
  expiry at the verification time; the direct `VerifyProof` does not read the time).

Gate for the addition: build `--no-incremental /warnaserror` 0 warnings; ac-7 and ac-9 pass; whitespace clean; claim
audit over each new sentence (above).

Not folded in (owner's call): none.

### PR #105 review, round 2 (review 6411765191 on `7604e71`, 2026-12-18T13:59:40Z)

Verdict: ready to merge with two nonblocking documentation comments. **#105 merged at `7604e71` (merge commit
`749876e`, 2026-12-18T14:04:57Z) before these fixes; at the owner's request they moved to a follow-up PR from `main`,
branch `docs/verification-result-reuse`.** Docs only; no code change.

- **[P3] Scope bbs-2023 result reuse to the verifier configuration.** Reproduced on `7604e71` (scratchpad `cbor/r2`): the
  W3C reveal with the same proof, key and expected header verifies at a message limit of 14 and is refused at 13, through
  `VerifyProof`, `VerifyProofWithPresentationHeader` and the pipeline. Fix: the XML docs, the README and PRD FR-12 now
  require an unchanged verifier configuration: the same suite, including its proof-message limit and its canonicalizer
  and document loader, and, through the pipeline, the same registered suites.
- **[P3] Make the CWT identifier conditional.** Reproduced on `7604e71`: two tokens with the same issuer and key,
  different subjects and no `cti` both verify with the same issuer and a null `cti`. Fix: the issuer and `cti` serve as an
  identifier only when the token carries both and its profile makes `cti` unique for the issuer (RFC 8392 §3.1: "None of
  the claims defined below are intended to be mandatory to use or implement"); otherwise another signed identifier the
  profile defines, or no deduplication. In the `Cwt.Verify` XML docs, the README, PRD FR-19 and the CHANGELOG.
- **Same-gap sweep.**
  - (a) Other configuration that changes a result:
    - `Cwt.Verify`: the clock skew (`CwtValidationOptions` has only the time and the skew; there are no expected-issuer
      or audience options), now named;
    - bbs-2023: the suite's document loader (the holder-binding reveal verifies with its vocabulary loader and fails
      with the default one) and the pipeline's registered suites (without `bbs-2023` registered, the W3C reveal fails
      with `UNSUPPORTED_PROOF_SUITE`), now named;
    - `CoseSign1.Verify` and `VcCose.Verify`: no configuration beyond their arguments.
  - (b) Identifiers:
    - `iss` and `cti` are optional (fixed above);
    - decoded content alone does not tell two signers of the same content apart, so every deduplication statement now
      includes the verification key;
    - the bbs-2023 presentation header is required by the guidance itself.
- **Added at the owner's request: a JOSE documentation correction.** The README and PRD FR-2 sentence on public entry
  points that take a private key as a value omitted the JWK paths. From the `PublicAPI` files and the source, the set is:
  - the raw-key overloads of `Bbs2023Cryptosuite.CreateBaseProofAsync` and `CreateHolderBindingBaseProofAsync`;
  - `RawEcdhKey`, and `IJoseCryptoProvider.DeriveSharedSecret` with its `JoseCryptoProvider` implementation;
  - `JweBuilder.BuildEcdh1PuA256Kw` and `JweParser.ParseCompact` (a JWK with `d`), and `JweParser.Parse` (an
    `IJweRecipientKeyResolver` returning private ECDH JWKs);
  - `JwkConversion.ToPrivateJwk`.

  JWS, SD-JWT, COSE and the Data Integrity suites take an `ISigner`; JWE ECDH with a store-held key takes an `IEcdhKey`.
  Corrected in place with a dated note; CHANGELOG under `### Fixed`.

Gate: build `--no-incremental /warnaserror` 0 warnings; ac-7 and ac-9 pass; Cose tests pass; whitespace clean; claim audit
over every changed sentence (the probes above and the `PublicAPI` listing).

**Merge of `origin/main` at `77da290` (PR #106 merged), 2026-12-18.** #106 edited the same README paragraph and PRD FR-2
and FR-12 lines. The conflicts are resolved keeping both sides, and a word-diff of each resolved line against both
parents shows only intended replacements.
- #106's pseudonym issuance methods (`CreatePseudonymBaseProofAsync`, `CreateHolderBindingPseudonymBaseProofAsync`) join
  the raw-key entry points, now four; they take `bbsPrivateKey` bytes in their raw-key overloads. #106's other new members
  take NetCrypto handles, a pseudonym context and issuer entropy, not private keys.
- The same scoping applied to #106's new text:
  - the expected pseudonym context is among the result-reuse inputs (README, FR-12);
  - `VerifyProofWithPseudonymContext` already defers to `VerifyProof` for reuse, so it inherits the configuration clause;
  - the presenter key is the issuer's verification key with the pair (`PseudonymContext`, `Pseudonym`), in the XML docs
    and the README. It identifies the presenter, not a presentation, consistent with the presentation-identity text.

Gate after the merge: build `/warnaserror` 0 warnings; ac-7 and ac-9 (678 members, 675 covered); Rdfc tests 2,341 and
Cose 228 passed; whitespace clean.

### PR #107 review, round 1 (review 6413658711 on `60886c4`, 2026-12-18T16:02:00Z)

Verdict: ready to merge with three nonblocking documentation corrections; fixed here before merge, per the owner's
precedent. Each was reproduced on `60886c4` through the public APIs (scratchpad `cbor/r107`). Docs only.

- **[P3] External AAD in COSE_Sign1 deduplication.**
  - Reproduced: one Ed25519 key, the same payload and protected bytes, external AAD `order-A` and `order-B`; each message
    verifies only with its own AAD.
  - Fix: the deduplication identity for `CoseSign1.Verify` now includes the external AAD it was verified with (or
    deduplication stays within one external AAD), and names the payload as carried or detached. In the XML docs, the
    README, FR-19 and the CHANGELOG.
- **[P3] Raw-key verification versus resolver authorization.**
  - Reproduced: the W3C reveal through `VerifyAsync` verifies with `assertionMethod` among the resolved relationships and
    gives `INVALID_VERIFICATION_METHOD` without it; raw-key `Verify` verifies in both cases.
  - Fix: the bbs-2023 reuse sentences (README, FR-12, CHANGELOG) now say raw-key verification depends on the key passed,
    and a result through a verification-method resolver applies only while the resolver's current answer is unchanged.
  - Not applied to COSE and CWT, which take raw keys only. The suite's direct methods' XML docs already list only raw-key
    inputs.
- **[P3] The private-key inventory claimed exhaustiveness.**
  - Reproduced: `JwkConversion.ToJsonWebKey(JwkConversion.ToPrivateJwk(pair))` keeps `D` for Ed25519 and P-256; a public
    JWK gives none.
  - Mechanical check: a reflection scan over the six assemblies flags every public method, constructor and property whose
    parameters can carry private material (a `KeyPair`, `Jwk`, `JsonWebKey` or `IEcdhKey`, also as a generic argument or
    through a delegate or interface that returns one, or byte parameters named `*private*`, `*secret*` or `d`). It
    found 33.
    - 11 require an asymmetric private key; these are the members listed.
    - 3 take an `IEcdhKey` handle.
    - The rest take public or symmetric JWKs, or accept a JWK without needing its private part. `SdJwtIssuerOptions`'s
      `cnf` copies public members only.
  - Fix: the README, FR-2 and the CHANGELOG now name the members whose operation *requires* an asymmetric private key,
    and add that a JWK passed to other members can carry `d`, which `JwkConversion.ToJsonWebKey` copies into its result.

Gate: build `--no-incremental /warnaserror` 0 warnings; ac-7 and ac-9 pass; Cose 228 and Rdfc 2,341 tests pass;
whitespace clean; claim audit over every touched sentence.
