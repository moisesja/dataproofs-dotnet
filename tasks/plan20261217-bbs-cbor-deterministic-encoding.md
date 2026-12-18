# Plan — bbs-2023: one CBOR encoding per proof value (RFC 8949 §4.2.1)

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
  homes; no change in this PR. PRD FR-19 states that those readers accept valid noncanonical encodings, as RFC 9052
  allows.

## Checklist

- [ ] Tests first: a test-side CBOR model that rewrites one item at a time; per header, form and component, the reader
      refuses; per entry point, every variant is refused with its existing result; positive controls; the serializer's
      output and the library's own proofs are deterministic.
- [ ] `ReadComponents` with re-encode and compare; the serializer's encoders shared with it.
- [ ] Revert proof and mutants (`test-proof`).
- [ ] PRD FR-12, CHANGELOG `[Unreleased]` `### Changed`.
- [ ] `dataproofs-verify` (with `ac-1` and `ac-12`), two adversarial passes, claim audit.
- [ ] PR, hosted CI.

## Verification

## Adversarial review

## Claim audit

## Review
