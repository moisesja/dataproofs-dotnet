# PROVENANCE — tests/fixtures/w3c/vc-di-bbs/

Test fixtures for the `bbs-2023` Data Integrity cryptosuite (PRD FR-12, AC-1).

## Sources

### 1. Specification: W3C Data Integrity BBS Cryptosuites v1.0

- **Document:** Data Integrity BBS Cryptosuites v1.0, Candidate Recommendation Draft,
  [10 September 2026](https://www.w3.org/TR/2026/CRD-vc-di-bbs-20260910/).
- **SHA-256 of retrieved HTML:** `b61fcd72506d689095ddbf001d338c81e137724584373e00dae65a3a30a441f5`.
- **Prior pin:** [7 April 2026 CRD](https://www.w3.org/TR/2026/CRD-vc-di-bbs-20260407/),
  retrieved 2026-06-11. SHA-256 of retrieved HTML
  `707961d845e947a4ffab06db51d3f5163e562c4e6f92603c0c0ec95e5e2486be`.

### 2. Repository: w3c/vc-di-bbs

- **Original fixture source:** [April commit `d1036535`](https://github.com/w3c/vc-di-bbs/tree/d1036535bc9da24919548831db3ddd487dfce83f).
- **September comparison:** [commit `49531085`](https://github.com/w3c/vc-di-bbs/tree/495310858ad0b54c4b6cb1423c59a90a22091459)
  of 2026-09-10. The [comparison to April](https://github.com/w3c/vc-di-bbs/compare/d1036535bc9da24919548831db3ddd487dfce83f...495310858ad0b54c4b6cb1423c59a90a22091459)
  lists changes to `index.html` and `.gitattributes`. Every file in `TestVectors/` is identical
  across the two Git snapshots.

## Contents

### `TestVectors/` — verbatim copy of the repository's `TestVectors/` tree

**No local transformation applied** — byte-identical copy (verified with
`diff -r` against the clone). These files are the *source* of the worked
test-vector examples embedded in the spec: the spec's `index.html` includes
them via ReSpec `data-include`, so they are already the clean machine-readable
form of the spec-embedded examples. Cross-checks performed on 2026-06-11
against the April CRD HTML confirmed exact content matches for:

- base `proofValue` (`addSignedSDBase.json`),
- derived `proofValue` (`derivedRevealDocument.json`),
- `proofHash` (`addHashData.json`).

Role map for the core `bbs-2023` worked vectors (directory root = core suite;
spec §A.1–A.2):

| Role | File(s) |
| --- | --- |
| Unsigned input document | `windDoc.json` |
| Key material (BLS12-381 G2 public/private key, hex) + HMAC key | `BBSKeyMaterial.json` (`publicKeyHex`, `privateKeyHex`, `hmacKeyString`) |
| Derive-time material (presentation header, pseudo-random seed) | `BBSDeriveMaterial.json` |
| Mandatory pointers | `windMandatory.json` |
| Selective pointers | `windSelective.json` |
| Pointer → value resolution | `addPointerValues.json` |
| Base proof components: canonical doc | `addBaseDocCanon.json` |
| Base proof components: HMAC-relabeled canonical doc | `addBaseDocHMACCanon.json` |
| Base proof components: transformed doc (group partition) | `addBaseTransform.json` |
| Base proof components: proof config + canonical form | `addProofConfig.json`, `addProofConfigCanon.txt` |
| Base proof components: hash data (`proofHash`, `mandatoryHash`) | `addHashData.json` |
| Base proof components: raw BBS signature + inputs | `addRawBaseSignatureInfo.json` |
| **Expected base proof (CBOR `proofValue`, tag `0xd95d02`, multibase prefix `u2V0C`)** | `addSignedSDBase.json` |
| Derived proof intermediates (indexes, disclosure/group data, recovered base) | `derivedAdjIndexes.json`, `derivedGroupIndexes.json`, `derivedDisclosureData.json`, `derivedRecoveredBaseData.json` |
| Derived (reveal) document, unsigned | `derivedUnsignedReveal.json` |
| **Expected derived proof (CBOR `proofValue`, tag `0xd95d03`, multibase prefix `u2V0D`)** | `derivedRevealDocument.json` |
| Verifier-side parsed `proofValue` + N-Quads | `verifyDerivedProofValue.json` *(in feature subdirs)*, `verifyNQuads.json` *(in feature subdirs)* |
| Pre-signed credential examples (mandatory-only / selective) | `prCredUnsigned.json`, `prCredMandatory.json`, `prCredSelective.json` |

Optional-feature vector sets (same file naming scheme per directory; spec
§4 optional features and their test-vector appendices):

- `FeatureInputs/` — shared inputs for the feature vectors (license document,
  pointers, `holderSecret`, `proverNym`, `signerNymEntropy`, `verifierInfo`).
- `HolderBinding/` — holder-binding (commitment) vectors; CBOR `proofValue`
  headers `u2V0E` (base, tag `0xd95d04`) / `u2V0F` (derived, tag `0xd95d05`).
- `Pseudonym/` — pseudonym vectors; headers `u2V0I` (base, tag `0xd95d08`) /
  `u2V0J` (derived, tag `0xd95d09`).
- `PseudonymHB/` — pseudonym + holder-binding combined; same header tags as
  `Pseudonym/` at this snapshot.
- `prc/` — per-claim (license) credential run of the core suite; headers
  `u2V0C` / `u2V0D`.

The September draft assigns `0xd95d06` / `0xd95d07` to pseudonym in §4.4. The unchanged
`Pseudonym/` vectors use the holder-binding pseudonym headers and omit `nym_domain` from the derived
encoding. W3C tracks these differences in [#216](https://github.com/w3c/vc-di-bbs/issues/216) and
[#217](https://github.com/w3c/vc-di-bbs/issues/217). `Bbs2023PseudonymTests` (issue #74) uses their inputs (`commitmentInfo.json`,
`FeatureInputs/`) and their published pseudonym and disclosure components; their proof values, in another layout and
with a CBOR tag on `signer_nym_entropy`, are refused.

`HolderBinding/` and its `FeatureInputs/` are used by `Bbs2023HolderBindingTests` (issue #73) on the Blind BBS draft-05
profile. The base proof, `addSignedSDBase.json`, is reproduced byte for byte. The derived proof,
`derivedRevealDocument.json`, is a draft-02 proof (the CRD cites `draft-irtf-cfrg-bbs-blind-signatures-02`) and is
refused; its other components are asserted. The license credential's two vocabulary contexts are in
`tests/fixtures/w3c-ccg/vdl-vocab/`.

Key-material cross-check (performed 2026-06-11, recorded here, no file
modified): the worked vectors' `verificationMethod`
(`did:key:zUC7Derd…` in `addProofConfig.json`) base58-decodes to multicodec
prefix `0xeb01` (BLS12-381 G2) followed by exactly the 96-byte
`publicKeyHex` of `BBSKeyMaterial.json`.

### `spec-examples/` — examples extracted from the published CRD HTML

These six examples appear **inline** in the spec (not backed by `TestVectors/`
files). Extracted from the retrieved
`https://www.w3.org/TR/2026/CRD-vc-di-bbs-20260407/` HTML on 2026-06-11.

| File | Spec example |
| --- | --- |
| `bls12-381-g2-public-key-multikey.json` | Example 1: "A BLS12-381 G2 group public key, encoded as a Multikey" |
| `bls12-381-g2-public-key-controller-document.json` | Example 2: "… encoded as a Multikey in a controller document" |
| `blank-node-stability-vc-original.json` | "A VC for a set of windsurfing sails" (§ on blank-node label stability / HMAC motivation) |
| `blank-node-stability-vc-original-canonical.txt` | "Canonical form of the VC for a set of windsurfing sails" (RDFC-1.0 N-Quads) |
| `blank-node-stability-vc-updated.json` | "A VC for a slightly updated set of windsurfing sails" |
| `blank-node-stability-vc-updated-canonical.txt` | "Canonical form of the updated VC for a set of windsurfing sails" (RDFC-1.0 N-Quads) |

**Local transformations applied (extraction from spec HTML):**

1. Stripped HTML tags and unescaped HTML entities from the `<pre>` example
   bodies.
2. `bls12-381-g2-public-key-*.json`: rejoined the `publicKeyMultibase` string,
   which the spec HTML hard-wraps across lines with indentation (newline +
   leading spaces removed *inside the quoted string only*); JSON re-serialized
   with 2-space indentation. Sanity check: the rejoined value base58-decodes to
   multicodec prefix `0xeb01` + 96 bytes, as required for BLS12-381 G2.
3. `blank-node-stability-vc-*.json`: removed the spec's two ` // …`
   prose annotation comments (which make the example non-JSON); JSON
   re-serialized with 2-space indentation.
4. `.txt` files (N-Quads): verbatim text after tag-strip/unescape, plus a
   trailing newline.

**Note:** the Multikey in Examples 1–2 (`zUC7EK3Z…`, `https://example.com/issuer/123`)
is an *illustrative* key and is **not** the key used by the `TestVectors/`
worked vectors (`did:key:zUC7Derd…`). Both decode with the `0xeb01`
BLS12-381-G2 multicodec prefix.

## Fixture counts (recorded per the AC-2 count-assertion convention)

| Directory | Files |
| --- | --- |
| `TestVectors/` (root) | 23 |
| `TestVectors/FeatureInputs/` | 7 |
| `TestVectors/HolderBinding/` | 18 |
| `TestVectors/Pseudonym/` | 19 |
| `TestVectors/PseudonymHB/` | 19 |
| `TestVectors/prc/` | 18 |
| **`TestVectors/` total** | **104** |
| `spec-examples/` | 6 |
| **Fixture files total** (excluding this PROVENANCE.md) | **110** |

All 103 `.json` fixture files parse as valid JSON (verified 2026-06-11);
the remaining 7 fixture files are `.txt` (5 × `addProofConfigCanon.txt`
N-Quads, 2 × blank-node-stability canonical N-Quads).

## September CRD re-verification (FR-12)

Compared on 2026-12-04. Both published Appendix A.2 examples for the full base proof,
derived document, and hash data match the committed JSON. The tests assert the exact base
`proofValue`, derive from the published signed base, and verify both the imported derived vector
and a fresh derivation. The fixture bytes are retained.

The September CRD §§3.3.1, 3.3.3, and 3.3.5 delegate proof configuration, transformation,
hashing, disclosure, and verify-data preparation to VC Data Integrity 1.1 §§4.2.4.2 and 4.4.1–4.4.4.
The comparison uses the [2 September 2026 Working Draft](https://www.w3.org/TR/2026/WD-vc-data-integrity-1.1-20260902/),
the published edition current when the BBS CRD was issued. The April draft used its own
steps and referred to DI-ECDSA for shared JSON-LD algorithms. The comparison covered the
listed common steps and the baseline BBS serialization, parsing, and cryptographic inputs.
From DI 1.1 §4.7 it checked label-map compression and decompression (§§4.7.6–4.7.7)
and the array-index interpretation in `jsonPointerToPaths` (§4.7.13). A full diff of
the §4.7 primitives against DI-ECDSA, including skolemization and JSON-LD selection,
was outside this comparison.

- **Proof configuration.** April §3.3.8 step 1 canonicalizes and hashes the proof options with `proofValue` removed.
  September §3.3.5 delegates to DI 1.1 §4.4.4, whose step 1 uses the canonical proof
  configuration from §4.2.4.2. Step 3 of §4.2.4.2 requires an invalid `created` value
  to raise `INVALID_PROOF_DATETIME`. This adds a date check on the verification path. The suite uses
  its existing structured `PROOF_VERIFICATION_ERROR` on invalid dates and reports the invalid date
  to the holder during derivation.
- **Selective indexes.** April §3.3.3 computes positions in the non-mandatory message list.
  Step 11 of the 2 September DI 1.1 WD §4.4.3 iterates the combined disclosure. September
  BBS §3.3.4 still passes the resulting indexes to BBS proof generation over the
  non-mandatory messages. The published A.2 vector uses non-mandatory positions
  `[3,4,5,8,9,10]`. Iterating the combined disclosure gives `[0,1,3,4,5,6,7,11,12,13]`
  on the same inputs. The implementation follows the April procedure and the September
  vector. The W3C editor [recorded the mismatch](https://github.com/w3c/vc-data-integrity/issues/370#issuecomment-5764705284).
  The [30 September WD](https://www.w3.org/TR/2026/WD-vc-data-integrity-1.1-20260930/#CreateDisclosureData)
  corrects the iteration group, and the [4 December WD](https://www.w3.org/TR/2026/WD-vc-data-integrity-1.1-20261204/#CreateDisclosureData)
  also clarifies the index description.
- **Array pointer tokens.** DI 1.1 §4.7.13 uses a general integer conversion. The pinned
  Digital Bazaar dependency `@digitalbazaar/di-sd-primitives` 3.3.0 uses decimal `parseInt` in
  `parsePointer`. The suite follows RFC 6901 §4's array-index grammar, including in
  mandatory pointers read from a previously issued base. This comparison covered the reference
  parser's rule. [FR-12](../../../../dataproofs-prd.md) records the implementation policy.
- **Baseline wire data.** The matched steps use shuffled HMAC labels, divide mandatory
  and non-mandatory statements, and concatenate `proofHash || mandatoryHash`.
  The common transform explicitly requires a digest-sized HMAC key, 32 bytes for SHA-256.
  September §§3.2.1–3.2.4 retain the three-byte headers and the five CBOR components
  for baseline base and derived proofs. The fixture bytes cover the wire behavior of the
  baseline examples. FR-12 lists implementation constraints.

## Retrieval dates

The vector tree and specification examples were vendored 2026-06-11. The two published
CRD snapshots and the upstream Git comparison were rechecked 2026-12-04. All six inline example
texts also match between the two published snapshots.
