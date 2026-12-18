# Plan — issue #74: bbs-2023 pseudonyms, with and without holder binding, on BBS per-verifier linkability draft-05

Branch `feat/issue-74-bbs-pseudonyms`, worktree from PR #103's head `45a2578` (issue #100, unmerged), fast-forwarded to
PR #104's head `7109cb9` (issue #73, anonymous holder binding, unmerged) before implementation. Evidence checked against
`origin/main` at `379ab61608d4f27a96151db4767dcfe9ab3cdcb4` (2026-12-17), an ancestor of the branch base. Status:
**approved by the owner on 2026-12-17/18** (answers recorded under Decisions); the plan gate applied because #74 adds
public API. A branch that makes the bbs-2023 proof-value reader stricter about CBOR encoding is queued between #104 and
this branch and will be merged in, by merge, before the PR opens.

## Owner's intent

From the issue (profile decision 2026-12-11): "Target IETF BBS Per Verifier Linkability draft -05 with BLS12-381
SHA-256. Pin that profile's vectors. The W3C snapshot remains historical interoperability context."

Request: base proof creation with either feature, the issuer's nym entropy from a caller-supplied source and returned or
stored as the specification requires; derivation that takes the holder's nym secret and the verifier-specific value and
puts the pseudonym in the derived proof; verification that takes the value the verifier expects and returns the
verified pseudonym; no CBOR or draft type on the public API.

Done when:
1. Pinned SHA-256 per-verifier linkability draft-05 fixtures verify for both pseudonym-only and holder-binding
   pseudonym, asserting the published pseudonym value for the expected verifier context.
2. How the draft-05 profile is identified and how the verifier context is supplied are documented; the W3C snapshot
   discrepancies are kept as historical interoperability context.
3. Tests: the same holder and verifier value give the same pseudonym across derivations; a different verifier value
   gives a different pseudonym; a proof derived for verifier A fails for verifier B.
4. A second implementation checks the result.
5. PRD and README describe the features and their at-risk status.

### Decisions already made by the owner (2026-12-17; not reopened here)

- Both features ship in 2.2.0 on the IRTF CFRG draft-05 profiles (Blind BBS -05 and per-verifier linkability -05,
  BLS12-381 SHA-256), although both drafts are at -07 (15 December 2026).
- NetCrypto 2.0.0 as it is; no new NetCrypto release. Its gaps are documented limitations.
- The new API is `[Experimental]`, with #73's diagnostic id and #73's RELEASING.md rule that the optional-feature wire
  format may change in a minor release. No second id.
- Grotto (`Wind4Greg/grotto-bbs-signatures`) cross-checks are approved: pinned by full commit SHA at the draft-05 era,
  checkout and `node_modules` in a scratch folder, `npm ci --ignore-scripts`, run by a script outside the download.
- #73's Decisions 0–11 as approved: named methods per feature, holder state as NetCrypto's handle, verifier policy in
  Core with a result flag and a `Require…` option, the `Bbs2023Feature` enum that #74 extends, derive verifies first,
  the W3C wire layouts with a draft-05 proof inside, the message-count consistency check, the error classification.

## Evidence

### Current behaviour (at `45a2578`, same code as `origin/main` for this path)

- `Bbs2023ProofValue.IncompatibleHeaderReason` maps third header bytes `0x04`–`0x09` to `UNSUPPORTED_BBS_FEATURE`, so
  every pseudonym proof value is refused, and `TryGetProofMetadata` returns false for the W3C `Pseudonym/` and
  `PseudonymHB/` base vectors (spike 2). No API carries `prover_nym`, `signer_nym_entropy` or a verifier context.
- `tests/fixtures/w3c/vc-di-bbs/TestVectors/Pseudonym/`, `PseudonymHB/` and `FeatureInputs/proverNym.json`,
  `signerNymEntropy.json`, `verifierInfo.json` are vendored and referenced by no test.
- `ProofProblemCodes.UnsupportedBbsFeature` is in Core's `PublicAPI.Unshipped.txt` (from #71); no release contains it.
- `ICryptosuite.VerifyProof(document, proof, publicKey)` takes no options; the pipeline applies verifier expectations
  (the presentation header today, `RequireHolderBinding` after #73) to each proof's result after the suite returns.

### Specification text

**W3C Data Integrity BBS Cryptosuites v1.0, CRD 10 September 2026** (retrieved 2026-12-17, HTML SHA-256
`b61fcd72506d689095ddbf001d338c81e137724584373e00dae65a3a30a441f5`, the pin in
`tests/fixtures/w3c/vc-di-bbs/PROVENANCE.md`):

- §3.2.1 step 4: "If featureOption equals "pseudonym": 1. Initialize a byte array, proofValue, that starts with the BBS
  base proof header bytes 0xd9, 0x5d, and 0x06. 2. Initialize components to an array with six elements containing the
  values of: bbsSignature, bbsHeader, publicKey, hmacKey, mandatoryPointers, and signer_nym_entropy." Step 5 is the
  same for "holder_binding_pseudonym" with `0x08`. Step 6: "CBOR-encode components per [RFC8949] where CBOR tagging
  MUST NOT be used on any of the components."
- §3.2.2 step 3.3/3.4: `0x06` sets featureOption "pseudonym", `0x08` "holder_binding_pseudonym"; step 3.5: "If the
  decodedProofValue starts with any other three byte sequence, an error MUST be raised and SHOULD convey an error type
  of PROOF_VERIFICATION_ERROR." Step 5.3/5.4 name six components ending in "signer_nym_entropy".
- §3.2.3 step 2.3: "If featureOption equals "pseudonym": 1. Initialize proofValue to start with the disclosure proof
  header bytes: 0xd9, 0x5d, and 0x07. 2. Initialize components to an array with elements containing the values of
  bbsProof, compressedLabelMap, mandatoryIndexes, selectiveIndexes, presentationHeader, nym_domain, pseudonym, and
  lengthBBSMessages." Step 2.4 is the same for "holder_binding_pseudonym" with `0x09`.
- §3.2.4 step 3.3/3.4: `0x07` "pseudonym", `0x09` "holder_binding_pseudonym"; step 4: "If the result is not an array of
  five, six, seven, or eight elements, an error MUST be raised and SHOULD convey an error type of
  PROOF_VERIFICATION_ERROR."
- §3.3.1: "If featureOption is set to "pseudonym" or "holder_binding_pseudonym", the signer_nym_entropy input MUST be
  supplied." §3.3.2 (preamble): "if not supplied, an error MUST be raised and SHOULD convey an error type of
  PROOF_GENERATION_ERROR." §3.3.2 step 4.3: "the issuer generates a cryptographically random value for the
  signer_nym_entropy and computes the bbsSignature using the "Blind Issuance" operation from
  [CFRG-Pseudonym-BBS-Signature] ... If the issuer might ever need to reissue a credential to this holder that is
  bound to the same nym_secret, they should retain the signer_nym_entropy value; otherwise, this value can be
  discarded."
- §3.3.3: "If featureOption equals "pseudonym", the REQUIRED additional inputs are prover_nym and proverBlind, which
  are both known to the holder, and nym_dofmain [sic], which is either set by the holder or communicated to the holder
  by the verifier." "holder_binding_pseudonym" adds holder_secret.
- §3.3.4 step 2.3/2.4: "use the "Verification and Finalization" operation ... to both verify the bbsSignature and
  compute the nym_secret value ... Use the "Proof Generation with Pseudonym" operation ... In addition to providing the
  raw cryptographic proof value which is assigned to bbsProof, it also returns the pseudonym. ... To be updated when
  IETF API is finalized." Step 3: lengthBBSMessages is "the length of the bbsMessages array".
- §3.3.5 (inputs: the secured document only) step 6.3: "If the featureOption equals "pseudonym" or
  "holder_binding_pseudonym", initialize verified to the result of applying the "Proof Verification with Pseudonym"
  operation from [CFRG-Pseudonym-BBS-Signature] using lengthBBSMessages for the "L" parameter and an empty
  committed_messages array. To be updated when IETF API is finalized."
- §4 Issue 1 (at risk): "The optional BBS features described in this section ... are at risk and will be removed before
  the finalization of this specification if their respective specifications at the IETF do not reach RFC status on the
  same timeline or if there are not at least two independent implementations for each optional feature."
- §4.2: "the nym_domain, may be specified by either the holder or the verifier, and will be shared between the holder
  and verifier." "Note that the doublet of (nym_domain, pseudonym) has to be sent with the derived credential to assert
  this pseudonymous identity." Step 5: "Note that these procedures will also validate that the specified nym_domain was
  used in the computation of the pseudonym."
- §4.4 Tables 2 and 4 agree with §3.2: base `0x06`/`0x08` "baseline + signer_nym_entropy", derived `0x07`/`0x09`
  "baseline + pseudonym, nym_domain".
- §C.1: `[CFRG-Pseudonym-BBS-Signature]` is "BBS per Verifier Linkability. V. Kalos. 2024", i.e.
  `draft-kalos-bbs-per-verifier-linkability-00`.

**The vendored W3C vectors disagree with that text** (decoded in this session):

| Vector | Header | Components | Notes |
| --- | --- | --- | --- |
| `Pseudonym/addSignedSDBase.json` | `d95d08` | 6 | `signer_nym_entropy` encoded as CBOR tag 2 (bignum) around 32 bytes |
| `Pseudonym/derivedRevealDocument.json` | `d95d09` | 7 | no `nym_domain`; `bbsProof` 880 bytes, no 8-byte frame; pseudonym 48 bytes; L = 23 |
| `PseudonymHB/addSignedSDBase.json` | `d95d08` | 6 | tag 2 as above |
| `PseudonymHB/derivedRevealDocument.json` | `d95d09` | 7 | `bbsProof` 912 bytes, no frame |

W3C tracks the header and `nym_domain` differences in w3c/vc-di-bbs#216 and #217, both **open** on 2026-12-17. A
commenter traced both to the vector generator (`Wind4Greg/VC-SD-TestVector-Generation` `bbs/proofValue.js`, which
hard-codes `0x08`/`0x09` for both options and documents the derived layout without `nym_domain`); neither issue has an
editor's decision. The tag-2 encoding is a third divergence (§3.2.1 step 6); no W3C issue names it.

**IRTF CFRG BBS per Verifier Linkability, draft-irtf-cfrg-bbs-per-verifier-linkability-05** (16 November 2026;
text SHA-256 `e48686712f602522a79ab5d57881bed3558191ce9ed9509ac77fce2daacc7b59`):

- §4.1: "The Context Identifier (context_id) is an octet string that represents a specific context of usage, within
  which, the pseudonym will have a constant value."
- §4.2: "The last value of the nym_secrets list will be updated with entropy chosen by the _Signer_ (called
  signer_nym_entropy). This prevents malicious actors from re-using a stolen nym_secrets vector or _Prover_
  commitment."
- §4.3: "This document defines a pseudonym as point of the G1 group different from the Identity (Identity_G1) or the
  base point (BP1) of G1." "Serialization and deserialization of the pseudonym point MUST be done using the
  point_to_octets_g1 and octets_to_point_g1 defined by the BBS ciphersuite used".
- §5: `OP = hash_to_curve_g1(context_id)`, `poly = sum nym_secrets[i]*z^i`, `pseudonym = OP*poly`.
- §6: "there MUST be only one verification algorithm for the verifier to use."
- §7: "The identifier of the Interface, api_id, is defined as ciphersuite_id || H2G_HM2S_PSEUDONYM_"; §13.1.1 gives
  `api_id = "BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_H2G_HM2S_PSEUDONYM_"`. This plan calls it the **profile identifier**.
- §7.1.2 BlindSignWithNym: "The length of the nym vector parameter MUST be furnished by the prover along with the
  commitment with proof"; step 6 `combined_header = header || I2OSP(length_nym_vector, 8)`; step 10
  `B = B + blind_generators[-1] * signer_nym_entropy`. "in the case of "reissue" of a signature for a prover who wants
  to keep their same pseudonymous identity this value can be reused for the same prover if desired."
- §7.1.3 VerifyFinalizeWithNym step 7: `nym_secrets[-1] = prover_nyms[-1] + signer_nym_entropy`; returns INVALID or
  `nym_secrets`.
- §7.3 ProofVerifyWithNym inputs include `pseudonym`, `context_id`, `length_nym_vector` and
  `issuer_known_messages_no`; Deserialization step 1 `bbs_proof_len = OS2IP(proof[0..7])`, step 5
  `total_msgs_no = proof_msgs_no - 1 - length_nym_vector`, step 6 `if issuer_known_messages_no > total_msgs_no, return
  INVALID`.
- §3: proof framing is Blind BBS -05 `proof_to_octets` (§5.5.3: `I2OSP(length(bbs_proof_octs), 8) || ...`).
- §13.1.5.3 (nymSignature003) and §13.1.6.4 (nymProof004) give, for one prover nym and signer entropy, the signature
  `9737d3d2…890a`, `nym_secrets` `3183d923…bbdc`, and the pseudonym `b04bd002…7487` for `context_id` `bbb4750c…360a`.
  **Every published proof vector (§13.1.6.1–16) carries five blind messages**, several with committed disclosure; none
  has zero or exactly one blind message.
- -06 (11 December) and -07 (15 December) move to Sigma proofs with a new serialization; -05 proofs are not
  interchangeable with them (#73's evidence).

### NetCrypto 2.0.0 (pinned by #101) — spike results

Scratch programs under the scratchpad folder `i74/` (osx-arm64, NetCrypto 2.0.0 from the NuGet cache). Source read:
`OpaqAI/crypto-dotnet` tag `v2.0.0` (`DefaultBbsCryptoProvider.Pseudonym.cs`, `BbsPseudonymState.cs`,
`BbsHolderStateRecord.cs`, `BbsPseudonymTests.cs`, its pinned `bbs-nym-draft05-sha256.json`, whose values were checked
equal to the draft text above).

API (`IBbsPseudonymProvider`, implemented by `DefaultBbsCryptoProvider`; "BBS per Verifier Linkability draft-05 with
BLS12-381 SHA-256 and one pseudonym secret"):
- `bool IsPseudonymAvailable`; `IBbsPseudonymSecret CreatePseudonymSecret()`;
  `IBbsPseudonymCommitment CreatePseudonymCommitment(IBbsPseudonymSecret secret, IBbsHolderBindingSecret? holderBinding = null)`
  (`Profile`, `CommitmentWithProof`: 144 bytes, or 176 with holder binding); `byte[] CreatePseudonymIssuerEntropy()`
  (32 bytes).
- `byte[] SignPseudonym(ReadOnlySpan<byte> privateKey, BbsPseudonymProfile profile, ReadOnlySpan<byte> commitmentWithProof, ReadOnlySpan<byte> issuerEntropy, IReadOnlyList<byte[]> messages, ReadOnlySpan<byte> header = default)`.
- `IBbsPseudonymCredential? VerifyAndFinalizePseudonym(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> signature, IBbsPseudonymCommitment commitment, ReadOnlySpan<byte> issuerEntropy, IReadOnlyList<byte[]> messages, ReadOnlySpan<byte> header = default)`.
- `BbsPseudonymPresentation DerivePseudonymProof(IBbsPseudonymCredential credential, ReadOnlySpan<byte> verifierContext, IReadOnlyList<int> revealedIndices, ReadOnlySpan<byte> presentationHeader = default)`
  → `(byte[] Proof, byte[] Pseudonym)`.
- `byte[]? VerifyPseudonymProof(ReadOnlySpan<byte> publicKey, BbsPseudonymProfile profile, ReadOnlySpan<byte> proof, ReadOnlySpan<byte> pseudonym, ReadOnlySpan<byte> verifierContext, IReadOnlyList<byte[]> revealedMessages, IReadOnlyList<int> revealedIndices, ReadOnlySpan<byte> presentationHeader = default, ReadOnlySpan<byte> header = default)`.
- `enum BbsPseudonymProfile { Pseudonym, HolderBindingPseudonym }`; key store:
  `ICapableKeyStore.SignBbsPseudonymAsync(KeyBbsPseudonymSignRequest(alias, instanceId, algorithm, messages, header, profile, commitmentWithProof, issuerEntropy))`
  under `KeyStoreAlgorithms.BbsPseudonymBls12381Sha256`; durable holder state through `BbsHolderStateCustody`
  (`IBbsPseudonymCustody`: `CreatePseudonymSecretAsync`, `CreatePseudonymCommitmentAsync(secret, holderBinding?)`,
  `OpenPseudonymCommitmentAsync`, deletes).

Spike 1 (35 checks, all passed; output in the scratchpad `i74/spike-out.txt`):
- **Draft-05 known answers.** `SignPseudonym` over the §13.1.5.3 inputs equals the published signature byte for byte.
  With the §13.1.4.1 prover nym and blind injected through NetCrypto's documented v1 holder-state record format (a
  test `IBbsHolderStateStore`), `VerifyAndFinalizePseudonym` accepts the published signature (and refuses another
  entropy), and `DerivePseudonymProof` for the §13.1.6.4 `context_id` gives the **published pseudonym** `b04bd002…`,
  which `VerifyPseudonymProof` returns. With the same published prover nym and entropy under the holder-binding
  pseudonym profile (176-byte commitment, fresh holder secret), the derived pseudonym is also `b04bd002…`, and the proof
  verifies only under `HolderBindingPseudonym`.
- **The published §13.1.6.4 proof cannot be verified through the public API**: `VerifyPseudonymProof` has no way to
  express its five blind messages (returns null). NetCrypto's own tests verify it only through a private native helper.
- **The issue's behaviour tests, both profiles, the W3C license credential's 23 issuer messages:** two derivations for
  context A give the same pseudonym and different proofs; context B gives a different pseudonym; a proof derived for A
  verifies for A and is refused for B (with A's pseudonym or B's); the wrong profile, presentation header or BBS header
  is refused; reissue with the same prover nym and entropy keeps the pseudonym, a fresh entropy changes it; another
  prover's state or the wrong entropy makes finalization return null; zero issuer messages and zero revealed messages
  work; the baseline and holder-binding verifiers refuse the pseudonym proof bytes; a 47-byte pseudonym, the G1
  identity and a non-point are refused (null, no exception).
- **Sizes.** Proof = 344 + 32 × hidden issuer messages (pseudonym) or 376 + 32 × hidden (holder-binding pseudonym);
  frame value = length − 8. At 23 messages and 6 revealed: 888 / 920 bytes (baseline 816). The pseudonym-only proof has
  exactly the length of a #73 holder-binding proof over the same messages, so only the header tells them apart.
- **Limits and exceptions.** Verifier context 1 byte to 1 MiB: empty or 1 MiB + 1 is `ArgumentException`
  (`verifierContext`) at both derive and verify; a 1 MiB context derives in 21.8 ms and verifies in 17.0 ms. Entropy of
  31 bytes, zero, or the group order: `ArgumentException` (`issuerEntropy`). A commitment of the other profile's length,
  a tampered one, or a #73 Blind BBS commitment offered as a pseudonym commitment: `ArgumentException`
  (`commitmentWithProof`). 4,097 issuer messages: `ArgumentOutOfRangeException` (`messages`). A 79-byte signature:
  finalization returns null. `MaxProofMessageCount` counts issuer messages only (22 refuses and 23 accepts a
  23-message proof). A disposed commitment or credential: `ObjectDisposedException`; a pseudonym-only credential still
  derives after its commitment is disposed.
- **Timings** (mean of 10; 23 messages, 6 revealed / 200 messages, 50 revealed): pseudonym sign 13.5 / 96.8 ms,
  finalize 13.8 / 95.8, derive 19.7 / 132.1, verify 16.1 / 99.1; holder-binding pseudonym 14.0 / 96.1, 14.2 / 96.7,
  20.4 / 133.7, 16.8 / 99.1; baseline sign 12.3 / 94.5, verify 13.0 / 95.6, derive 17.7 / 131.5, verify-proof 14.3 /
  96.5. Pre-validating a commitment and entropy with `SignPseudonym` under a throwaway key over no messages: 3.2 ms
  (pseudonym) / 3.6 ms (holder-binding pseudonym); a tampered commitment fails in 2.3–2.8 ms (spike 3).
- **The W3C snapshot under draft-05.** The W3C commitments and blinds are accepted by draft-05 (`SignPseudonym` and
  finalization succeed with them), but draft-05 `SignPseudonym` over the W3C inputs does **not** reproduce either W3C
  `bbsSignature`, the W3C signatures do not finalize under draft-05, and the W3C derived `bbsProof`s (880 / 912 bytes,
  unframed) are refused raw and inside an 8-byte frame. The cause of the signature difference was not traced
  (hypothesis: §7.1.2 step 6's `I2OSP(length_nym_vector, 8)` header suffix). **The pseudonym agrees:** a draft-05
  credential with the W3C prover nym and entropy, derived for the UTF-8 bytes of
  `FeatureInputs/verifierInfo.json`'s `verifierId` ("https://car.rental.verifier.example/"), gives the W3C pseudonym
  `838607ff…f378` under both profiles.

Spike 2 (existing suite code at `45a2578`, the two VDL contexts from #73's spike supplied by a test loader): over
`FeatureInputs/license.json` with the W3C `Pseudonym/` and `PseudonymHB/` proof options, the baseline transform gives the
W3C vectors' `bbsHeader`, `publicKey`, `hmacKey` and `mandatoryPointers`; a baseline derivation over
`licenseSelective.json` with presentation header `113377aa` gives their label map, mandatory indexes
`[0,1,2,5,6,8,9]`, selective indexes `[0,1,5,7,10,16]` and header, so those derived components are profile-independent
and can be asserted exactly. Packed with the spec-text layout, a draft-05 base is 459 characters (W3C 460: the tag-2
byte).

NetCrypto 2.0.0 gaps, stated precisely:
- No published draft-05 proof vector fits its two profiles, and `VerifyPseudonymProof` cannot express blind messages,
  committed disclosure or more than one nym, so a published proof cannot be verified through the public API.
- No issuer-side verification of a pseudonym signature (it needs the prover nym and blind); a key-store signature can
  only be length-checked, as in #73.
- No public check of a commitment without a signing key (as #73).
- No import of a known prover nym, blind or holder secret except by writing v1 holder-state records (tests only).
- One nym only (`length_nym_vector = 1`), every issuer message HASH-flagged, draft-05 only.
- Holder-binding pseudonym credentials need the holder-binding secret handle to stay live (`ObjectDisposedException`).

### Second implementation (Grotto)

Pinned commit `98bcb8f195fe07ec3b46f26ce4d53df1e317a6fd` (2026-12-04), the same pin #73 chose for Blind BBS. Its
pseudonym fixtures `nymSignature003` and `nymProof004` equal the draft-05 text (signature `9737d3d2…`, pseudonym
`b04bd002…`, same proof bytes); the next commit `30a335ac` only adds input checks, and `e179eb86` (same day) ports
pseudonyms to Sigma proofs. Tarball SHA-256 `dbcd6c802817eb0e493059ac4659dcc1eef37b3f6307eaa3898c13d84429c160`;
`npm ci --ignore-scripts` with a scratch npm cache; runtime dependencies `@noble/curves` 2.2.0 and `@noble/hashes`.

Primitive-level cross-check run in this turn (my scripts in the scratchpad `i74/xnet` and `i74/xscripts`, outside the
download; 19 substantive checks, all passed, plus two that only confirm the data was produced):
- Grotto reproduces the §13.1.5.3 signature, the published `nym_secrets` and the §13.1.6.4 pseudonym.
- NetCrypto → Grotto: Grotto's `ProofVerifyWithNym` accepts NetCrypto proofs for both profiles (888 / 920 bytes) and
  refuses them for another context.
- Grotto → NetCrypto: Grotto commits (144 / 176 bytes) and, with a NetCrypto-issued signature, finalizes and derives;
  NetCrypto verifies those proofs, returns the pseudonym and refuses them for another context; the same holder state
  injected into NetCrypto gives Grotto's pseudonym.
- Issuer interop: NetCrypto finalizes Grotto `BlindSignWithNym` signatures over NetCrypto commitments, and Grotto
  verifies the proofs NetCrypto derives from them.

Not yet done: the bbs-2023-level script (Decision 13). Grotto is a primitive library; no independent bbs-2023
pseudonym implementation at draft-05 exists (Digital Bazaar's `bbs-2023-cryptosuite` 2.0.1 has no optional features).

## Decisions

**Owner's answers (2026-12-17/18, relayed by the milestone orchestrator).** D3: "follow the Candidate Recommendation
Draft of 10 September 2026" (the CRD's layouts, carried `nym_domain`). D4: approved as the direct application of #73's
approved method-per-feature pattern; implementation keeps exactly that shape or stops and reports. D5: "Pass it in" (a
required caller-supplied `signerNymEntropy`). D6: "I agree with the proposal" (`Pseudonym`/`PseudonymContext`,
`ExpectedPseudonymContext`, `PSEUDONYM_CONTEXT_MISMATCH`, `VerifyProofWithPseudonymContext`, bytes, no
`RequirePseudonym`). **D9: "Keep it"**, which changes the recommendation below: #73 already uses
`UNSUPPORTED_BBS_FEATURE` for a well-formed holder-binding proof on a host whose BBS library lacks holder binding, so
#74 uses it the same way for pseudonym proofs on a host whose library lacks pseudonyms, and stops mapping headers
`0x06`–`0x09` to it. D12: "Fine". D13: "Ok". Decisions 0, 1, 2, 7, 8, 10, 11 and 14 are recorded or follow #73.


0. **Version: 2.2.0, a minor (strike if wrong).** Every change adds public API; nothing public is removed or changed,
   (Decision 9 keeps `UnsupportedBbsFeature`). The accept-set widens: `0xd95d07` and `0xd95d09`
   derived proofs verify, and `TryGetProofMetadata` parses `0x06`–`0x09`. Nothing 2.1.0 accepted is narrowed (2.1.0
   refused every `0x04`–`0x09` proof). CHANGELOG under `## [Unreleased]`; `DataProofsVersion` unchanged.

1. **Profile (owner-approved, recorded):** per-verifier linkability draft-05, BLS12-381-SHA-256, profile identifier
   `BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_H2G_HM2S_PSEUDONYM_`, one nym secret, no committed messages (pseudonym) or one
   always-hidden HASH-flagged holder secret (holder-binding pseudonym, which shares #73's `IBbsHolderBindingSecret`),
   every issuer message HASH-flagged. That is NetCrypto 2.0.0's `IBbsPseudonymProvider`, which interoperates with Grotto
   at `98bcb8f1` (above).

2. **`[Experimental]` and RELEASING (owner-approved, recorded):** every new `Bbs2023Cryptosuite` member carries #73's
   attribute and diagnostic id; #73's RELEASING paragraph is extended to headers `0x06`–`0x09`. #73 left its Core members and
   `Bbs2023Feature` unmarked under the ordinary rules, and #74's Core members and enum values follow the same rule.

3. **Wire format: the CRD's normative layouts, not the vectors'.** Base `0xd95d06` (pseudonym) / `0xd95d08`
   (holder-binding pseudonym), exactly six components, the sixth `signer_nym_entropy` as an untagged 32-byte byte
   string. Derived `0xd95d07` / `0xd95d09`, exactly eight components: `bbsProof` (draft-05 proof octets, 8-byte frame
   included), compressed label map, mandatory indexes, selective indexes, presentation header, `nym_domain` (byte
   string, at least 1 byte), `pseudonym` (48-byte compressed G1 point), `lengthBBSMessages` (unsigned integer). No
   profile identifier on the wire, as #73. The parser applies #73's checks per profile: frame value = |bbsProof| − 8;
   minimum 344 (pseudonym) or 376 (holder-binding pseudonym) and 32-byte steps; `lengthBBSMessages` = revealed +
   (|bbsProof| − minimum) / 32; every selective index below it. A tagged component, a missing or extra component, an
   empty `nym_domain` or a pseudonym that is not 48 bytes is a malformed proof value (`PROOF_VERIFICATION_ERROR`).
   Multibase prefixes: `u2V0G`, `u2V0H`, `u2V0I`, `u2V0J`. The new rows go through the same proof-value reader
   functions as the baseline and holder-binding rows (one decode, one CBOR array read per kind), so an encoding rule
   that reader enforces applies to every header.
   *Why:* §3.2.1–3.2.4 and §4.4 Tables 2 and 4 agree with each other; the vectors are the outlier, from a generator
   that hard-codes their layout (w3c/vc-di-bbs#216, #217, open). Distinct headers are what tells a verifier the
   profile, which draft-05 needs (`length_nym_vector` and the committed-message count; NetCrypto's verify takes the
   profile); under the vectors' shared `0x09`, the profile would have to be inferred from L and the proof length.
   Carrying `nym_domain` makes the proof verifiable from the document alone, as §3.3.5 (no context input) and §4.2
   ("the doublet of (nym_domain, pseudonym) has to be sent") expect, supports holder-chosen domains, and lets the
   verifier's expected context be a pipeline post-check (Decision 6). It is #73's Decision 3 applied: the W3C layout,
   the draft-05 proof inside.
   *Consequence:* the W3C pseudonym vectors do not parse here (tag-2 entropy; seven derived components), and their
   cryptography is pre-draft-05 anyway (spike 1). If W3C resolves #216/#217 toward the vectors, Decision 2's rule lets a
   minor change the layout.
   - The vectors' layout (`0x08`/`0x09` for both, seven components, context agreed out of band): lost; it contradicts
     the normative algorithms, makes the profile ambiguous, and needs a way to hand the verifier's context to
     `ICryptosuite.VerifyProof`, which takes no options (an interface member is a break for implementers; a second
     interface is more surface).
   - Private header bytes: lost, as #73.
   - Accept the tag-2 entropy too: lost; §3.2.1 step 6 forbids tagging and the parser is strict elsewhere.

4. **API shape: issuer methods named per feature; one holder family keyed by NetCrypto's handle.** The issuer picks the
   feature by method (`CreatePseudonymBaseProofAsync`, `CreateHolderBindingPseudonymBaseProofAsync`, each raw-key and
   key-store): NetCrypto's `SignPseudonym` needs the profile, and the issuer, not the holder's commitment length, should
   decide whether holder binding is issued. The holder side is one family (`VerifyPseudonymBaseProof(Async)`,
   `DerivePseudonymProof`) taking `IBbsPseudonymCommitment`, whose `Profile` selects the base header it accepts; the
   holder's handle is the same type for both profiles, so two holder names would add a runtime check and no static
   one. The verifier needs no new name beyond `VerifyProofWithPseudonymContext` (Decision 6).
   - Holder methods per feature too: lost; same handle type, so no compile-time benefit, two more members.
   - Issuer inference from the commitment length (144 vs 176): lost; the issuer could not require or refuse holder
     binding.
   - One issuer method with a feature parameter: lost under #73's Decision 4 (no feature enum as an input).

5. **Issuer entropy: a required, caller-supplied `ReadOnlyMemory<byte> signerNymEntropy` (32 bytes, canonical nonzero
   scalar).** It is stored in the base proof (component six), which is how the specification "returns" it to the holder
   (§3.3.2 step 4.3, §3.2.1). The issuer generates it per issuance with NetCrypto's
   `IBbsPseudonymProvider.CreatePseudonymIssuerEntropy()` and keeps it only to reissue to the same holder with the same
   pseudonymous identity (§3.3.2; draft §7.1.2). Being an input, a known-answer test and a deliberate reissue are both
   possible. A wrong length, zero or a value ≥ the group order is a `ProofGenerationException` before any store call.
   - Optional, generated inside when absent: lost; the issuer could only recover it by parsing the proof value, and the
     method would do two things.
   - An injected generator (`Func<byte[]>` or an RNG): lost; more surface for the same effect.

6. **Verifier context: carried as `nym_domain`, returned with the pseudonym, enforced by an expectation.** The suite
   verifies with the carried `nym_domain` and returns `ProofVerificationResult.Pseudonym` (48 bytes) and
   `ProofVerificationResult.PseudonymContext` (the `nym_domain` it was verified for), both copy-on-read like
   `PresentationHeader`. `ProofVerificationOptions.ExpectedPseudonymContext` makes both pipeline entry points require,
   per proof and after #73's `RequireHolderBinding`, a verified pseudonym whose context equals it; otherwise
   `PROOF_VERIFICATION_ERROR` with the new reason `ProofProblemCodes.PseudonymContextMismatch =
   "PSEUDONYM_CONTEXT_MISMATCH"` (a proof without a pseudonym included, so setting it also requires a pseudonym). Direct
   callers use `VerifyProofWithPseudonymContext(document, proof, key, expectedPseudonymContext)`. The context is
   bytes; a text identifier is its UTF-8 encoding, which reproduces the W3C vector's pseudonym (spike 1). An empty
   expected context matches nothing (no proof carries one). `HolderBindingProven` is true for a verified `0x09` proof.
   *Why:* verify(proof, carried) and carried = expected is the same check as verify(proof, expected) and carried =
   expected, and it needs no change to `ICryptosuite`. A verifier that keys pseudonyms by the pair (context, pseudonym)
   is safe even without the option; the docs say so, and say that a pseudonym read without its context lets a holder
   present one made for another context.
   - Verifier-supplied context only, nothing on the wire: lost with Decision 3's alternative.
   - Context as `string`: lost; draft-05 defines an octet string and a string API cannot carry arbitrary bytes.
   - A separate `RequirePseudonym` flag for holder-chosen domains: lost for now; such verifiers read
     `Pseudonym`/`PseudonymContext`. Cheap to add later.
   - Name alternatives: `NymDomain` (the CRD's term) or `VerifierContext` (NetCrypto's). Recommended
     `PseudonymContext`, because the value may be chosen by the holder.

7. **Derivation verifies first (#73's Decision 6, recorded):** `VerifyAndFinalizePseudonym` before
   `DerivePseudonymProof`; NetCrypto requires the finalized credential anyway. A wrong prover state, another issuance's
   state, wrong entropy in the base, a changed base, or (holder-binding pseudonym) the wrong holder secret is a
   `ProofGenerationException` and nothing is derived. Cost: one finalization, 13.8 ms at 23 messages, 95.8 ms at 200.
   The credential is disposed before the method returns.

8. **Key-store issuance (#73's Decision 7 applied):** the commitment and the entropy are pre-validated with
   `SignPseudonym` under a throwaway key over no messages (3.2–3.6 ms), so input faults are
   `ProofGenerationException`s before the store is called; then `GetInfoAsync`, then `SignBbsPseudonymAsync` with
   `KeyStoreAlgorithms.BbsPseudonymBls12381Sha256`, the profile, copies of the messages and header, the commitment and
   the entropy. The returned signature is checked for length (80 bytes) only, because NetCrypto 2.0.0 cannot verify a
   pseudonym signature without the holder's secrets; the holder detects a bad one on receipt
   (`VerifyPseudonymBaseProof`). The store sees the entropy, and NetCrypto charges it against the store's
   `MaxInputBytes` (its `StoreChargesEntropyAgainstTheAdvertisedBound` test); the XML docs say so.

9. **Classification (#73's Decision 8 extended) and the fate of `UNSUPPORTED_BBS_FEATURE`.**

   | Entry point | `02` | `03` | `04` | `05` | `06` | `07` | `08` | `09` |
   | --- | --- | --- | --- | --- | --- | --- | --- | --- |
   | `VerifyProof`, `…WithPresentationHeader`, `…WithPseudonymContext`, pipeline | UPK | baseline | UPK | HB | UPK | pseudonym | UPK | HB pseudonym |
   | `VerifyBaseProof(Async)` | baseline | UPK | UBF | UPK | UBF | UPK | UBF | UPK |
   | `VerifyHolderBindingBaseProof(Async)` | UBF | UPK | HB | UPK | UBF | UPK | UBF | UPK |
   | `VerifyPseudonymBaseProof(Async)`, handle `Pseudonym` | UBF | UPK | UBF | UPK | pseudonym | UPK | UBF | UPK |
   | `VerifyPseudonymBaseProof(Async)`, handle `HolderBindingPseudonym` | UBF | UPK | UBF | UPK | UBF | UPK | HB pseudonym | UPK |

   UPK = `UNEXPECTED_PROOF_KIND`, UBF = `UNEXPECTED_BBS_FEATURE` (#73). The derive methods throw
   `ProofGenerationException` naming the method or handle that fits the other feature's base. **Owner's answer: keep
   `ProofProblemCodes.UnsupportedBbsFeature`.** After #74 no header maps to it; it stays the reason for a well-formed
   proof of a supported optional feature on a host whose BBS library is present but lacks that feature's operations,
   which #73 introduced for holder binding (`IsHolderBindingAvailable`) and #74 extends to `0x07`/`0x09` proofs
   (`IsPseudonymAvailable`). With no BBS library at all, verification still throws `BbsUnavailableException`, as for
   any `bbs-2023` proof. All five native libraries in the NetCrypto 2.0.0 package export the six `bbs_nym_*` entry
   points (checked with `nm`/`strings`; the runtime check ran on osx-arm64 only), so the reason is reachable with a
   custom native build or a provider substitute.
   - Delete the constant (the recommendation before the owner's answer): lost; #73 uses it.

10. **Metadata (recorded):** `Bbs2023Feature` gains `Pseudonym = 2` and `HolderBindingPseudonym = 3`;
    `TryGetProofMetadata` parses `0x06`–`0x09`. It exposes neither the entropy nor an unverified pseudonym or context.

11. **Message limit (#75, recorded):** pseudonym verification counts issuer messages only (revealed + hidden, excluding
    the blind, the nym and the holder secret), as NetCrypto does (22 refuses, 23 accepts). The profile caps issuance at
    4,096 issuer messages whatever the configured limit (`ProofGenerationException`).

12. **Fixtures and the reading of Done-when 1** (needs the owner's yes, because no published draft-05 proof fits):
    - Draft-05 primitive known answers, vendored as a small JSON with provenance (draft URL and text hash): the
      §13.1.5.3 signature reproduced; the §13.1.4.1 state finalizes it; the §13.1.6.4 pseudonym reproduced for its
      `context_id` under both profiles (holder-binding pseudonym with the published prover nym and entropy). The
      published proofs are recorded as unverifiable through NetCrypto's public API, with the reason.
    - bbs-2023 known answers: issuance from the W3C inputs (license credential, W3C key, W3C commitments, W3C entropy)
      with both overloads is deterministic and pinned; the W3C holder state injected through the v1 record format
      verifies it; derivation with `licenseSelective.json`, header `113377aa` and the context
      `https://car.rental.verifier.example/` gives the W3C vector's label map, indexes, header and L, and the **W3C
      pseudonym `838607ff…`**, for both features.
    - A reveal per feature generated once by this implementation, committed with provenance, verifies (direct and both
      pipeline entry points) and returns its pseudonym.
    - The four W3C pseudonym vectors are refused as malformed proof values, with the reason in the test name.
    - Primitive-only evidence: lost; Done-when 1 asks for the published pseudonym at the expected context, which the
      bbs-2023 path reproduces.

13. **Interop (owner-approved tool, plan for the scope):** add to `tasks/check-bbs-interop` (with #73's Grotto
    `98bcb8f1` dev dependency and `@digitalbazaar/di-sd-primitives` 3.3.0) a pseudonym script at the bbs-2023 level,
    both directions and both features: Grotto verifies .NET reveals, given the verifier's context; Grotto as holder
    (commit, finalize, derive) against a .NET-issued base, .NET verifies. It parses the eight-component layout itself
    (no JS implementation has it). Runs in `ac-1`. Cost about half a day on top of #73's script. The primitive-level
    run above stays as plan evidence.

14. **Inputs and limits at the holder (recorded):** `pseudonymContext` must be 1 byte to 1 MiB, else
    `ProofGenerationException` before any native call; the derived `proofValue` is still subject to the 1 MiB character
    limit at production, which bounds a carried context to about 0.75 MiB.

## Public API sketch

New `Bbs2023Cryptosuite` members carry #73's `[Experimental]` attribute.

```csharp
// Issuer (CRD §3.3.1–3.3.2, featureOption "pseudonym" / "holder_binding_pseudonym")
public Task<DataIntegrityProof> CreatePseudonymBaseProofAsync(
    JsonElement unsecuredDocument, DataIntegrityProof proofOptions,
    ReadOnlyMemory<byte> bbsPrivateKey, ReadOnlyMemory<byte> hmacKey,
    IReadOnlyList<string> mandatoryPointers,
    ReadOnlyMemory<byte> pseudonymCommitment,          // 144 bytes, IBbsPseudonymCommitment.CommitmentWithProof
    ReadOnlyMemory<byte> signerNymEntropy,             // 32 bytes, canonical nonzero scalar
    CancellationToken cancellationToken = default);
public Task<DataIntegrityProof> CreatePseudonymBaseProofAsync(            // key stays in the store (#44)
    JsonElement unsecuredDocument, DataIntegrityProof proofOptions,
    ICapableKeyStore keyStore, string alias, KeyInstanceId instanceId,
    ReadOnlyMemory<byte> hmacKey, IReadOnlyList<string> mandatoryPointers,
    ReadOnlyMemory<byte> pseudonymCommitment, ReadOnlyMemory<byte> signerNymEntropy,
    CancellationToken cancellationToken = default);
public Task<DataIntegrityProof> CreateHolderBindingPseudonymBaseProofAsync(   // commitment 176 bytes
    JsonElement unsecuredDocument, DataIntegrityProof proofOptions,
    ReadOnlyMemory<byte> bbsPrivateKey, ReadOnlyMemory<byte> hmacKey,
    IReadOnlyList<string> mandatoryPointers,
    ReadOnlyMemory<byte> pseudonymCommitment, ReadOnlyMemory<byte> signerNymEntropy,
    CancellationToken cancellationToken = default);
public Task<DataIntegrityProof> CreateHolderBindingPseudonymBaseProofAsync(
    JsonElement unsecuredDocument, DataIntegrityProof proofOptions,
    ICapableKeyStore keyStore, string alias, KeyInstanceId instanceId,
    ReadOnlyMemory<byte> hmacKey, IReadOnlyList<string> mandatoryPointers,
    ReadOnlyMemory<byte> pseudonymCommitment, ReadOnlyMemory<byte> signerNymEntropy,
    CancellationToken cancellationToken = default);

// Holder: check the received base (CRD §4.2 step 3, draft §7.1.3), then derive (§3.3.3–3.3.4)
public DocumentVerificationResult VerifyPseudonymBaseProof(
    JsonElement securedDocument, PublicKeyMaterial verificationMethodKey,
    IBbsPseudonymCommitment pseudonymCommitment, ProofVerificationOptions? options = null);
public Task<DocumentVerificationResult> VerifyPseudonymBaseProofAsync(
    JsonElement securedDocument, IVerificationMethodResolver resolver,
    IBbsPseudonymCommitment pseudonymCommitment, ProofVerificationOptions? options = null,
    CancellationToken cancellationToken = default);
public JsonElement DerivePseudonymProof(
    JsonElement securedBaseDocument, IReadOnlyList<string> selectivePointers,
    ReadOnlyMemory<byte> presentationHeader, IBbsPseudonymCommitment pseudonymCommitment,
    ReadOnlyMemory<byte> pseudonymContext,             // the verifier's (or holder's) nym_domain, 1 byte–1 MiB
    string? proofId = null);                           // null: the unique base of the handle's feature (#69)
public bool IsPseudonymAvailable { get; }              // AC-6 capability, without throwing

// Verifier: VerifyProof, VerifyProofWithPresentationHeader and the pipeline dispatch 0xd95d07 / 0xd95d09 and fill
// Pseudonym and PseudonymContext; this one also requires the context.
public ProofVerificationResult VerifyProofWithPseudonymContext(
    JsonElement unsecuredDocument, DataIntegrityProof proof, PublicKeyMaterial publicKey,
    byte[] expectedPseudonymContext);

// Metadata (Rdfc), extending #73
public enum Bbs2023Feature { Baseline = 0, HolderBinding = 1, Pseudonym = 2, HolderBindingPseudonym = 3 }

// Core
public byte[]? ProofVerificationResult.Pseudonym { get; init; }          // 48-byte compressed G1; null if none verified
public byte[]? ProofVerificationResult.PseudonymContext { get; init; }   // the nym_domain it was verified for
public byte[]? ProofVerificationOptions.ExpectedPseudonymContext { get; init; }
public const string ProofProblemCodes.PseudonymContextMismatch = "PSEUDONYM_CONTEXT_MISMATCH";
// kept (owner, Decision 9): ProofProblemCodes.UnsupportedBbsFeature, the reason for a pseudonym proof on a host whose
// BBS library lacks pseudonyms, as #73 uses it for holder binding
```

Holder and issuer, with NetCrypto:

```csharp
IBbsPseudonymProvider nym = new DefaultBbsCryptoProvider(BbsCiphersuite.Bls12381Sha256);
using var proverNym = nym.CreatePseudonymSecret();                           // once per wallet
using var request = nym.CreatePseudonymCommitment(proverNym);              // or (proverNym, holderSecret) for HB
// holder → issuer: request.CommitmentWithProof
var entropy = nym.CreatePseudonymIssuerEntropy();                           // issuer, per issuance
var secured = await suite.CreatePseudonymBaseProofAsync(doc, options, sk, hmac, mandatory,
    request.CommitmentWithProof, entropy);
// holder: check on receipt, then derive for a verifier's context
var check = suite.VerifyPseudonymBaseProof(secured, issuerKey, request);
var reveal = suite.DerivePseudonymProof(securedDoc, selective, challenge, request,
    "https://verifier.example/"u8.ToArray());
// verifier
var result = await pipeline.VerifyAsync(reveal, resolver, new ProofVerificationOptions {
    ExpectedPseudonymContext = "https://verifier.example/"u8.ToArray(), ExpectedPresentationHeader = challenge });
// result.ProofResults[0].Pseudonym is stable for this holder, credential issuance and context
```

Contracts: inputs copied first, document first (#62). Null arguments: `ArgumentNullException`. A commitment of the
wrong length for the method or one NetCrypto refuses, an invalid entropy, more than 4,096 non-mandatory statements, a
handle that does not finalize the base, a context outside 1 byte–1 MiB, or the other feature's base:
`ProofGenerationException`, before any store call where a store is used. A disposed handle: `ObjectDisposedException`;
a handle from another implementation: `ArgumentException` (both NetCrypto's, documented). Pseudonyms unavailable:
`BbsUnavailableException`, before any store call. Store exceptions propagate as in #44. RS0026 suppression on each
overload pair with #44's justification.

Shared enforcement points (extending #73's): the feature-aware layout table gains the `0x06`–`0x09` rows and per-profile
minimum proof lengths; one verify-data path for all features, differing only in the BBS call, the L check and the
pseudonym/context outputs; one base-input computation; the #75 budget check with the per-feature issuer-message count;
one pipeline policy helper per expectation, applied in a fixed order.

## How a verifier supplies the context through the pipeline

1. The verifier tells the holder its context out of band (for example its origin, or origin plus a period); the holder
   passes it to `DerivePseudonymProof`, which writes it into the proof as `nym_domain`.
2. `DataIntegrityProofPipeline.VerifyAsync` (both entry points) calls the suite, which verifies the proof against the
   carried `nym_domain` and fills `Pseudonym` and `PseudonymContext`.
3. With `ExpectedPseudonymContext` set, the pipeline then refuses any proof whose verified context differs, or that has
   no pseudonym, with `PSEUDONYM_CONTEXT_MISMATCH`. Order per proof: suite → presentation header → holder binding →
   pseudonym context.
4. Direct suite callers use `VerifyProofWithPseudonymContext`, or read `PseudonymContext` themselves.

## Composition with existing features

- **Presentation header (#67):** taken by derivation, returned by verification; `ExpectedPresentationHeader` applies.
  The docs pair a pseudonym context with a fresh presentation header: a pseudonym identifies, it does not prove
  freshness.
- **Holder binding (#73):** `HolderBindingProven` is true for `0x09`; `RequireHolderBinding` refuses `0x07`
  (`HOLDER_BINDING_REQUIRED`).
- **Base verification (#68):** `VerifyPseudonymBaseProof(Async)` mirrors `VerifyHolderBindingBaseProof(Async)`: same
  option checks, key match, single-proof rule and classification.
- **Proof sets (#69):** `DerivePseudonymProof` counts only bases whose header matches the handle's profile (`u2V0G` or
  `u2V0I`); `proofId` as in `DeriveProofById`.
- **Mandatory-only disclosure and all-mandatory documents (#70):** both work (spike 1: zero revealed, zero issuer
  messages; the pseudonym is the same as for the full credential).
- **Provider configuration (#75):** Decision 11; `CreateWithProofMessageLimit`'s provider is a
  `DefaultBbsCryptoProvider`, so pseudonyms are available on it.
- **Key custody (#44):** Decision 8. **Reasons (#71):** Decision 9. **DI registration:** unchanged.
- **AOT (ac-12):** add a pseudonym round trip for each feature to `tasks/aot-smoke`.

## Test plan (tests first; each proven to bite with `test-proof`)

- Known answers (Decision 12), raw key and key store, both features.
- The issue's behaviour tests through the suite and both pipeline entry points, both features: two derivations for
  context A give the same `Pseudonym` (and different proof values); context B gives a different one; a proof derived for
  A fails for B with `PSEUDONYM_CONTEXT_MISMATCH` (`ExpectedPseudonymContext` = B; and `VerifyProofWithPseudonymContext`)
  and with `CRYPTOGRAPHIC_VERIFICATION_FAILED` when its `nym_domain` is rewritten to B; positive control: the same proof
  verifies for A.
- Holder negatives: another prover's state, another issuance of the same prover nym, a base whose entropy component was
  changed, and (holder-binding pseudonym) another holder secret at derivation, each a `ProofGenerationException` with
  no proof; a handle of the other profile for a base, and the other feature's base in a proof set.
- Wire guards, each with a positive control and the 2026-12-06 masking check: L ± 1; seven and nine components; frame
  value ≠ length − 8; length below the profile minimum or off the 32-byte step; a selective index ≥ L; empty
  `nym_domain`; a 47- or 49-byte pseudonym; tagged entropy; entropy of 31 or 33 bytes in a base.
- Rewrite attacks: `0x07` ↔ `0x09`; `0x07` → `0x05` with the two pseudonym components dropped; `0x05` → `0x07` with a
  fake context and pseudonym; another holder's pseudonym substituted; the G1 identity as pseudonym. Each fails
  cryptographically or as malformed, as the table predicts.
- Policies: `RequireHolderBinding` with `0x07` (refused) and `0x09` (accepted); `ExpectedPseudonymContext` with a
  baseline and a holder-binding proof (refused) and the right context (accepted); combined with
  `ExpectedPresentationHeader`.
- Issuance: commitment of 0/143/144/145/175/176/177 bytes per method, tampered, and a #73 Blind BBS commitment; entropy
  of 31/33 bytes, zero, the group order; each before any store call (zero store calls) for the key-store overloads; a
  79-byte store signature; `BbsUnavailableException` before store calls; the 4,096 cap; input copies and cancellation
  as #44/#62.
- Classification table of Decision 9 at every entry point; `TryGetProofMetadata` for `0x06`–`0x09`.
- Budget: limit L accepts and L − 1 refuses, direct and pipeline, both features.
- Handles: in-memory and custody; disposed commitment and disposed holder secret; foreign implementation.
- Revert proof on #73's head; mutants for every guard (dispatch, L check, context policy, profile/header match,
  verify-before-derive, entropy and commitment pre-validation, classification).
- Interop (Decision 13) and AOT smoke.

## Docs

- `dataproofs-prd.md`: FR-12 scope sentence (baseline, holder binding, pseudonyms); a new "FR-12 pseudonyms (issue
  #74)" paragraph (profile and identifier, at-risk status, wire layout and the W3C divergences as historical context,
  issuance, entropy, verification, the context and how it is supplied, NetCrypto 2.0.0 limitations); FR-3
  (`Pseudonym`, `PseudonymContext`, `ExpectedPseudonymContext`, the reason, policy order); §12.3 pin note.
- `README.md`: a "Pseudonymous BBS presentations" section next to #73's, with at-risk status, profile identifier, the
  context rules (bytes, UTF-8 for text, key pseudonyms by context and pseudonym), and issuer/holder/verifier snippets.
- `CHANGELOG.md` `[Unreleased]`: Added (API; verification of `0xd95d07`/`0xd95d09`), Changed (classification of
  `0x06`–`0x09`, which no longer report `UNSUPPORTED_BBS_FEATURE`; `TryGetProofMetadata`).
- `PublicAPI.Unshipped.txt` (Core, Rdfc); the BBS sample gains a pseudonym flow per feature (ac-9);
  `tasks/check-bbs-interop` README; fixture PROVENANCE for the draft-05 values and the generated reveals; `RELEASING.md`
  rule extended to `0x06`–`0x09`.

## Risks

- Draft churn: -06/-07 supersede -05, the CRD cites the 2024 individual draft, and the W3C layout questions are open.
  Pseudonym credentials issued now will not verify with a -07 implementation; Decision 2 limits the SemVer cost.
- No implementation emits the CRD layout today; ours would be the first. The W3C vectors use another layout and
  pre-draft-05 cryptography.
- Interop evidence is partial: Grotto is a primitive library, glued to Digital Bazaar's selection primitives by a script.
- The issue's first Done-when item depends on Decision 12's reading: no published draft-05 proof fits NetCrypto 2.0.0's
  profiles.
- Pseudonym misuse by verifiers: reading `Pseudonym` without its context. Mitigated by returning both and by the
  expectation option; documented.
- The issuer cannot check a store's pseudonym signature with NetCrypto 2.0.0.
- Known-answer tests depend on NetCrypto's v1 holder-state record format (documented as readable by later versions).

## What #74 reuses from #73 (at `7109cb9`)

#73's implementation: `[Experimental("DPD0001")]` (`HolderBindingExperiment`), the RELEASING paragraph naming headers `0x04`/`0x05`, Core members unmarked, the Grotto git pin `98bcb8f195fe07ec3b46f26ce4d53df1e317a6fd` and `cborg` in `tasks/check-bbs-interop` with the `HolderBindingPeer` project, the VDL contexts under `tests/fixtures/w3c-ccg/vdl-vocab/`, and a Grotto-derived pinned reveal under `tests/fixtures/generated/bbs-2023-holder-binding/`. The items below are what #74 extends.


- The `[Experimental]` diagnostic id and RELEASING paragraph; whether Core members are marked.
- `Bbs2023Feature`, `Bbs2023ProofMetadata.Feature`, and `TryGetProofMetadata`'s feature parse.
- The layout table, frame and L checks (parameterized by minimum proof length: 344 for #73 and pseudonym, 376 for
  holder-binding pseudonym), and the `0x04`/`0x05` rows.
- `UNEXPECTED_BBS_FEATURE` and the classification code path; `HolderBindingProven`, `RequireHolderBinding` and its
  position in the pipeline (#74's policy goes after it).
- The commitment pre-validation helper (throwaway key), the verify-before-derive pattern, and the key-store flow.
- Proof-set selection by header in the derive methods.
- The vendored VDL contexts and test loader; the test helper that writes NetCrypto v1 holder-state records (extended to
  kinds 3 and 4); the Grotto pin and di-sd-primitives in `tasks/check-bbs-interop`.
- #73's README section and PRD paragraph, which #74's sit beside.

## Out of scope / follow-ups (each the owner's call)

- NetCrypto: a public verifier for the published draft-05 proof shapes, issuer-side pseudonym-signature verification,
  a commitment validator, the -07 profiles (crypto-dotnet; proposed, not opened).
- W3C: a comment on #216/#217 and a new issue for the tag-2 entropy encoding (public spec feedback; the owner's call).
  The W3C `Pseudonym/` and `PseudonymHB/` base vectors' `signer_nym_entropy` carries CBOR tag 2, which §3.2.1 step 6
  forbids; under Decision 3 and the deterministic-encoding rule of PR #105 (one CBOR encoding per proof value, RFC 8949
  §4.2.1) every reader refuses it, as PR #105's plan records for this issue.
- A `RequirePseudonym` option for holder-chosen domains.

## Checklist

- [x] Owner's yes on Decisions 3, 4, 5, 6, 9, 12, 13 and the API sketch (2026-12-17/18; D9 changed to keep the code)
- [x] Fast-forward to #73's head `7109cb9`; copy of the approved plan committed
- [x] Tests (the new test files do not compile on #73's head, where the API does not exist)
- [x] Layout rows, parser and L checks; issuance (raw, key store); base verification; derivation
- [x] Core result, option and reason; pipeline policy
- [x] Docs, sample, PublicAPI, CHANGELOG, fixtures and provenance, RELEASING
- [x] Interop script; AOT smoke
- [x] Merge PR #104 head `85ffb5a`, then PR #105 head `6a6a83e`; the pseudonym layouts go through `ReadComponents`
- [x] Merge PR #105 head `be5f648` (on main `e85f3ff`, #104 merged) as `8eb7a92`: the size preflight counts the
      pseudonym entropy (`8228bb8`, tests first: 4 failed before the fix); `0x07`/`0x09` go through the derived-value
      checks (tests)
- [x] `dataproofs-verify`, `test-proof`, `adversarial-review` (two passes), `claim-audit` on the final head
- [ ] PR (carries #105 at `be5f648`)

## Verification

Local gate on osx-arm64; the final numbers for the PR head go in the PR body.

- At `de247a1` (the PR head): Release build `/warnaserror --no-incremental`, 0 warnings, 0 errors; full test run 0
  failed, 0 skipped (ApiSurface 9, DI 11, COSE 228, JOSE 2,156, Legacy 633, Core 952, RDFC 2,339); ac-6, ac-7, ac-9 exit
  0 (678 public members, 675 covered, 3 allowlisted); all 16 samples exit 0; `git diff origin/main...HEAD --check`
  clean. ac-1, run by me from a scratchpad copy (`npm ci --ignore-scripts`, `GIT_SSH_COMMAND=false`, empty cache,
  `--repo <worktree>`, lockfile unchanged): `verify.mjs`, `holder-binding.mjs` and `pseudonym.mjs` exit 0; each script
  refuses `--repo` followed by another option. ac-12: see below.
- Size preflight, tests first: the four over-limit cases of the new key-store and raw-key tests failed on `8eb7a92`
  (store called; provider called) and pass on `8228bb8`; dropping the entropy from the preflight call makes the same
  four fail again (mutant run by me).

- At `2deaef8` (after the #105 merge): Release build `/warnaserror --no-incremental`, 0 warnings, 0 errors; full test
  run 0 failed, 0 skipped (ApiSurface 9, DI 11, COSE 228, JOSE 2,156, Legacy 633, Core 951, RDFC 2,307). ac-6, ac-7 and
  ac-9 exit 0 (678 public members, 675 covered by samples, 3 allowlisted); all 16 samples exit 0; `git diff
  origin/main...HEAD --check` clean.
- Interop (ac-1), run by a sub-agent from a scratchpad copy (`npm ci --ignore-scripts`, `GIT_SSH_COMMAND=false`, empty
  cache, `--repo <worktree>`), reported: `verify.mjs` 4 disclosures, `holder-binding.mjs` 2 + 1 reveals, `pseudonym.mjs`
  4 .NET reveals verified by Grotto (each refused with a changed claim, `lengthBBSMessages` one less, and another
  `nym_domain`) and 2 Grotto reveals verified by the .NET peer (each refused with a changed claim and another expected
  context); six mutated copies of the script each failed at the intended assertion.
- ac-12, run by a sub-agent on osx-arm64 (not linux-x64), reported: four emits with 64 checks each, the BLS resolver
  legs, compare (29 deterministic values), four cross-verifies with 37 checks each (both pseudonym reveals among them),
  the IL scan and its self-test.
- Revert proof: the new test files do not compile on `7109cb9`, where the API does not exist. The classification rows
  of #73's tests that this change moves (headers `0x06`–`0x09`) fail on the new code until updated.
- Mutation sweep at `2deaef8` (a sub-agent applied 64 mutants one at a time; `tasks/` holds no harness): 56 killed at
  once. The 8 survivors were a Core policy branch (a context without a pseudonym), two capability guards, the
  key-store capability check, the issuer's entropy check before document processing, the pseudonym cap at base
  verification and at derivation, and the expected-context copy; tests added in `1fea725` kill all seven code
  survivors (re-run by me at `1fea725`), and the eighth, an unreachable entropy mapping in the issuer, was removed.
- Per-test durations of the two pseudonym classes (389 tests, 19 s): the slowest is 1.2 s (a 4,097-statement base).

## Adversarial review

Pass 1, by a fresh sub-agent with the diff, the plan, the spec texts and the attack list, at `2deaef8`: no P1, no P2.
Every finding was checked by me on the code; all concern API or text this change adds, so none reproduces on
`6a6a83e`.

| # | Finding | Severity | Introduced? | Disposition |
| --- | --- | --- | --- | --- |
| 1 | `VerifyPseudonymBaseProofAsync` sorted a handle implementing both NetCrypto interfaces as holder-binding state, the sync method as pseudonym state | P3 | yes | Fixed in `1fea725`: the parameter type decides; test with a dual handle |
| 2 | `TryGetProofMetadata` and `Bbs2023Feature` docs named only the earlier features | P3 | yes (made stale) | Fixed |
| 3 | The deterministic-encoding CHANGELOG entry claimed W3C vectors for `0x06`–`0x09` conform | P3 | yes | Narrowed to `0x02`–`0x05` |
| 4 | The direct context verifier does not check the presentation header; the docs did not say so | P3 | yes | Documented; the sample compares the header |
| 5 | The 1 MiB context limit is about 0.75 MiB in practice | P3 | yes | Stated in CHANGELOG and PRD |
| 6 | Derivation read the handle's profile before the context check | P3 | yes | Reordered; test with a throwing profile getter |

Independent claim falsifier at `1fea725` (about 175 sentences): no false statement about behaviour; fixed in
`13f314a`: an empty expected context matched a third-party suite's empty context (now matches nothing, in code, with a
test), three comments attributed NetCrypto's [1, r) entropy rule to the draft, the README cited w3c/vc-di-bbs#216/#217
for the entropy tag too, the PRD said the §13.1.5.3 signature was reproduced under both profiles (pseudonym profile
only), "3 to 4 ms" (measured 2.8–3.3 ms), and two stale neighbours (the W3C fixtures' PROVENANCE, a parser comment).

Pass 2, by a fresh sub-agent at `26edbf6` (the pass-1 fixes, both merges, the preflight and derived-value work): no P1,
no P2. Checked by me on the code before fixing.

| # | Finding | Severity | Introduced? | Disposition |
| --- | --- | --- | --- | --- |
| 1 | `CreateWithProofMessageLimit`'s remark named only holder binding for the 4,096 cap | P3 | yes (made stale) | Fixed in `de247a1` |
| 2 | The suite's class remarks named only holder binding as using holder state | P3 | yes (made stale) | Fixed |
| 3 | The README pseudonym snippet ignored the holder's base check before deriving | P3 | yes | Fixed: present only a credential that verifies, as the holder-binding snippet does |
| 4 | The README/PRD sentence on JOSE key agreement taking private keys as bytes omits the JWK `d` paths (`JweBuilder.BuildEcdh1PuA256Kw`, `JweParser.ParseCompact`) | P3 | no (on `be5f648`) | Different area (JOSE docs); proposed to the owner as a follow-up |
| 5 | The interop scripts took the next option as a missing option's value; `--write-fixture` without a value was found only at the end | P3 | partly (same pattern in #73's script) | Fixed in all three scripts; refusal run by me |
| 6 | PRD: "before anything is signed" (the raw-key path's issuer-key call itself refuses a bad commitment) | P3 | yes | Narrowed to "before any signature is produced or the store is called" |

Claim audit of the text added since `13f314a` (the preflight, derived-value and raw-key-entry-point sentences, the
pass-2 fixes): each is backed by a test named in this plan or by the pass-2 probes (four raw-key overloads; preflight
for both pseudonym issuers on both overloads; derived-value checks on all five derived entry points).

## Review

### PR #106 review, round 1 (review 6411897819 on `2365945`, 2026-12-18T14:09:07Z)

One thorough review, no PR or inline comments. Before the fixes, `origin/main` (`749876e`, PR #105 merged) came in by
merge (`6619f3a`).

**Findings.**

1. P2: the BBS sample's holder-binding and pseudonym sections signed `Unsigned()`, whose `credentialSubject.id` every
   presentation then carried (`toA1`, `toA2`, `toB`, `boundToA`), so verifiers A and B could match the holder whatever
   the pseudonyms.
2. P2: README's pseudonym verifier read `result.ProofResults[0].Pseudonym` without checking `result.Verified`.

**Reproduction on `2365945`'s inputs.** With the new id checks, the sample exits 1 ("FAILED: the holder-bound
presentation carries no subject id and no proof id"); with the pseudonym input put back to `Unsigned()` alone, it fails
at "no pseudonym presentation carries ...". For finding 2 the library already behaved as the reviewer describes; the
new Rdfc test `AFailedDocumentKeepsAPseudonymInItsVerifiedProofsResultSoTheVerifierChecksTheDocument` pins it (a failed
two-proof document whose first result carries a 48-byte pseudonym; an empty proof array; a verified document with two
holders' proofs) and runs the README guard against each.

**Is keeping the parent id expected?** Yes. VC Data Integrity 1.1 §4.7.14, createInitialSelection step 2: "If source
has an id that is not a blank node identifier, set selection.id to its value. Note: All non-blank node identifiers in
the path of any JSON Pointer MUST be included in the selection, this includes any root document identifier."
`CopyNodeKeywords` is unchanged; the behaviour is documented and pinned by
`SelectionKeepsEveryIdOnTheDisclosedPathSoPresentationsToTwoContextsShareThem` (root and subject ids at both contexts,
neither a mandatory pointer; no subject id when no subject claim is disclosed; none for the id-free W3C input).

**Fixes** (`40975f2` tests, `b279d96` sample, `b551d27` README and PRD).

- Sample: the holder-binding and pseudonym sections issue from `AnonymousUnsigned()` (the subject id removed before
  signing), with no proof `id` and only `/issuer` mandatory; `CarriesNoLinkingId` checks the root, the subject and the
  proof for `id` and `@id` on `boundReveal`, `toA1`, `toA2`, `toB` and `boundToA`. The pipeline helper returns a
  result only from a document that verified with one proof. The sample README explains the parent-id rule.
- README: both verifier snippets (pseudonym, and #73's holder binding for the same gap) reject unless the document
  verified with exactly one proof carrying the value; "Check the document, not one proof" says why; "What a pseudonym
  does not hide" lists what stays linkable (claims, mandatory statements, signed proof options, ids and types on the
  path, statement count, revealed indexes, label map; BBS §6.1–6.2.5, DI 1.1 §4.7.14). PRD FR-12 pseudonyms carries the
  same caveat.
- Core test `TheReadmeGuardsRefuseAFailedDocumentAndADocumentWithTwoProofs` (third-party suite): each clause of both
  guards is needed.

**Mutants (each fails without its fix or check).** Sample: subject id kept, proof id kept, root `id` added, subject `@id`
added, pseudonym input only. Guards: each of the pseudonym guard's `Verified` and `Count` clauses and the holder-binding
guard's `Verified` and `Count` clauses removed (Core test); `Count` removed (Rdfc test).

**Adversarial passes.** Pass 1 (fresh sub-agent, the round's delta): no P1, no P2. Pass 2 (the fixes): no P1, no P2.
Each finding re-run by me.

**Gate** (the round's final tree): Release build with `/warnaserror` 0 warnings; 6,331 tests, 0 failed, 0 skipped
(ApiSurface 9, DI 11, COSE 228, JOSE 2,156, Legacy 633, Core 953, RDFC 2,341); ac-6, ac-7, ac-9 (678 members, 675
covered, 3 allowlisted) exit 0; all 16 samples exit 0; `git diff --check` clean.

| # | Finding | Severity | Introduced? | Disposition |
| --- | --- | --- | --- | --- |
| 1.1 | "To keep them unlinkable" ignored the derived proof's statement count, indexes and label map, the same at every verifier for one credential | P3 | yes | Reworded to "limit linkage", values listed, BBS §6.1, §6.2.1–6.2.5 |
| 1.2 | The guard test did not need each clause | P3 | yes | Verified two-holder set (Rdfc) and a refused result carrying a pseudonym (Core) |
| 1.3 | The sample's id check ignored `@id` | P3 | yes | Checks `id` and `@id`; mutant |
| 1.4 | Overclaims: a subject id reaches only presentations disclosing a subject claim; "a result for each proof"; types on the path | P3 | yes | Reworded; control in the selection test |
| 2.1 | "Credentials of one shape fall into a few classes" is false for nested credentials (25 of 25 distinct with 8 blank nodes); overlapping disclosures share labels | P3 | yes | Reworded per BBS §6.2.2 |
| 2.2 | `lengthBBSMessages` counts non-mandatory statements; the proof length needs the indexes too | P3 | yes | Reworded |
| 2.3 | The `RequireHolderBinding` sentence was left after the new paragraph | P3 | yes | Moved back |
| 2.4 | The read-after-`Verified` rule named only the pipeline | P3 | yes | Covers `VerifyProofWithPseudonymContext` |
| 2.5 | The holder-binding guard had no test | P3 | yes | Core test covers both clauses |
| 2.6 | Stale sample text ("the last section", "always reveals ... the subject id"); the holder-binding negative did not check `Verified` | P3 | yes (made stale) | Fixed |

**Not folded in (owner's call).** The README pseudonym guard does not compare `PseudonymContext` with the verifier's
context; the snippet sets `ExpectedPseudonymContext`, which refuses any other context, and the section says to read a
pseudonym only with its context. The sample's raw-key fixture blocks reuse one HMAC key to compare store and raw-key
proof values (pre-existing; the presented credentials use fresh keys).
