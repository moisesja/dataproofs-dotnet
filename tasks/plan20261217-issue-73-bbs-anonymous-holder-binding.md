# Plan — issue #73: bbs-2023 anonymous holder binding, on the Blind BBS draft-05 profile

Branch `feat/issue-73-bbs-anonymous-holder-binding`, worktree from PR #103's head `45a2578` (issue #100, unmerged).
Evidence checked against `origin/main` at `379ab61608d4f27a96151db4767dcfe9ab3cdcb4` (2026-12-17), which is an
ancestor of the branch base. Status: **approved by the owner on 2026-12-17** (answers recorded under Decisions); the
plan gate for #73 and #74 applied because both add public API.

## Owner's intent

From the issue (profile decision 2026-12-11): "Target IETF Blind BBS Signatures draft -05 with BLS12-381 SHA-256.
The W3C HolderBinding fixture remains a reference for the older profile. Its derived proof uses a different challenge
transcript and is incompatible with the draft -05 verifier."

Request: base proof creation with the feature and the holder's `commitment_with_proof`, in the raw-key and key-store
overloads; derivation that takes the holder's secret and blinding value (by reference, per crypto-dotnet#35);
verification through `VerifyProof` and the pipeline; no CBOR or draft type on the public API, and no `featureOption`
string as a type; a result that tells a holder-bound proof from a baseline one.

Done when:
1. A pinned SHA-256 Blind BBS draft-05 holder-binding fixture passes base verification, derivation and derived
   verification, with deterministic base output reproduced where the fixture supplies the inputs.
2. The draft-05 proof profile and its identifier are documented; W3C HolderBinding derived proofs are outside the
   successful verification cases.
3. Negative tests: a wrong holder secret at derivation; a baseline proof where holder binding is required; a
   holder-binding proof with its header rewritten to the baseline one.
4. A second implementation cross-checks the result, as `tasks/check-bbs-interop` does for the baseline.
5. PRD and README describe the feature and its at-risk status.

Issue #74 (pseudonyms) builds on this design; see the last section.

## Evidence

### Current behaviour (at `45a2578`, same code as `origin/main`)

- `Bbs2023ProofValue.IncompatibleHeaderReason` maps third header bytes `0x04`–`0x09` to `UNSUPPORTED_BBS_FEATURE`, so
  the published W3C `HolderBinding/derivedRevealDocument.json` (`u2V0F…`) fails `VerifyProof` and the pipeline with
  that reason (`Bbs2023ConformanceTests.VerificationRecognizesThePublishedHolderBindingFeature`).
  `TryGetProofMetadata` returns false for the W3C `HolderBinding/addSignedSDBase.json` (`u2V0E…`) (spike 2).
  `DeriveProof` refuses a `0xd95d04` base as "not a valid bbs-2023 base proof". No API carries the feature's inputs.
- The `HolderBinding/` vectors and `FeatureInputs/holderSecret.json` are vendored and referenced by no test.
- Baseline derivation already verifies the base signature before deriving (`CreateDisclosureData`, PR #42 review).
- `ProofProblemCodes.UnsupportedBbsFeature`/`UnexpectedProofKind` come from #71 and are unreleased (2.1.0 has
  neither), so their classification can still change in 2.2.0.

### Specification text

**W3C Data Integrity BBS Cryptosuites v1.0, CRD 10 September 2026** (retrieved 2026-12-17, SHA-256
`b61fcd72506d689095ddbf001d338c81e137724584373e00dae65a3a30a441f5`, identical to the pin in
`tests/fixtures/w3c/vc-di-bbs/PROVENANCE.md`):

- §4 (non-normative), Issue 1: "The optional BBS features described in this section, and included in the algorithms
  in this specification, are at risk and will be removed before the finalization of this specification if their
  respective specifications at the IETF do not reach RFC status on the same timeline or if there are not at least
  two independent implementations for each optional feature."
- §4.1: "This feature binds, at the time of issuance, a document with base proof, to a secret, known only to a
  holder, in such a way, that only that holder can generate a revealed document with derived proof that will
  verify." The holder uses "the 'Commitment Computation' operation of [CFRG-Blind-BBS-Signature]"; the issuer "the
  'Blind Signature Generation' operation"; the holder "use[s] their holder_secret as the only 'message' in the
  commited messages array, and supply their secret_prover_blind"; verification uses "the 'Proof Verification'
  operation".
- §3.2.1 step 3: "If featureOption equals "anonymous_holder_binding": 1. Initialize a byte array, proofValue, that
  starts with the BBS base proof header bytes 0xd9, 0x5d, and 0x04. 2. Initialize components to an array with six
  elements containing the values of: bbsSignature, bbsHeader, publicKey, hmacKey, and mandatoryPointers." It lists
  five values; §3.2.2 step 5.2 parses five names, the vendored base has five components, and the editor's draft
  corrected "six" to "five" on 2026-12-16 (w3c/vc-di-bbs#209, commit `9b1f7510`).
- §3.2.2 step 3.2: "If the decodedProofValue starts with the bytes 0xd9, 0x5d, and 0x04, set featureOption to
  "anonymous_holder_binding"."
- §3.2.3 step 2.2: header "0xd9, 0x5d, and 0x05"; "components to an array with elements containing the values of
  bbsProof, compressedLabelMap, mandatoryIndexes, selectiveIndexes, presentationHeader, and lengthBBSMessages."
  (§4.4 Table 4 says "baseline" for this row; §3.2.3 and the vector, six components, win.)
- §3.2.4 step 4: "If the result is not an array of five, six, seven, or eight elements, an error MUST be raised and
  SHOULD convey an error type of PROOF_VERIFICATION_ERROR."
- §3.3.1: "If featureOption is set to "anonymous_holder_binding", "pseudonym", or "holder_binding_pseudonym", the
  commitment_with_proof input MUST be supplied." §3.3.2: "if not supplied, an error MUST be raised and SHOULD convey
  an error type of PROOF_GENERATION_ERROR." §3.3.2 step 4.2: BlindSign "with appropriate key material,
  commitment_with_proof for the commitment_with_proof, bbsHeader for the header, and bbsMessages for the messages".
- §3.3.3: "If featureOption equals "anonymous_holder_binding", the REQUIRED additional inputs are holderSecret and
  proverBlind." §3.3.4 step 2.2: BlindProofGen with PK, signature, header, ph, messages, selective indexes, "The
  holder will also furnish its holder_secret, and the proverBlind ... To be updated when IETF API is finalized."
  Step 3: "set the lengthBBSMessages parameter to the length of the bbsMessages array."
- §3.3.5 step 6.2: "If the featureOption equals "anonymous_holder_binding", initialize verified to the result of
  applying the ProofVerify verification algorithm of [CFRG-Blind-BBS-Signature] using lengthBBSMessages for the "L"
  parameter. To be updated when IETF API is finalized."
- §C.1: `[CFRG-Blind-BBS-Signature]` is **draft-irtf-cfrg-bbs-blind-signatures-02**. The editor's draft at
  `9cfa2e26` (2026-12-16) still cites -02, and no `TestVectors/` file changed since the September snapshot.

**IRTF CFRG Blind BBS Signatures, draft-irtf-cfrg-bbs-blind-signatures-05** (30 October 2026):

- §4.2: interface identifier `ciphersuite_id || BLIND_H2G_HM2S_`; for BLS12-381-SHA-256, §10.1.1:
  `api_id = "BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_BLIND_H2G_HM2S_"`. This plan calls that the **profile identifier**.
- §4.2.1 BlindSign(SK, PK, commitment_with_proof, header, messages), deterministic; §4.1.2 validates the commitment
  and its proof ("if validation_res is INVALID, return INVALID").
- §4.2.4 BlindProofVerify(PK, proof, header, ph, issuer_known_messages_no, disclosed_messages,
  message_disclosures); Deserialization step 1 reads `bbs_proof_len = OS2IP(proof[0..7])`, step 5
  `total_msgs_no = proof_msgs_no - 1`, step 6 `if issuer_known_messages_no > total_msgs_no, return INVALID`.
- §5.5.3: `oct = I2OSP(length(bbs_proof_octs), 8) || bbs_proof_octs || BBS.serialize(C.append(s^))` (8-byte frame).
- §8.1: "the secret_prover_blind MUST remain private by the Prover"; §6.1: the number and indexes of committed
  messages are visible to the verifier.
- **Newer drafts exist.** draft-06 (11 December 2026) and draft-07 (15 December 2026) "Use compact Sigma proofs
  ... for the commitment proof and the presentation proof, with a new proof serialization", and -07 defines new
  ciphersuites `BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_SIGMA-SHAKE128_` (Appendix C). Proofs and commitment proofs of
  -05 and -07 are not interchangeable. BBS per-verifier linkability also has -06 and -07 of the same dates (#74).

### NetCrypto 2.0.0 (already pinned by #101) — spike results

Scratch programs under the scratchpad `i73/` folder, osx-arm64, NetCrypto 2.0.0 from the NuGet cache. The source
read is `OpaqAI/crypto-dotnet` at tag `v2.0.0` (`DefaultBbsCryptoProvider.HolderBinding.cs`,
`native/zkryptium-ffi/src/holder_binding.rs`, `BbsHolderStateRecord.cs`).

API used: `IBbsHolderBindingProvider` (implemented by `DefaultBbsCryptoProvider`): `IsHolderBindingAvailable`,
`CreateHolderBindingSecret()`, `CreateHolderBindingCommitment(IBbsHolderBindingSecret)`,
`SignHolderBinding(sk, commitmentWithProof, messages, header)`,
`VerifyHolderBindingSignature(pk, signature, IBbsHolderBindingCommitment, messages, header)`,
`DeriveHolderBindingProof(pk, signature, IBbsHolderBindingCommitment, messages, revealedIndices, ph, header)`,
`VerifyHolderBindingProof(pk, proof, revealedMessages, revealedIndices, ph, header)`;
`IBbsHolderBindingCommitment.CommitmentWithProof` (144 bytes); `ICapableKeyStore.SignBbsBlindAsync(
KeyBbsBlindSignRequest)` under `KeyStoreAlgorithms.BbsBlindBls12381Sha256`; durable state through
`BbsHolderStateCustody` / `IBbsHolderBindingCustody` over an `IBbsHolderStateStore`.

Spike 1 (32 checks, all passed):
- `SignHolderBinding` with the W3C key, the W3C `commitmentWithProof`, the 23 W3C issuer messages and header equals
  the W3C `bbsSignature` byte for byte (draft-02 and draft-05 issuance agree).
- With the W3C holder secret and prover blind injected through NetCrypto's documented v1 holder-state record format
  (a test `IBbsHolderStateStore`), `VerifyHolderBindingSignature` accepts the W3C signature (and refuses it with one
  message changed); `DeriveHolderBindingProof` from the W3C base gives an 888-byte proof (8 + 272 + 64 + 32·17, frame
  value 880), which `VerifyHolderBindingProof` accepts and refuses with a changed presentation header or BBS header.
- The W3C draft-02 derived `bbsProof` (880 bytes) is refused, raw and inside an 8-byte frame.
- Header-rewrite attack: baseline `VerifyProof` over holder-binding proof bytes returns false.
- Wrong holder state: `VerifyHolderBindingSignature` returns false for another holder and for another issuance of
  the same secret; `DeriveHolderBindingProof` with the wrong state **does not throw** (1,016-byte proof), and that
  proof does not verify.
- Zero revealed issuer messages (mandatory-only disclosure) and zero issuer messages (all-mandatory credential,
  344-byte proof) sign, derive and verify.
- Handles from one provider instance, and custody handles, work with another instance (NetCrypto checks the handle's
  implementation type, not the instance). A disposed handle throws `ObjectDisposedException`.
- `MaxProofMessageCount` counts issuer messages only: 22 refuses and 23 accepts a 23-message proof. Signing 4,097
  issuer messages throws `ArgumentOutOfRangeException` (the profile caps at 4,096 whatever the configured limit).
- Commitment of 143 or 0 bytes: `ArgumentException` (param `commitmentWithProof`); a tampered one: `ArgumentException`
  "The holder commitment or its proof is invalid." Key store with a tampered commitment: `ArgumentException`
  (param `request`); with the baseline algorithm id: `KeyStoreException`.
- The key store's blind signature equals the raw-key one for the same inputs (deterministic) and verifies on a
  reopened custody handle.
- Timings, mean of 10 (23 messages / 200 messages): holder-binding sign 12.7 / 91.0 ms, verify-signature 13.3 / 92.3
  ms, derive 18.6 / 128.2 ms, verify-proof 14.8 / 95.3 ms; baseline sign 12.1 / 90.8, verify 12.3 / 91.4, derive 16.7
  / 124.0, verify-proof 13.3 / 87.2. Proof 888 vs 816 bytes at 23 messages.

Spike 2 (full stack, existing suite code): over `FeatureInputs/license.json` with the two VDL contexts supplied by a
test loader, the baseline transform gives the same `bbsHeader`, `publicKey`, `hmacKey` and `mandatoryPointers` as
the W3C HolderBinding base. Repacked with header `0x04` and the `SignHolderBinding` signature, the `proofValue`
equals `HolderBinding/addSignedSDBase.json` byte for byte. The W3C derived vector's non-cryptographic components
(label map, mandatory indexes `[0,1,2,5,6,8,9]`, selective indexes `[0,1,5,7,10,16]`, header `113377aa`,
`lengthBBSMessages` 23) are profile-independent and can be asserted exactly; only `bbsProof` differs.

Spike 4: running `SignHolderBinding` with a throwaway BLS key over an empty message list accepts a valid commitment
and refuses a tampered one with the same `ArgumentException`, in 3.05 ms (key generation 0.12 ms).

NetCrypto 2.0.0 gaps, stated precisely:
- No public check of a commitment without a signing key (only `SignHolderBinding` / `SignBbsBlindAsync` validate).
- No issuer-side verification of a blind signature: `VerifyHolderBindingSignature` needs the holder's live state, so
  the key-store path cannot check what the store returns the way the baseline key-store path does (issue #44).
- No import of a known holder secret and blind except by writing a v1 holder-state record (fine for tests only).
- Only the draft-05 profile; no draft-07, no draft-02 presentation.

### Second implementation

- Digital Bazaar: `@digitalbazaar/bbs-2023-cryptosuite` 2.0.1 (latest, 2024-08-26; pinned by the interop check) has
  no optional-feature code. `@digitalbazaar/bbs-signatures` 3.1.0 (2026-06-02) implements blind signatures from
  `draft-kalos-bbs-blind-signatures-03` (README), pre-draft-05: no 8-byte proof frame.
- Grotto (`Wind4Greg/grotto-bbs-signatures`, by the W3C spec's editor): `lib/BlindBBS.js` produced the Blind BBS
  draft vectors. Commits up to `98bcb8f1` (2026-12-04) carry fixtures equal to draft-05 §10.1.3.2
  (`commitmentWithProof` `a15c0dba015a5e68…`); `0cc89710` (2026-12-11) moved to -06 and `d7f38f08` (2026-12-15) to -07
  Sigma ciphersuites. npm has only 0.1.5 (2024), so a pin is a GitHub commit. It is a primitive library, not a
  bbs-2023 cryptosuite.
- zkryptium 0.9.0 is the implementation inside NetCrypto, so it is not a second implementation.
- **Not yet run:** a cross-check script (NetCrypto proofs verified by Grotto `98bcb8f1` and the reverse) was
  written in the scratchpad, but running the third-party package in this session was refused by the session's
  permission policy. It needs the owner's approval before it runs (Decision 11).

## Decisions

**Owner's answers (2026-12-17, relayed by the milestone orchestrator).** "yes, keep them in 2.2.0 on draft-05 and run
Grotto. I don't want another netcrypto release at this time". Decisions 0–11 are approved as recommended, including
the `[Experimental]` marker and the RELEASING.md rule (Decision 2) and the GitHub-pinned Grotto dev dependency in the
`ac-1` job, pinned by full commit SHA and installed with `--ignore-scripts` (Decision 11). No new NetCrypto release:
its 2.0.0 gaps (no commitment check without a key, no issuer-side check of a holder-binding signature, no raw
holder-secret import, draft-05 only) are given, documented as limitations where callers need them, and the
crypto-dotnet follow-ups stay proposals.

0. **Version: 2.2.0, a minor (strike if wrong).** Every change adds public API; nothing public is removed or changed.
   The accept-set widens: `0xd95d05` derived proofs now verify, and `TryGetProofMetadata` parses `0xd95d04`/`0xd95d05`.
   Under RELEASING's re-pin rule ("the draft the previous release pinned") nothing is narrowed: 2.1.0 refused every
   `0x04`–`0x09` proof. CHANGELOG under `## [Unreleased]`; `DataProofsVersion` unchanged.

1. **Profile: Blind BBS draft-05, BLS12-381-SHA-256, api_id `BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_BLIND_H2G_HM2S_`,
   one HASH-flagged holder message always hidden, every issuer message HASH-flagged** (NetCrypto 2.0.0's
   `IBbsHolderBindingProvider`). New evidence for the owner: -06 and -07 were published on 11 and 15 December with
   incompatible Sigma proofs, the only active second implementation (Grotto) moved to -07, and the W3C editor's
   draft still cites -02. Recommendation: proceed with -05, since it is the only profile available without a new
   dependency, and pair it with Decision 2.
   - Wait for a NetCrypto -07 profile: lost for now; it moves #73 and #74 out of 2.2.0 and depends on another repo.
   - Implement -02 to match the W3C vectors: lost; NetCrypto ships no -02 presentation and the owner chose -05.

2. **Mark the holder-binding API `[Experimental]` and exempt its wire profile in RELEASING.md.** Use
   `System.Diagnostics.CodeAnalysis.ExperimentalAttribute` with one diagnostic id (for example `DPD0001`, URL to the
   README section) on every new `Bbs2023Cryptosuite` holder-binding member. Add a RELEASING rule that the
   holder-binding profile (headers `0xd95d04`/`0xd95d05`, which `VerifyProof` also accepts) may change in a minor
   with a CHANGELOG entry. Without it, moving to -07 later changes emitted bytes that were spec-conformant under the
   pinned draft and refuses -05 proofs, which is a major under RELEASING's emitted-output and accept-set rules.
   Cost: callers add one suppression; samples and tests need `#pragma`/`NoWarn`; one RELEASING paragraph.
   - No marker: lost; it turns the expected draft move into a major.
   - Defer the feature until the W3C or IETF profile settles: lost; the issue is in the 2.2.0 milestone and
     credentials-dotnet#66 is waiting.

3. **Wire format: the W3C layouts with the draft-05 proof inside.** Base `0xd95d04` with five components, as the
   baseline. Derived `0xd95d05` with exactly six components; `bbsProof` is the draft-05 proof octets, 8-byte frame
   included. No profile identifier on the wire (the W3C format has no slot); README and PRD name the profile. The
   verifier requires `lengthBBSMessages` to equal the issuer-message count the proof implies
   (revealed + (|bbsProof| − 344)/32) and refuses a mismatch as a malformed proof value. NetCrypto infers L from the
   proof length, so an unchecked field would be unauthenticated and a second spelling of the same proof would verify.
   The parser also checks the frame (`OS2IP(proof[0..7]) = |bbsProof| − 8`), the minimum length 344 and that every
   selective index is below `lengthBBSMessages`.
   - Private header bytes for draft-05: lost; it leaves the W3C dispatch and no peer could read it.
   - Omit `lengthBBSMessages`: lost; §3.2.3 step 2.2.2 and the vector carry it.
   - Carry it without the check: lost; malleable.

4. **API shape: per-feature named methods; holder state as NetCrypto's `IBbsHolderBindingCommitment`** (sketch below).
   The method name selects the feature, so no `featureOption` string or enum is an input, and a wrong combination
   (holder state for a baseline base) does not compile. The holder makes the secret and commitment with NetCrypto
   directly, in memory or through `BbsHolderStateCustody` (durable, by reference, as crypto-dotnet#35 resolved).
   - Overload `CreateBaseProofAsync`/`DeriveProof` with an extra parameter: lost; PR #88/#90 kept method groups to one
     candidate, and a holder-binding call would read as baseline plus a byte blob.
   - One feature-options object (feature + inputs): lost; it needs runtime checks of which inputs go with which
     feature, which the method name makes static.
   - A dataproofs wrapper around the holder state: lost; it duplicates NetCrypto custody and adds surface.

5. **Verifier result and policy in Core.** `ProofVerificationResult.HolderBindingProven` (true only for a verified
   holder-binding derived proof, or a holder-binding base verified with the holder's state);
   `ProofVerificationOptions.RequireHolderBinding`, applied to every proof by both pipeline entry points after the
   presentation-header policy, refusing with `PROOF_VERIFICATION_ERROR` and the new reason
   `ProofProblemCodes.HolderBindingRequired = "HOLDER_BINDING_REQUIRED"`. Direct suite callers read the flag. The
   docs pair `RequireHolderBinding` with a fresh `ExpectedPresentationHeader`, because holder binding proves knowledge
   of the secret, not freshness or identity.
   - Flag only: lost; a verifier that forgets to read it accepts a baseline proof (fail-open by omission).
   - Also a direct `VerifyProofRequiringHolderBinding`: lost; reading one bool needs no method.

6. **Derivation verifies the blind signature with the holder's state first** (`VerifyHolderBindingSignature`), as
   baseline derivation verifies the base signature (PR #42). A wrong holder secret, another issuance's state, or a
   changed base is a `ProofGenerationException` and no proof is emitted. Measured cost: about one verification
   (13 ms at 23 messages, 92 ms at 200). Without it NetCrypto emits a proof that cannot verify (spike 1).

7. **Key-store issuance:** `SignBbsBlindAsync` with `KeyStoreAlgorithms.BbsBlindBls12381Sha256`, store calls and
   copies as in #44. Before the store is called, the commitment is validated with `SignHolderBinding` under a
   throwaway key over no messages (3 ms), so an invalid commitment is a `ProofGenerationException` before any store
   call, which keeps #44's "input faults before store faults". The returned blind signature can only be checked for
   length (80 bytes), because NetCrypto 2.0.0 has no issuer-side blind verification. The docs say the holder detects
   a bad signature on receipt (`VerifyHolderBindingBaseProof`). Propose NetCrypto follow-ups: a commitment validator
   and issuer-side blind-signature verification (then drop the throwaway-key step).
   - Let the store refuse an invalid commitment: lost; it becomes an `ArgumentException` on `request`, after the
     store is called, indistinguishable from other request faults.

8. **Feature/kind classification.** New reason `ProofProblemCodes.UnexpectedBbsFeature = "UNEXPECTED_BBS_FEATURE"`,
   the feature sibling of `UNEXPECTED_PROOF_KIND`:

   | Entry point | `0x02` | `0x03` | `0x04` | `0x05` | `0x06`–`0x09` |
   | --- | --- | --- | --- | --- | --- |
   | `VerifyProof`, `VerifyProofWithPresentationHeader`, pipeline | `UNEXPECTED_PROOF_KIND` | baseline | `UNEXPECTED_PROOF_KIND` | holder binding | `UNSUPPORTED_BBS_FEATURE` |
   | `VerifyBaseProof(Async)` | baseline | `UNEXPECTED_PROOF_KIND` | `UNEXPECTED_BBS_FEATURE` | `UNEXPECTED_PROOF_KIND` | `UNSUPPORTED_BBS_FEATURE` |
   | `VerifyHolderBindingBaseProof(Async)` | `UNEXPECTED_BBS_FEATURE` | `UNEXPECTED_PROOF_KIND` | holder binding | `UNEXPECTED_PROOF_KIND` | `UNSUPPORTED_BBS_FEATURE` |
   | `DeriveProof(ById)` / `DeriveHolderBindingProof` | `ProofGenerationException` naming the right method for the other feature's base | | | | |

   - Reuse `UNSUPPORTED_BBS_FEATURE` for a mismatch: lost; it would call a supported feature unsupported.

9. **Metadata:** `Bbs2023ProofMetadata.Feature` and a new enum `Bbs2023Feature { Baseline, HolderBinding }` (#74
   appends `Pseudonym`, `HolderBindingPseudonym`); `TryGetProofMetadata` parses `0x04`/`0x05`.
   - A `bool IsHolderBound`: lost; it does not extend to #74.

10. **Message limit (#75).** Holder-binding verification counts issuer (non-mandatory) messages only, revealed +
    undisclosed, excluding the holder secret and the blind, against `CreateWithProofMessageLimit`'s limit, which is
    how NetCrypto counts (spike: 22 refuses, 23 accepts). NetCrypto 2.0.0 caps the profile at 4,096 issuer messages
    for signing, derivation and verification even with `int.MaxValue`, so issuance over more non-mandatory
    statements is a `ProofGenerationException`. Documented; nothing to choose.

11. **Fixtures and interop.**
    - Vendor the two contexts the W3C license credential needs (`https://w3id.org/vdl/v1` → 4,187 bytes, SHA-256
      `b069d7ad…28d6`; `https://w3id.org/vdl/aamva/v1` → 2,205 bytes, SHA-256 `7a6060ae…60eb`) as test fixtures with
      provenance, loaded only by a test document loader.
    - Known-answer path: holder-binding issuance from the W3C inputs reproduces `HolderBinding/addSignedSDBase.json`
      byte for byte (raw key and key store); the W3C holder state, injected through NetCrypto's v1 record format in a
      test store, verifies that base; derivation with `licenseSelective.json` and header `113377aa` matches every
      non-cryptographic component of the W3C derived vector and verifies.
    - A draft-05 reveal document generated once by this implementation is committed as a pinned regression fixture
      (provenance: generator, inputs, commit) and verifies.
    - The W3C draft-02 derived vector is refused with `CRYPTOGRAPHIC_VERIFICATION_FAILED`.
    - Interop: add Grotto at a pinned pre-Sigma commit (`98bcb8f1` or the last commit whose fixtures equal draft-05
      §10, confirmed by its own tests) as a git dev dependency of `tasks/check-bbs-interop`, and a holder-binding
      script that uses the pinned `@digitalbazaar/di-sd-primitives` 3.3.0 for the bbs-2023 verify data. Both
      directions: Grotto verifies .NET reveals; Grotto acts as holder (commit, derive) against a .NET-issued base and
      .NET verifies. **Needs the owner's approval to run third-party JS**, refused in this session. Cost about half a
      day; CI's `ac-1` would fetch a GitHub tarball.
    - Primitive-level check only: lost; it leaves the bbs-2023 layer unchecked. No interop: fails Done-when 4.

## Public API sketch

All new members on `DataProofsDotnet.Rdfc.DataIntegrity.Bbs2023Cryptosuite` carry `[Experimental]` if Decision 2 is
accepted.

```csharp
// Issuer (spec §3.3.1–3.3.2, featureOption "anonymous_holder_binding")
public Task<DataIntegrityProof> CreateHolderBindingBaseProofAsync(
    JsonElement unsecuredDocument, DataIntegrityProof proofOptions,
    ReadOnlyMemory<byte> bbsPrivateKey, ReadOnlyMemory<byte> hmacKey,
    IReadOnlyList<string> mandatoryPointers, ReadOnlyMemory<byte> holderCommitment,
    CancellationToken cancellationToken = default);
public Task<DataIntegrityProof> CreateHolderBindingBaseProofAsync(       // key stays in the store (#44)
    JsonElement unsecuredDocument, DataIntegrityProof proofOptions,
    ICapableKeyStore keyStore, string alias, KeyInstanceId instanceId,
    ReadOnlyMemory<byte> hmacKey, IReadOnlyList<string> mandatoryPointers,
    ReadOnlyMemory<byte> holderCommitment, CancellationToken cancellationToken = default);

// Holder: check the received base (§4.1, Blind BBS §4.2.2), then derive (§3.3.3–3.3.4)
public DocumentVerificationResult VerifyHolderBindingBaseProof(
    JsonElement securedDocument, PublicKeyMaterial verificationMethodKey,
    IBbsHolderBindingCommitment holderCommitment, ProofVerificationOptions? options = null);
public Task<DocumentVerificationResult> VerifyHolderBindingBaseProofAsync(
    JsonElement securedDocument, IVerificationMethodResolver resolver,
    IBbsHolderBindingCommitment holderCommitment, ProofVerificationOptions? options = null,
    CancellationToken cancellationToken = default);
public JsonElement DeriveHolderBindingProof(
    JsonElement securedBaseDocument, IReadOnlyList<string> selectivePointers,
    ReadOnlyMemory<byte> presentationHeader, IBbsHolderBindingCommitment holderCommitment,
    string? proofId = null);                                  // null: the unique holder-binding base, as #69

public bool IsHolderBindingAvailable { get; }                 // AC-6 capability, without throwing

// Verifier: no new method. VerifyProof, VerifyProofWithPresentationHeader and the pipeline dispatch 0xd95d05.

// Metadata (Rdfc)
public enum Bbs2023Feature { Baseline = 0, HolderBinding = 1 }
public Bbs2023Feature Bbs2023ProofMetadata.Feature { get; }

// Core
public bool ProofVerificationResult.HolderBindingProven { get; init; }
public bool ProofVerificationOptions.RequireHolderBinding { get; init; }
public const string ProofProblemCodes.HolderBindingRequired = "HOLDER_BINDING_REQUIRED";
public const string ProofProblemCodes.UnexpectedBbsFeature = "UNEXPECTED_BBS_FEATURE";
```

Holder side, with NetCrypto only:

```csharp
IBbsHolderBindingProvider bbs = new DefaultBbsCryptoProvider(BbsCiphersuite.Bls12381Sha256);
using var secret = bbs.CreateHolderBindingSecret();                  // once per wallet
using var issuance = bbs.CreateHolderBindingCommitment(secret);      // once per credential
// send issuance.CommitmentWithProof (144 bytes) to the issuer; keep the handle (or use BbsHolderStateCustody)
var check = suite.VerifyHolderBindingBaseProof(received, issuerKey, issuance);
var reveal = suite.DeriveHolderBindingProof(received, selective, challenge, issuance);
```

Contracts: inputs copied first, as every entry point does (document, then the other inputs, pointers by
enumeration). A commitment that is not 144 bytes or whose proof NetCrypto refuses, more than 4,096 non-mandatory
statements, a holder state that does not verify the base, or the other feature's base: `ProofGenerationException`.
Null arguments: `ArgumentNullException`. A disposed holder handle: `ObjectDisposedException`; a holder handle from
another implementation: `ArgumentException` (both NetCrypto's, documented). Holder binding unavailable:
`BbsUnavailableException`, before any store call. Store exceptions propagate as in #44. RS0026 suppression on the
two `CreateHolderBindingBaseProofAsync` overloads with #44's justification.

Shared enforcement points: one feature-aware proof-value layout table (header pair, component count, BBS proof
framing) used by every parse; one verify-data path for both features, which differ only in the BBS call and the
`lengthBBSMessages` check; one base-input computation for issuance, base verification and derivation; the #75
budget check with a per-feature message count.

## Composition with existing features

- **Presentation header (#67):** holder-binding derivation takes it; verification returns it; `ExpectedPresentationHeader`
  and `VerifyProofWithPresentationHeader` apply unchanged.
- **Base verification (#68):** a separate holder-binding verifier, because only the holder can verify a blind
  signature; same option checks, key match, single-proof rule and failure classification. Plain `VerifyBaseProof`
  reports `UNEXPECTED_BBS_FEATURE` for a holder-binding base.
- **Proof sets (#69):** each derive method counts only its own feature's base header (`u2V0C` / `u2V0E`), so a set
  with one base of each feature selects per method; `proofId` as in `DeriveProofById`.
- **Mandatory-only disclosure and all-mandatory documents (#70):** both work under the profile (spike 1: zero
  revealed issuer messages, and zero issuer messages, 344-byte proof).
- **Provider configuration (#75):** Decision 10. `CreateWithProofMessageLimit`'s provider is a
  `DefaultBbsCryptoProvider`, so holder binding is available on it.
- **Key custody (#44):** Decision 7. **Reasons (#71):** Decision 8. **DI registration:** unchanged (`AddBbs2023`).
- **AOT (ac-12):** add a holder-binding round trip to `tasks/aot-smoke`.

## Test plan (tests first; each proven to bite with the `test-proof` skill)

- Known-answer: byte-exact base from the W3C inputs (both overloads); W3C holder state verifies it (direct and
  resolver); derived components equal the W3C vector except `bbsProof`; the pinned draft-05 reveal verifies (direct,
  `VerifyProofWithPresentationHeader`, both pipeline entry points) with `HolderBindingProven` true.
- Issue negatives: wrong holder secret, another issuance of the same secret, and a changed base at derivation are each
  a `ProofGenerationException` with no NetCrypto proof generated; a baseline proof with `RequireHolderBinding` gets
  `HOLDER_BINDING_REQUIRED` on both pipeline entry points (positive control: the same proof verifies without the
  option); a holder-binding proof rewritten to `0x03` (sixth component dropped) and a baseline proof rewritten to
  `0x05` (L appended) fail with `CRYPTOGRAPHIC_VERIFICATION_FAILED`.
- Wire guards, each with a positive control: `lengthBBSMessages` ±1 (verifies without the check); five or seven
  components; frame value ≠ length − 8; length below 344 or not 344 + 32n; a selective index ≥ L.
- Classification table of Decision 8 at every entry point; the W3C draft-02 derived vector refused.
- Issuance: commitment of 0/143/145 bytes and a tampered one (raw key; key store with zero store calls); a store
  signature of 79 bytes; `BbsUnavailableException` before store calls; the profile cap mapped to
  `ProofGenerationException` (provider substitute); input-copy and cancellation tests mirroring #44/#62.
- Holder state: in-memory and custody handles; disposed handle; foreign handle implementation.
- Budget: limit L accepts and L − 1 refuses, direct and pipeline.
- Revert proof on `45a2578`; mutants for every guard (L check, dispatch, `RequireHolderBinding`, derive-time verify,
  commitment pre-validation, classification); masked-test check per lessons 2026-12-06.
- Interop (Decision 11) and AOT smoke.

## Docs

- `dataproofs-prd.md`: FR-12 scope sentence (baseline plus anonymous holder binding), a new "FR-12 anonymous holder
  binding (issue #73)" paragraph (profile and identifier, at-risk status, wire, verification and issuance contracts,
  the 4,096 cap, the issuer's inability to check a stored blind signature), FR-3 (`RequireHolderBinding`, the two
  reasons), §12.3 pin note; fix FR-12's stale "NetCrypto 1.9.1" in the same edit.
- `README.md`: a "Bind a BBS credential to its holder" section with at-risk status, profile identifier,
  incompatibility with the W3C HolderBinding derived vector, and holder/issuer/verifier snippets.
- `CHANGELOG.md` `[Unreleased]`: Added (API, verification of `0xd95d05`), Changed (reason classification of
  `0x04`/`0x05`; `TryGetProofMetadata` now parses them).
- `PublicAPI.Unshipped.txt` (Core, Rdfc); the BBS sample gains the holder-binding flow (ac-9); `tasks/check-bbs-interop`
  README; fixture PROVENANCE for the contexts and the generated reveal; `RELEASING.md` if Decision 2 is accepted.

## Risks

- Draft churn: -06/-07 already supersede -05, the W3C draft cites -02 and the feature is at risk. Holder-bound
  credentials issued under this profile will not verify with a -07 implementation. Decision 2 limits the SemVer cost.
- Interop evidence is partial: Grotto is a primitive library at a pre-Sigma GitHub commit, glued to Digital Bazaar's
  selection primitives by a script; no independent bbs-2023 holder-binding implementation at -05 exists.
- Known-answer tests depend on NetCrypto's v1 holder-state record format (documented as readable by later versions).
- The issuer cannot check a key store's blind signature with NetCrypto 2.0.0.
- Holder-binding derivation costs about one extra verification; the profile caps at 4,096 issuer messages.

## How #74 builds on this

- Same shape: named methods per feature (`CreatePseudonymBaseProofAsync` ×2 with caller-supplied issuer entropy,
  `DerivePseudonymProof` taking NetCrypto's `IBbsPseudonymCommitment` and the verifier context), the same
  verify-before-derive step (NetCrypto's `VerifyAndFinalizePseudonym`), the same layout table (`0x06`–`0x09` rows,
  `signer_nym_entropy`, `nym_domain`, `pseudonym`, `lengthBBSMessages`), `Bbs2023Feature` gains two members, Core
  gains an expected verifier context and a `Pseudonym` result, and `HolderBindingProven` is true for
  `holder_binding_pseudonym`. The `[Experimental]` marker and RELEASING rule cover it too.
- The same draft question applies: NetCrypto 2.0.0 ships per-verifier linkability -05; -06/-07 exist; the W3C
  snapshot and vectors disagree (#216/#217).

## Out of scope / follow-ups (each the owner's call)

- NetCrypto: a commitment validator, issuer-side blind-signature verification, the -07 profiles (crypto-dotnet;
  proposed, not opened).
- Durable holder-state guidance beyond pointing at NetCrypto custody.

## Checklist

- [x] Owner's yes on Decisions 0–11 and the API sketch (2026-12-17)
- [x] Copy of the approved plan committed; tests first (they do not compile on `45a2578`: the API is new)
- [x] Layout table, verify dispatch and L check; issuance (raw, key store); base verification; derivation
- [x] Core result, option and reasons; pipeline policy
- [x] Docs, sample, PublicAPI, CHANGELOG, fixtures and provenance
- [x] Interop script (approved and run); AOT smoke
- [x] `dataproofs-verify`, `test-proof`, `adversarial-review` (two passes), `claim-audit`
- [x] Merged #103's new head `f1ef6e7` (merge, PRD conflict resolved)
- [ ] PR (carries #103 at `f1ef6e7`)

## Verification

Local gate on osx-arm64; the final numbers are recorded in the PR body for its head.

- At `935ce55`: Release build of the solution with `/warnaserror --no-incremental`, 0 warnings, 0 errors; full test
  run 5,662 passed, 0 failed, 0 skipped (ApiSurface 9, DI 11, COSE 228, JOSE 2,156, Legacy 633, RDFC 1,682, Core 943).
  The feature's own tests are `Bbs2023HolderBindingTests` (68) and `HolderBindingPipelineTests` (5); the whole branch
  diff passes `git diff --check`.
- At `935ce55`: ac-6 dependency hygiene, ac-7 API surface scan and ac-9 samples coverage exit 0 (665 public members, 662 covered,
  3 allowlisted); all 16 samples run to exit 0, the BBS sample's holder-binding section included.
- ac-1 interop at `ab6acbd`, run from a scratchpad copy with its own `node_modules` and `--repo <worktree>`: the
  existing check verifies 4 .NET disclosures; `holder-binding.mjs` verifies 2 .NET holder-binding reveals with Grotto
  and refuses each with a changed claim or `lengthBBSMessages` one less, and the .NET peer verifies a Grotto draft-05
  reveal with holder binding required and refuses it with a changed claim. `npm ci --ignore-scripts` installed the
  Grotto git pin with SSH disabled (`GIT_SSH_COMMAND=false`, empty cache).
- ac-12 at `ab6acbd` (osx-arm64 for linux-x64): the four emits (59 checks each, the holder-binding round trip among
  them), the BLS resolver legs, compare (29 deterministic values identical across 4 reports), the four cross-verifies
  (35 checks each, the holder-binding reveal among them) and the IL scan with its self-test passed.
- Revert proof: the new test files do not compile against `45a2578`, where the API does not exist. Each pass-1 fix's
  tests failed on `3e99dd7` (4 failures) and passed after it.
- Mutation sweep at `ab6acbd`, each guard removed alone in a scratch worktree, targeted tests run: 23 of 23 mutants
  killed (the frame check, the `lengthBBSMessages` equality, the selective-index bound, the verify dispatch, the
  `HolderBindingProven` flag, the pipeline policy, the derive-time signature check, the key-store commitment pre-check,
  the commitment length, the `UNEXPECTED_BBS_FEATURE` reason, the derive feature message, per-feature base selection,
  both capability guards, the baseline exemptions from the cap at base and derived verification, the cap bound, the
  issuance cap, the store signature length, the holder-state fault wrapper, the holder base signature check, and the
  derived parser's feature). The six-component count check is partly redundant with the CBOR reader, which also refuses
  a five- or seven-element array; it was not mutated alone.

## Adversarial review

Two passes by fresh sub-agents with the diff, the spec sections and the attack list, not my conclusions. Every finding
below was re-run by me on head; base behaviour was re-run on `45a2578` where it matters.

Pass 1 (on `3e99dd7`): no forgery, policy bypass or unbounded work found. Fixed in `01e59bb`:

| # | Finding | Severity | Introduced? | Disposition |
| --- | --- | --- | --- | --- |
| 1 | A `0xd95d05` proof made `VerifyProof` and the pipeline throw `BbsUnavailableException` on a provider without holder binding (base: `UNSUPPORTED_BBS_FEATURE` result) | P2 (contract) | yes | Fixed: `UNSUPPORTED_BBS_FEATURE` result when the library is present without holder binding; tests on NetCrypto's provider shape |
| 2 | Holder base verification over 4,096 statements reported "failed unexpectedly (ArgumentOutOfRangeException)"; a configured limit above 4,096 reported `CRYPTOGRAPHIC_VERIFICATION_FAILED` | P3 | yes | Fixed: the cap is reported, and bounds the configured limit for holder-binding proofs |
| 3 | `TryGetProofMetadata` XML said "baseline" only | P3 | yes | Fixed |
| 4 | PRD said only bbs-2023 sets `HolderBindingProven` (a third-party suite can) | P3 | yes | Narrowed |
| 5 | README opening absolute ignored replay | P3 | yes | Narrowed to "only a holder who knows the secret can derive" |
| 6 | "cannot be imported as bytes" (custody records can carry them) | P3 | yes | Narrowed |
| 7 | Disposed handle "throws from both base verifiers" (only at the signature check) | P3 | yes | Narrowed |

Pass 2 (on the fixes, `ec288c7`): no P1 or P2. Fixed in `ab6acbd`: four test gaps (the no-library guard, NetCrypto's
own provider shape, and that the cap limits neither baseline base nor baseline derived verification; each now killed by
a test, see the sweep); doc corrections on when `UNSUPPORTED_BBS_FEATURE` stands for a host capability, the cap's scope
(derived-proof verification), `int.MaxValue` and the holder-binding cap, `IsHolderBindingAvailable`, the `VerifyProof`
summary, derivation's input faults before the signature check, and `TryGetProofMetadata`'s remark; the base cap check
now yields to a host's capability error. Noted, unchanged: on a host whose library lacks holder binding, a holder-binding
reveal that canonicalization would refuse for data loss reports `UNSUPPORTED_BBS_FEATURE` instead, since the capability
check runs first, as for the unimplemented `0x06`–`0x09` headers.

Decisions that moved with the evidence (Decision 3's checks, tie-breaker: refuse earlier with the parser's message):
the published W3C draft-02 derived proof and a holder-binding proof rewritten to `0x03` as is fail as malformed proof
values (no 8-byte frame, or a length that is not a baseline proof's), not with `CRYPTOGRAPHIC_VERIFICATION_FAILED`;
framed as draft-05 frames it, or with the frame removed, they reach the verifier and fail there. The pinned derived
fixture is Grotto's, not this implementation's (stronger: it is the other direction of the cross-check). Public API
shapes are as sketched; nothing public changed shape during implementation.

## Claim audit

An independent falsifier checked about 150 added or edited sentences at `ab6acbd` against code, probes, the specs,
`gh api` and the NetCrypto package. Nine did not hold and were corrected in `935ce55`:

| Claim | File | Kind | Evidence | Verdict |
| --- | --- | --- | --- | --- |
| Grotto's fixtures "equal draft-05 §10.1" | interop README, fixture PROVENANCE, script, PRD | citation | Grotto's proof001 challenge `4c6123f6…` vs the draft's `269fee12…`; commitments and signatures equal; Grotto `ef7907b` (2026-11-02) changed the challenge | narrowed: §10.1.1–10.1.4 equal, proofs follow Grotto's correction, NetCrypto agrees with Grotto both ways |
| "the last commit before its move to -06/-07" | interop README | citation | `gh api commits?path=lib/BlindBBS.js`: `98bcb8f`, then `0cc8971` | narrowed to the last commit changing `lib/BlindBBS.js` |
| VDL contexts loaded "only" by the test | vdl PROVENANCE | absolute | the peer and the script load them too | narrowed |
| `RequireHolderBinding` refuses "any other proof" with that reason | README | absolute | a failing proof keeps its own result (`HolderBindingVerification`) | narrowed to proofs that verify |
| "Only the holder's secret and blind verify" a blind signature | README, XML, sample README | mechanism | draft-05 §5.2/§4.3.3: the commitment point suffices mathematically | scoped to NetCrypto 2.0.0 |
| `HolderBindingProven` "false for every other result" | XML | absolute | `HolderBindingPipelineTests` third-party suite | narrowed |
| Node 20.6 or later | interop README | platform | lockfile engines up to `>=22` | Node 22 or later |
| RELEASING: "members it added to non-experimental types"; profile accepted by "`VerifyProof` and the pipeline" | RELEASING | scope | `Bbs2023Feature` is a new type; `VerifyProofWithPresentationHeader` too | corrected |

The remaining claims held, among them: the six `[Experimental("DPD0001")]` members; the byte-exact W3C base; the
CRD's §3.2.1 "six elements" and the editor's draft correction (`9b1f7510`); draft-05's 144-byte commitment and 8-byte
frame; drafts -06 and -07 dates; NetCrypto's 4,096 cap and its missing commitment check, issuer-side check and raw
import; all five shipped native libraries exporting the holder-binding symbols; the fixture hashes; and the commitment
pre-check cost (2.6–3.1 ms measured on osx-arm64).

## Review

PR [#104](https://github.com/moisesja/dataproofs-dotnet/pull/104), opened at `7109cb9` and brought onto `main` at
`281c76a` by merge (`85ffb5a`) after #103 merged.

### PR #104 review, round 1 (review 6404327216 on `85ffb5a`, 2026-12-18T03:37:48Z)

One thorough review, one P2 and three P3; no PR or inline comments. Each finding reproduced on `85ffb5a` before fixing.

| # | Finding | Reproduction | Fix | Proof |
| --- | --- | --- | --- | --- |
| P2 | The key-store overloads called `GetInfoAsync` and signed a base proof whose `proofValue` would exceed 1,048,576 characters, then refused it | `KeyStoreIssuanceRefusesAnOversizedProofBeforeTheStoreIsCalled`: the 98,268-pointer rows failed on `85ffb5a` (store calls present) for both overloads; 98,267 pointers issue at 1,048,568 characters. On `281c76a` a probe showed `GetInfoAsync -> SignBbsAsync -> ProofGenerationException` for the baseline overload | `dbc1de8`: `PrepareBaseProof`, shared by all four base-proof overloads, serializes with fixed-width placeholders for the signature and public key (`Bbs2023ProofValue.RequireBaseProofFits`) and refuses with the encoder's own exception before any signing or store call | Removing the call fails 4 of the 6 oversize rows (both store rows; both raw rows, whose provider counts BBS calls, `382755a`) |
| P3 | The sample's raw-key holder-binding example kept the store key's verification method and reused the commitment | Reviewer's run: the sample resolver refused the proof's embedded key | `df8dd70`: its own method, resolver, commitment and HMAC key, and the holder's verification asserted | The adversarial pass reports that verifying with the other holder state, or with the original resolver, makes the sample exit 1 |
| P3 | README snippet ignored `check.Verified`; README and PRD named one raw-key overload; "only public material" unscoped | Read against the code | `df8dd70`, `382755a`: the snippet stops on a failed check; both raw-key signing overloads named, with JOSE's ECDH raw-key APIs and a dated correction of the earlier "one entry point"; the remark scoped to baseline | `PublicAPI` grep: exactly five public APIs take private-key bytes (two BBS issuance, three JOSE key agreement) |
| P3 | A relative `--repo` broke the .NET peer | The `85ffb5a` script with a relative path failed with `DirectoryNotFoundException` | `4346513`: both scripts resolve the path once; `382755a`: a bare `--repo` is an error in both | Both scripts pass with relative, absolute and default paths |

Same-class sweep: no other output-size cap exists in `src` (the `bbs-2023` encoder is the only "would exceed" check), so
the JCS, RDFC, Legacy, COSE, JOSE and SD-JWT signing paths have no post-signing size refusal. Adversarial pass over the
repair (`85ffb5a..4346513`): no P1 or P2; the preflight's length matched the real `proofValue` on boundary inputs
(pointer counts and lengths across CBOR header widths, non-ASCII and escaped pointers, exactly 1,048,576 characters
issued and 1,048,577 refused, on all four overloads); its three P3s are fixed in `382755a`. Behaviour note: an
oversized proof now reports the size error ahead of faults found later, such as an invalid commitment, an unknown alias
or a non-BLS stored key, as other input faults already did.

Verification at `382755a` (osx-arm64): Release build with `/warnaserror --no-incremental`, 0 warnings and 0 errors;
5,682 tests passed, 0 failed, 0 skipped (ApiSurface 9, DI 11, COSE 228, JOSE 2,156, Legacy 633, RDFC 1,702, Core 943);
ac-6, ac-7 and ac-9 exit 0; all 16 samples exit 0; whitespace clean; both interop scripts pass with a relative
`--repo` from a copy outside the checkout, and refuse a bare `--repo`; ac-12's four emits (59 checks each), compare
(29 values), four cross-verifies (35 checks each) and IL scan pass.

**Not folded in (owner's call):** derivation refuses an oversized derived proof after NetCrypto's local derivation (no
store is involved; a preflight would save the work); and the adversarial agent reported, without my reproduction, that
a JSON-LD term with a supplementary-plane character expanded through `@vocab` is refused by the data-loss audit.
