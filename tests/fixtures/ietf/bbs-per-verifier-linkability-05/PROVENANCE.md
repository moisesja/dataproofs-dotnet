# PROVENANCE — tests/fixtures/ietf/bbs-per-verifier-linkability-05/

Known-answer values for the `bbs-2023` pseudonym features (issue #74), which use the BBS per-verifier linkability
draft-05 profile with BLS12-381-SHA-256.

## Source

- **Document:** IRTF CFRG, [BBS per Verifier Linkability, draft-irtf-cfrg-bbs-per-verifier-linkability-05](https://www.ietf.org/archive/id/draft-irtf-cfrg-bbs-per-verifier-linkability-05.txt),
  16 November 2026, retrieved 2026-12-17. SHA-256 of the retrieved text:
  `e48686712f602522a79ab5d57881bed3558191ce9ed9509ac77fce2daacc7b59`.

## Contents

`sha256-known-answers.json` copies, as hex, the values of two test vectors of section 13.1. Nothing is computed:

- `nymSignature003` (section 13.1.5.3, "Valid Zero Blind Messages, Multiple Signer Messages Signature"): the signer's
  key pair, the header, the ten HASH-flagged signer messages, the prover nym and blind, the commitment with proof (the
  section 13.1.4.1 value), the signer's nym entropy, the resulting nym secret and the signature.
- `nymProof004` (section 13.1.6.4): the `context_id`, the presentation header and the pseudonym. That proof vector is
  derived from `nymSignature004`, which has five blind messages, and its signature has the same prover nym and signer
  entropy as `nymSignature003`, so the same nym secret; the pseudonym depends only on the nym secret and the context.

The values were extracted from the draft text by a script and compared with the copy NetCrypto 2.0.0 pins in its own
tests (`native/zkryptium-ffi/tests/vectors/bbs-nym-draft05-sha256.json` at tag `v2.0.0` of `OpaqAI/crypto-dotnet`); they
are equal.

No published section 13.1.6 proof is pinned: each carries five blind messages, which NetCrypto 2.0.0's pseudonym
profiles (zero blind messages, or one hidden holder secret) cannot express, so its public verifier cannot check them.
