# Provenance — `tests/fixtures/generated/bbs-2023-holder-binding/`

`grotto-derived-reveal.json` is the W3C `HolderBinding/derivedRevealDocument.json` (Data Integrity BBS Cryptosuites,
CRD 10 September 2026, Appendix A.3.3) with its BBS proof regenerated under **Blind BBS draft-05** by an independent
implementation, for issue #73. Every other byte of the `proofValue` (the `0xd95d05` header, label map, mandatory
and selective indexes, presentation header `113377aa` and `lengthBBSMessages` 23) and the whole reveal document are
the published ones.

- **Generator:** `tasks/check-bbs-interop/holder-binding.mjs --write-fixture <path>`, Grotto's Blind BBS
  (`lib/BlindBBS.js`, `Wind4Greg/grotto-bbs-signatures` at `98bcb8f195fe07ec3b46f26ce4d53df1e317a6fd`, whose
  commitment, generator and signature fixtures equal draft-05 §10.1.1–10.1.4; its proofs follow its 2026-11-02
  challenge correction, not the printed §10.1.5 vectors, see `tasks/check-bbs-interop/README.md`), `BlindProofGen` over the published blind signature
  (`HolderBinding/addRawBaseSignatureInfo.json`), the 23 published non-mandatory N-Quads
  (`HolderBinding/addBaseTransform.json`), the published holder secret (`FeatureInputs/holderSecret.json`) and
  prover blind (`HolderBinding/commitmentInfo.json`). The script first checks that Grotto verifies the published
  signature with that holder state.
- **Generation date:** 2026-12-17. **Frozen:** proof generation is randomized, so regenerating gives different
  `bbsProof` bytes; the file is a regression pin, not a derived artifact.
- **SHA-256:** `f356d8e96eae444a44efd41e85eeda8327e624a4db65ce837adcb278a171bca8`.
- **Fixture count: 1** file (`*.json`).
