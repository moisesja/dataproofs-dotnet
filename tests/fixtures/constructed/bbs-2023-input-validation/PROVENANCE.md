# Historical BBS input-validation fixtures

Generated on 2026-12-05 with the public BBS issuance and derivation APIs at
`fa9e0a4cff8607d5df6940ea48dea6c23eff79af`, the base reviewed in PR #81.
The source document, proof options, test key, HMAC key, and disclosure parameters
come from the vendored W3C baseline vector. The prior library issued all three base documents
and passed their derivations through direct suite verification. The pipeline also accepted the
creation-time and array-index examples. The pipeline rejected the malformed expiry example.

- `base-invalid-created.json` uses the vector's mandatory pointers and
  `created: "yesterday"`.
- `derived-invalid-created.json` is a cryptographically valid selective disclosure
  derived from `base-invalid-created.json` with the vector's selective pointers
  and presentation header.
- `base-legacy-array-index.json` uses the vector's valid timestamp and replaces
  the mandatory pointer `/credentialSubject/sails/1` with
  `/credentialSubject/sails/01`, a spelling accepted by the prior library.
- `base-invalid-expires.json` uses the vector's creation time and mandatory
  pointers with `expires: "tomorrow"`.
- `derived-invalid-expires.json` derives from that signed base with the vector's
  selective pointers and presentation header. The prior direct verifier accepted
  it. The prior pipeline rejected its expiry value.
