# Historical BBS input-validation fixtures

Generated on 2026-12-05 with the public BBS issuance and derivation APIs at
`fa9e0a4cff8607d5df6940ea48dea6c23eff79af`, the base reviewed in PR #81.
The source document, proof options, test key, HMAC key, and disclosure parameters
come from the vendored W3C baseline vector. The prior library issued the base document
and verified its derivation through the verification pipeline.

- `base-invalid-created.json` uses the vector's mandatory pointers and
  `created: "yesterday"`.
- `derived-invalid-created.json` is a cryptographically valid selective disclosure
  derived from `base-invalid-created.json` with the vector's selective pointers
  and presentation header.
