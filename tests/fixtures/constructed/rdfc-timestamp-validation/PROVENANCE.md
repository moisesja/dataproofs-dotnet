# Historical RDFC timestamp fixtures

Generated on 2026-12-05 through `DataIntegrityProofPipeline.AddProofAsync` at
`fa9e0a4cff8607d5df6940ea48dea6c23eff79af`, the base reviewed in PR #81.
Each fixture signs the W3C wind document with `created: "yesterday"`, using the
named suite and a public test key derived from 32 bytes of `0x46` (Ed25519 or
P-256). The `verificationMethod` carries the corresponding public key. The
predecessor verified both signed documents through its normal pipeline.
