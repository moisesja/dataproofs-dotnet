# Plan — issue #93: make JOSE Multikey conversion consistent

Owner intent: complete milestone 2.2.0 through the stacked PR workflow. The owner approved rejecting BLS12-381 Multikeys in JOSE and directing callers to Core for validated BLS conversion.

## Decisions

0. Use the 2.2.0 release line. Base `fix/issue-93-jose-multikey` on PR #95 at `51dac74dfbad9e31431916702eb7f4e712dd374b`. Main after #80 is `fa9e0a4cff8607d5df6940ea48dea6c23eff79af`.
1. NetCid 1.6.0 decodes the Multikey envelope and checks the supported codec, key width and compressed SEC1 framing. NetCrypto 1.9.1 converts the eight decoded key types to public JWKs. Its NIST decompression reports an invalid point as `CryptographicException` and its secp256k1 decompression reports `ArgumentException`. Wrap both at `FromMultikey` and retain the cause. Preserve parameter errors for null and empty input and scope the catch to this conversion.
2. Reject both BLS key types before the converter. Supporting BLS round trips in JOSE would extend its OKP import policy and require native validation at this boundary. The Core `PublicKeyMaterial.FromMultikey(value).ToJsonWebKey()` path already provides validated BLS conversion. Document the accept-set narrowing for BLS Multikeys that earlier JOSE versions could export to JWK.
3. Verify supported conversions with valid keys and verify Multikey framing with wrong-width public keys. Trace EC conversion failure handling in the tagged dependency source.

## Checklist

- [x] Cover the six supported JWK round trips and `kid` behavior, both valid but unsupported BLS key types, wrong-width EC frames and caller argument errors.
- [x] Implement the BLS key-type check and normalize the EC conversion exceptions.
- [x] Update the XML docs, FR-15 and Unreleased migration notes.
- [x] Run local verification and independent defensive review.
- [ ] Open the stacked PR and collect external review.

## Sources

- [W3C Controlled Identifiers 1.0, section 2.2.2 Multikey](https://www.w3.org/TR/cid-1.0/#Multikey)
- [RFC 7518 §6.2.1](https://www.rfc-editor.org/rfc/rfc7518.html#section-6.2.1)
- [RFC 8037 §2](https://www.rfc-editor.org/rfc/rfc8037.html#section-2)
- [NetCid 1.6.0 Multikey decoder](https://github.com/moisesja/net-cid/blob/v1.6.0/NetCid/Multikey.cs)
- [NetCrypto 1.9.1 JWK converter](https://github.com/moisesja/crypto-dotnet/blob/v1.9.1/src/NetCrypto/JwkConverter.cs)

## Review

- Release build succeeded with zero warnings and errors. All 4,958 tests passed without skips. Counts were 7 API surface, 11 DI, 139 COSE, 2,079 JOSE, 755 Core, 609 Legacy and 1,358 RDFC.
- The six supported curves round-trip with stable JWK thumbprints and preserve explicit and omitted `kid`. The two BLS tests use a valid G1 base point and the W3C G2 example and check the Core migration diagnostic after successful framing decode. Four EC width cases and null and empty argument cases pin the format and caller error contracts.
- The first static pass traced NetCid decoding, NetCrypto's NIST `CryptographicException` and secp256k1 `ArgumentException` branches, and the original BLS export path. The independent static pass confirmed the BLS and exception handling, reviewed the documentation and identified omitted `kid` coverage, which was added before the final run.
- Dependency hygiene, public API, sample coverage and all 16 samples passed. Four macOS arm64 AOT and JIT legs matched 29 deterministic values and each cross-verification checked 34 values. The IL scan and self-test passed.
