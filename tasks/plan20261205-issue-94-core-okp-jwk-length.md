# Plan — issue #94: require the Ed25519 and X25519 width on Core JWK import

Owner intent: fix the issues in milestone 2.2.0 through the approved stacked PR workflow. Issue #94 requires the public factory to accept 32-octet Ed25519 and X25519 public keys and reject any other width as `ArgumentException`.

## Decisions

0. Use the 2.2.0 release line. Base this branch on PR #91 at `c11274a85a86bcc7ae6a72501252ac49f5675be9`. Main after #80 is `fa9e0a4cff8607d5df6940ea48dea6c23eff79af`.
1. RFC 8037 §2 carries the public key bytes as base64url in `x`. RFC 8032 §5.1.5 specifies 32 octets for the Ed25519 encoding. RFC 7748 §5 specifies 32 bytes for X25519. NetCrypto 1.9.1 extracts the bytes for both curves without applying the width check. Core already uses `IsValidKeyLength` for raw and Multikey imports.
2. Apply the shared width check after NetCrypto extraction for these two key types. This leaves EC point normalization and BLS validation at their existing entry points. Using the raw-key factory would repeat work for EC and BLS if used for all keys. Validating the encoded `x` string beforehand would duplicate the converter's decoding and subtype logic.
3. Keep this a Core change. Upstream and JOSE changes remain separate. The new check is an accept-set narrowing for inputs that violate the RFC widths. Earlier callers who exported an already malformed JWK through Core may have retained the wrong width.

## Checklist

- [x] Add JWK factory tests for 0, 31, 32, 33 and 64 bytes for each curve. Use RFC 8037 public examples for valid keys.
- [x] Share the canonical length check in Core. Keep the provider's existing validation and exception behavior.
- [x] Update the XML documentation, FR-8 and the Unreleased changelog.
- [x] Run verification and defensive review. Check how the fix combines with accepted #80.
- [ ] Collect external review on the stacked PR.

## Sources

- [RFC 8037 §2](https://www.rfc-editor.org/rfc/rfc8037.html#section-2)
- [RFC 8032 §5.1.5](https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1.5)
- [RFC 7748 §5](https://www.rfc-editor.org/rfc/rfc7748.html#section-5)
- [NetCrypto 1.9.1 JWK converter](https://github.com/moisesja/crypto-dotnet/blob/v1.9.1/src/NetCrypto/JwkConverter.cs)
- [NetCrypto 1.9.1 key widths](https://github.com/moisesja/crypto-dotnet/blob/v1.9.1/src/NetCrypto/KeyTypeExtensions.cs)

## Review

- The full Release build succeeded with zero warnings and errors. All 4,950 tests passed with zero skips across the seven projects. After tightening the nonempty wrong-width assertions to check the factory's parameter name, all ten final focused cases passed.
- Dependency hygiene, public API, sample coverage, and all 16 samples passed.
- The four macOS arm64 AC-12 legs matched 29 deterministic values, verified artifacts across runtimes, and passed the IL scan and its self-test.
- A second static pass inspected the tagged converter, width predicate and sibling call sites. The converter retains ownership of decoding and EC and BLS validation. JOSE remains a separate import path. The independent defensive reviewer confirmed the scope and improved the diagnostic assertions.
- Three-way reconciliation with accepted #80 has one expected overlapping edit in `FromJsonWebKey`. Place the width guard after extraction from the owned snapshot within #80's existing `try`. Keep its BLS-only exception filter. All 72 focused tests in that detached integration passed, including the #80 availability checks.
