# Issue #31 — Validate UTF-8 in COSE and CWT decoding

## Intent

Reject invalid UTF-8 in CBOR text while preserving verification failure codes and valid wire encodings. This issue stacks on #90 at `9cb490b5df8a1079155db63ac7a4c12c7867f57a`. The owner approved the 2.2.0 issue workflow.

## Evidence and decisions

0. Target the 2.2.0 milestone. This branch carries no version or publication changes.
1. The outer COSE reader parses the unprotected header and the shared envelope. The protected header is a separate CBOR map inside a byte string and has its own reader. The CWT claims reader parses a verified COSE payload. All three use Lax mode on the predecessor.
2. RFC 8949 §§3.1, 3.2.3 and 5.3.1 require valid UTF-8 in text strings, including each chunk of an indefinite-length string. Use the dependency's Strict mode for all three readers. The pinned reader validates skipped text under Strict mode as well. A string-only helper would need separate handling for ignored nested values. Canonical mode would reject valid noncanonical map order, integer widths and indefinite-length containers.
3. Keep the existing application checks for COSE header labels, tags and structured errors. Strict mode also rejects duplicate encoded map keys and invalid simple-value encodings. RFC 9052 §§3 and 9 reject duplicate labels, and RFC 8392 §7.2 requires a valid CBOR claims map. Generic COSE payloads remain byte strings.

[RFC 8949](https://www.rfc-editor.org/rfc/rfc8949.html), [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052.html), [RFC 8392](https://www.rfc-editor.org/rfc/rfc8392.html), [System.Formats.Cbor 10.0.15 source](https://github.com/dotnet/dotnet/blob/8e0f8ed2312954727f8919d7d1c2f78b483b4ee7/src/runtime/src/libraries/System.Formats.Cbor/src/System/Formats/Cbor/Reader/CborReader.String.cs#L475).

## Checklist

- [x] Trace the readers and pin the selected conformance-mode behavior to primary sources.
- [x] Check the new conformance tests against the predecessor and fix all three reader boundaries.
- [x] Verify ordinary decoder failure and interoperability controls, plus the local release build and gates.
- [x] Complete independent static defensive review.
- [ ] Obtain external review of the stacked PR and the hosted checks against `main`.

## Review

The defensive fixtures use ordinary decoder inputs and assertions on failure categories.
COSE header rows use empty signatures, so the predecessor's fallback to
`InvalidSignature` distinguishes decoding from later verification. CWT rows exercise
all three text claims through `DecodeClaims`. The existing signed non-map claims test
checks `MalformedClaims` through `Verify`.

| Controlled reader mode | Failed | Passed |
| --- | ---: | ---: |
| Exact predecessor codec files at `9cb490b` | 8 | 2 |
| Lax only on outer COSE reader | 2 | 8 |
| Lax only on protected-header reader | 2 | 8 |
| Lax only on CWT claims reader | 4 | 6 |
| Canonical on all three readers | 2 | 8 |
| Strict on all three readers | 0 | 10 |

The two Canonical failures were the interoperability controls for indefinite,
unordered maps with non-shortest integer keys. The tests also preserved a literal
U+FFFD inside valid multilingual text and byte-exact opaque COSE payload.

- Release build passed with zero warnings and zero errors. Solution tests passed
  with zero skips across all seven projects. API Surface 7, Core 745, COSE 139,
  Dependency Injection 11, JOSE 2,071, Legacy 609 and RDFC 1,358. Total 4,940.
- AC-6 dependency scan and AC-7 API scan passed. AC-9 sample coverage and all
  16 sample programs passed.
- All four AC-12 macOS arm64 AOT and JIT legs passed. The reports matched on 29
  deterministic values. All four cross-verifications and the IL warning scan and
  self-test passed.
- Two independent static defensive review passes checked the reader placements,
  exception mappings, test verdicts and documentation. The PRD now names
  malformed header or claims CBOR so the reader contract stays distinct from
  application policy and time checks.
