# Plan — COSE: `alg` must be carried in the protected header (RFC 9052 §3.1)

Branch `fix/cose-protected-alg`, base `origin/main` at `8f7a102` (it carries the merged #100, #101 and #73 work).
Milestone 2.2.0. There is no issue; the owner asked for the change in session on 2026-12-18.

## Owner's intent

- Owner, 2026-12-18: COSE verification takes the algorithm (`alg`, label 1) only from the protected header; fix it
  in 2.2.0, after reproducing the current behaviour.
- Milestone plan (owner-approved 2026-12-16): the PR review is the gate; version 2.2.0; no public member removed or
  changed.

## Evidence (origin/main `8f7a102`)

- **Reproduced.** A scratch program (outside the repo) builds COSE_Sign1 messages with a valid signature over their
  Sig_structure and runs them through the public verify APIs, against the worktree and against the published
  `DataProofsDotnet.Cose` 2.1.0 package. The two agree. Verification reads `alg` from either bucket: a message
  whose `alg` is only in the unprotected bucket verifies through `CoseSign1.Verify` and `Cwt.Verify` (protected
  bucket `h''`, `h'a0'`, or holding other parameters), and through `VcCose.Verify` when the protected bucket holds
  `typ` and content type (an empty protected bucket fails there with `InvalidType`). `alg` in both buckets is
  refused as `MalformedMessage` (duplicate label, RFC 9052 §3) at all three, and `CoseSign1.Decode` throws for it;
  `alg` in neither fails with `MissingAlgorithm`.
- **Spec text.**
  - RFC 9052 §3.1, `alg`: "This header parameter MUST be authenticated where the ability to do so exists. This
    support is provided by AEAD algorithms or construction (e.g., COSE_Sign and COSE_Mac0). This authentication
    can be done either by placing the header parameter in the protected-header-parameters bucket or as part of the
    externally supplied data (Section 4.3)."
  - RFC 9052 §3, the buckets: "protected: Contains parameters about the current layer that are cryptographically
    protected." "unprotected: Contains parameters about the current layer that are not cryptographically
    protected." "Recipients MUST accept both a zero-length byte string and a zero-length map encoded in a byte
    string." Labels: "Labels in each of the maps MUST be unique. When processing messages, if a label appears
    multiple times, the message MUST be rejected as malformed. Applications SHOULD verify that the same label does
    not occur in both the protected and unprotected header parameters. If the message is not rejected as malformed,
    attributes MUST be obtained from the protected bucket, and only if an attribute is not found in the protected
    bucket can that attribute be obtained from the unprotected bucket."
  - RFC 9052 §4.4, verification step 3: "Call the signature verification algorithm, passing in K (the key to verify
    with), alg (the algorithm used to sign with), ToBeSigned (the value to sign), and sig (the signature to be
    verified)." §4.3 leaves the construction of the externally supplied data to the application: "Applications that
    use this feature need to define how the externally supplied authenticated data is to be constructed."
  - RFC 8392 §7.2 step 5 validates a signed CWT by "the steps specified in Section 4 of [RFC8152]"; RFC 8152 §3.1
    gives `alg` the same requirement ("MUST be authenticated where the ability to do so exists").
  - W3C VC-JOSE-COSE (Recommendation, 13 October 2026) §3.3.1: "A conforming COSE verifier implementation MUST use
    COSE_Sign1 as specified in [RFC9052]"; §5.3 follows RFC 9052's "Signing and Verification Process for
    COSE_Sign1". It states nothing further about where `alg` goes.
  - RFC 9596 and RFC 9360 add no requirement on `alg`.
- **Writers.** `CoseSign1Codec.EncodeProtectedHeaders` writes `alg` into the protected map unconditionally at every
  release tag from `v1.0.0` to `v2.1.0` and on `main`, and `CoseSign1.SignAsync` is its only caller;
  `Cwt.SignAsync` and `VcCose.EnvelopeCredentialAsync` sign through `CoseSign1.SignAsync`. The unprotected map this
  library emits holds only `kid`.
- **Published examples.** RFC 9052 Appendix C.2.1, RFC 8392 Appendix A.3 and the W3C VC-JOSE-COSE COSE examples
  (protected `h'a1013822'`, `{1: -35}`) carry `alg` in the protected header. The vendored cose-wg vector
  `sign1-tests/sign-pass-01.json` ("Redo protected") carries `alg` only in the unprotected bucket, with protected
  `h'a0'` and no external data; after this change it is refused. Two other implementations already refuse it, run
  in the scratchpad: `System.Security.Cryptography.Cose` 10.0.16 ("Algorithm (alg) header is required and it must
  be a protected header.") and go-cose 1.3.0 ("algorithm not found").
- **JOSE half.** `JwsParser` already takes `alg` only from the JWS Protected Header; RFC 7515 §10.7 lists
  "Require that the "alg" Header Parameter be carried in the JWS Protected Header" as an application choice. This
  change gives the COSE half the same rule.

## Decisions

0. **Version: 2.2.0, a minor; `DataProofsVersion` is not touched (release prep does it).** Strike if wrong. No public
   member is added, removed or changed. Under RELEASING.md's accept-set rule this is not a patch: RFC 9052 §3.1 also
   allows `alg` to be authenticated through externally supplied data, so some refused messages are spec-valid. By
   the 2.1.0 worked example ("A narrowing whose refused shape has a known conformant use is a major") it is a minor:
   no known conformant sender uses that form. This library's signers never emit it, the RFC and W3C examples do not
   use it, and the one published vector that puts `alg` unprotected (cose-wg `sign-pass-01`) has no external data,
   so it does not meet §3.1, and two other implementations refuse it.
1. **Rule: verification takes `alg` only from the protected bucket.** A message whose `alg` is in the unprotected
   bucket fails verification, whatever its value. As a consequence a COSE_Sign1 with an empty protected bucket
   (`h''` or `h'a0'`) cannot verify. Both encodings are treated the same, as RFC 9052 §3 requires. Lost: accepting
   an unprotected `alg` when external AAD is supplied (the verifier cannot tell whether the AAD covers `alg`); an
   opt-in option to accept it (new public API, and no known sender needs it; it can be added later if one does).
2. **Failure code: `MissingAlgorithm`, the code each entry point already returns when no `alg` is present.** After
   this change the verifier finds no algorithm where it reads one. The failure message names the unprotected
   bucket. Each entry point keeps its contract: a structured result, never an exception. Lost: `MalformedMessage`
   (RFC 9052's CDDL allows `alg` in either bucket, so the message is not structurally malformed);
   `UnsupportedAlgorithm` (the value may be supported); a new enum member (public API).
3. **One enforcement point: `CoseSign1.VerifyCore`**, which `CoseSign1.Verify`, `Cwt.Verify` and `VcCose.Verify`
   all call. The codec records whether `alg` was read from the unprotected bucket; `VerifyCore` refuses it before it
   reads the value. `VcCose.Verify` keeps its order: `typ` and content type are checked first. `CoseSign1.Decode`
   is unchanged and still reports such an `alg` in `CoseSign1Message.Algorithm`: it decodes without verifying, and
   it already returns messages that fail verification. Lost: refusing in the codec (it would make `Decode` throw
   for a message that RFC 9052's CDDL allows).
4. **`alg` in both buckets: unchanged** (`MalformedMessage`, refused in the codec). Tests now cover it at all three
   verify entry points.
5. **cose-wg `sign-pass-01`:** the AC-4 theory now expects `MissingAlgorithm` for it; its Sig_structure stays in the
   byte-exactness theory (it still exercises the `h'a0'` normalization). PROVENANCE.md and PRD AC-4 say so. The
   vendored file is not changed.

## Part 2 — `typ` in the unprotected bucket; payload placement as a result (2026-12-18)

### Intent

The milestone orchestrator asked, before any review of PR #108, to add two COSE verify-path conformance items of
the same class to this PR: refuse `typ` (label 16) in the unprotected bucket in `CoseSign1.Verify` and
`Cwt.Verify`, with `CoseSign1.Decode` still reporting it and content type unchanged but documented; and report a
caller-supplied detached payload for a message that embeds a payload as a result, not an `ArgumentException`.
No new public member.

### Evidence

- **RFC 9596 §2:** "The "typ" parameter MUST NOT be present in unprotected headers." The same section: "The "typ"
  (type) header parameter is ignored by COSE implementations (libraries implementing [RFC9052] and this
  specification), other than being passed through to applications using those implementations." The value is
  "either an unsigned integer as registered in the "CoAP Content-Formats" registry [CoAP.ContentFormats] or a
  string content type value."
- **RFC 9052 §3.1, content type:** no bucket requirement; RFC 9052 §4.4 signs only the protected bucket
  (`body_protected`).
- **Before:** on `7f7a5ef`, `CoseSign1.Verify` and `Cwt.Verify` verify a message whose `typ` is in the unprotected
  bucket; `VcCose.Verify` refuses it with `InvalidType`. `CoseSign1.Verify` throws `ArgumentException` when
  `CoseSign1VerifyOptions.DetachedPayload` is supplied and the message embeds a payload; its XML says it returns a
  structured result for every invalid input, never an exception. `CoseSign1RoundTripTests` asserted the throw.
- **Writers:** `EncodeProtectedHeaders` writes `typ` only into the protected map at every tag from `v1.0.0` to
  `v2.1.0`; the unprotected map holds only `kid`.
- **Published examples:** none of the vendored cose-wg vectors, RFC 9052 Appendix C, RFC 8392 Appendix A or the
  W3C VC-JOSE-COSE COSE examples whose bytes the specification shows (protected `{1: -35}`, empty unprotected)
  carries a `typ` in either bucket.
- **JOSE half:** `JwsParser` reports both directions of the payload-placement mismatch with the same error
  (`MalformedJoseException`); COSE already uses `PayloadMissing` for the nil-payload direction.

### Decisions

6. **`typ` in the unprotected bucket fails with `InvalidType`,** whatever its value, at the same enforcement point
   as `alg` (`VerifyCore`), after the crit checks and the check that `alg` is in the protected bucket (absent
   or unprotected both fail it with `MissingAlgorithm`), before the `alg` value. Reason:
   `VcCose.Verify` already returns `InvalidType` for this condition, so all three entry points give one code; its
   XML is generalized. Lost: `MalformedMessage` (two codes for one condition across the entry points); refusing
   in the codec (`Decode` would stop passing `typ` through, which RFC 9596 §2 describes for libraries); a new
   enum member (public API).
7. **Content type unchanged.** `CoseSign1Message.ContentType` and `ContentFormat` XML now say the bucket is not
   exposed and that only the protected bucket is signed. Lost: exposing the bucket (new public API).
8. **Embedded payload plus a caller's detached payload returns `PayloadMissing`.** The sender chooses where the
   payload travels, so it is input; `PayloadMissing` is the code for the opposite direction of the same mismatch,
   and JOSE uses one error for both directions. Lost: `MalformedMessage` (the message is well formed; the
   mismatch is between the message and the call); documenting an `<exception>` (keeps a throw on a path the
   sender controls, against the method's XML).
9. **Version: still 2.2.0.** The `typ` refusal narrows the accept-set only to input RFC 9596 §2 forbids (patch
   material under RELEASING.md). The payload change replaces an exception with a result on a path reachable
   before the signature is checked; the 1.4.0 worked example treats a change of the exception contract on such a
   path as a minor. Neither changes a public member.

## Part 3 — CWT NumericDates at and beyond the ends of the range (2026-12-18)

### Intent

The owner approved adding this to PR #108 before any review ("do add the CWT date fix to #108 now"):
`Cwt.DecodeClaims` and `Cwt.Verify` refuse a NumericDate outside the supported range as malformed claims, through
each entry point's existing contract, and the clock-skew comparison cannot overflow at the ends of the range. No
new public member.

### Evidence

- **RFC 8392 §2, NumericDate:** "The "NumericDate" term in this specification has the same meaning and processing
  rules as the JWT "NumericDate" term defined in Section 2 of [RFC7519], except that it is represented as a CBOR
  numeric date (from Section 2.4.1 of [RFC7049]) instead of a JSON number."
- **RFC 7519 §2, NumericDate:** "A JSON numeric value representing the number of seconds from
  1970-01-01T00:00:00Z UTC until the specified UTC date/time, ignoring leap seconds. ... other than that
  non-integer values can be represented." Neither RFC sets a range.
- **RFC 7519 §4.1.4 / §4.1.5:** the current time "MUST be before" `exp`; for `nbf` it "MUST be after or equal to"
  the not-before time, and implementers "MAY provide for some small leeway".
- **Before** (`b4d71da`): `CwtClaimsCodec.ReadNumericDate` passed an integer date straight to
  `DateTimeOffset.FromUnixTimeSeconds`, and checked a floating-point date only against ±253402300799 before
  truncating it toward zero to milliseconds. So an integer outside the `DateTimeOffset` range (but inside Int64;
  beyond Int64 the decoder already reported a malformed claims set), or a float from -253402300799 to
  -62135596800.001, raised `ArgumentOutOfRangeException` from `Cwt.DecodeClaims` (documented to throw
  `CoseException`) and `Cwt.Verify` (documented to return results), while a float less than a millisecond before
  -62135596800 was read as 0001-01-01T00:00:00Z. `Cwt.Verify` computed `exp + clockSkew` and `nbf - clockSkew`,
  which raised `ArgumentOutOfRangeException` for an `exp` at 9999-12-31T23:59:59Z with a skew of a second or more
  and for an `nbf` at 0001-01-01T00:00:00Z with any positive skew.
- **Precedent:** `JwtClaims` and the SD-JWT validity window use the same inclusive range, -62135596800 to
  253402300799, and the SD-JWT window already compares the skew with a difference (`ValidityWindow`).
- **Writers:** `Cwt.SignAsync` writes `DateTimeOffset.ToUnixTimeSeconds()`, which is always inside the range.

### Decisions

10. **Range: -62135596800 to 253402300799 seconds inclusive**, the `DateTimeOffset` range in whole seconds, for
    integer and floating-point dates alike, judged on the value itself; a fraction is still converted to whole
    milliseconds by truncating toward zero. Same rule as the JOSE side. Lost: accepting fractions past 23:59:59 on
    9999-12-31, and keeping the old reading of a float less than a millisecond before 0001-01-01 as 0001-01-01
    (both fit `DateTimeOffset` after truncation but not the JOSE rule; one rule for both families is simpler).
11. **Failure: a malformed claims set**, so `MalformedClaims` from `Cwt.Verify` and `CoseException` from
    `Cwt.DecodeClaims`: the decoder already reported a non-finite or far-out float date this way. Lost:
    `Expired`/`NotYetValid` (the date is not in range to compare); a new code (public API).
12. **Skew compared with a difference:** `validationTime - exp >= clockSkew` and `nbf - validationTime > clockSkew`,
    exactly equivalent to the old comparisons wherever those did not overflow; two `DateTimeOffset` values differ by
    less than `TimeSpan.MaxValue`. Lost: clamping (more code for the same result).
13. **Version: still 2.2.0.** Inputs that raised an exception now give the documented result or exception; the
    1.4.0 worked example treats an exception-contract change on a path that takes arbitrary input (the
    decode-only `DecodeClaims`) as a minor. One narrowing: a float less than a millisecond before 0001-01-01, read as
    0001-01-01 before, is refused; spec-valid but outside the supported range, with no known use, and named in
    the CHANGELOG as RELEASING.md requires.

## Part 4 — JWT clock-skew comparison at the ends of the range (2026-12-18)

### Intent

The owner approved adding the JOSE counterpart of Part 3 to PR #108 ("add the JWT date fix to #108 now"):
`JwtHandler.Verify` compares the clock skew without date arithmetic, with results unchanged wherever the old form
did not throw, and the `now == exp + skew` boundary unchanged.

### Evidence

- **Reproduced** on `1329842` and on the published `DataProofsDotnet.Jose` 2.1.0 (scratch program, identical
  output): with `exp` less than 60 s before 9999-12-31T23:59:59Z (or at it) and the default 60 s skew, with `nbf`
  or `iat` less than 60 s after 0001-01-01 (or at it), or with a skew of `TimeSpan.MaxValue` for any `exp`, `nbf` or
  `iat`,
  `JwtHandler.Verify` raised `ArgumentOutOfRangeException` from `exp + skew`, `nbf - skew` or `iat - skew`. Its XML
  says invalid tokens never throw.
- **RFC 7519 §4.1.4 / §4.1.5 / §4.1.6:** the current time "MUST be before" `exp`, and "MUST be after or equal to"
  `nbf`; `iat` is a NumericDate. The library's existing comparisons (`now > exp + skew`, `now < nbf - skew`, `now < iat - skew`) are
  kept as they are; only their arithmetic changes.
- **Precedent:** the SD-JWT `ValidityWindow` already compares differences (`notBefore - now > skew`,
  `now - expiry >= skew`). The JWT `exp` boundary (`>`) differs from the SD-JWT one (`>=`); that is a separate
  behaviour question, left as it is.

### Decisions

14. **Difference form:** `now - exp > skew`, `nbf - now > skew`, `iat - now > skew`, exactly equivalent to the old
    comparisons in ticks wherever those did not overflow; the difference of two `DateTimeOffset` values always fits
    a `TimeSpan`. Lost: clamping (more code, same result).
15. **Version: still 2.2.0.** Exceptions become results on a verify path that runs after the signature check; no
    result changes elsewhere (differential below); no public member changes.

## Out of scope / follow-ups

- Same-class sweep findings outside COSE/CWT (other COSE header parameters earlier, the JOSE half, date handling
  in other packages) are reported to the owner for routing; none is folded in here.

## Checklist

- [x] Reproduce on `8f7a102` and on the published 2.1.0 package
- [x] Spec text, writers on every tag, published examples, two other implementations
- [x] Tests first; show they fail on the base
- [x] Fix in `CoseSign1.VerifyCore` (codec records the bucket)
- [x] `test-proof`: revert proof, mutants per guard
- [x] XML docs (`CoseSign1.Verify`, `Cwt.Verify`, `VcCose.Verify`, `CoseSign1VerifyOptions.ExternalData`,
      `CoseSign1Message.Algorithm`, `CoseVerificationErrorCode.MissingAlgorithm`), CHANGELOG `### Changed`, PRD FR-19
      and AC-4, cose-wg PROVENANCE
- [x] `dataproofs-verify`
- [x] Two adversarial passes
- [x] `claim-audit`
- [x] PR [#108](https://github.com/moisesja/dataproofs-dotnet/pull/108); hosted CI below

## Verification

- **Files.** `src/DataProofsDotnet.Cose`: `Internal/CoseSign1Codec.cs` (the codec records that `alg` was read from
  the unprotected bucket), `CoseSign1Message.cs`, `CoseSign1.cs` (`VerifyCore` refuses it before reading the
  value), XML docs in `CoseSign1.cs`, `Cwt.cs`, `VcCose.cs`, `CoseSign1VerifyOptions.cs`,
  `CoseVerificationErrorCode.cs`. Tests: `CoseProtectedAlgorithmTests.cs` (new, 40 cases after review),
  `CoseWgConformanceTests.cs` (sign-pass-01 moved to its own refusal test). No public API change
  (`PublicAPI.*.txt` untouched).
- **Revert proof** (base `src/DataProofsDotnet.Cose` from `8f7a102`, head tests at `de2a750`): 23 fail, 256 pass.
  The 23 are the tests of the new rule, each failing for its stated reason (the message verifies, or reports
  `UnsupportedAlgorithm` for an unsupported unprotected value). The new tests that pass on the base are the
  guards of unchanged behaviour: the protected-`alg` controls, both-bucket refusal, the empty protected bucket with
  no `alg`, the crit and VC-COSE check order, and this library's own signers.
- **Mutants** (each run over the whole Cose test project; the count is the failing tests):

  | Mutant | Failing |
  |---|---|
  | `VerifyCore` check removed | 16 |
  | codec never sets the flag | 16 |
  | codec always sets the flag (over-rejection) | 104 |
  | flag inverted | 116 |
  | check moved after the value checks | 2 |
  | wrong code (`MalformedMessage`) | 16 |
  | message text changed | 7 |
  | refuse in the codec instead (Decode throws) | 19 |
  | flag set only for integer values | 2 |
  | check moved before the crit checks | 6 |
  | check only for tagged messages | 3 |
  | check skipped when a detached payload is supplied | 1 |
  | flag skipped for unsigned-integer values | 1 |
  | VC-COSE checks `alg` before the content type | 1 |

  A probe that throws from the new branch is reached only by the new tests, so no earlier test is masked by the
  new check.
- **Gate** on `6ec7192`: Release build `/warnaserror` 0 warnings, 0 errors; tests 5,732 passed, 0 failed, 0
  skipped (ApiSurface 9, DI 11, Cose 278, Jose 2,156, Legacy 633, Rdfc 1,702, Core 943); ac-6, ac-7 and
  ac-9 coverage exit 0; all 16 samples exit 0; `git diff origin/main...HEAD --check` clean. On `de2a750` (one
  test added): Release build 0 warnings, Cose 279 passed; ac-12 every step on osx-arm64 (four emits with their
  runtime checks, compare, four cross-verifies, BLS resolver, IL scan with self-test); ac-10 pack at
  `0.0.0-smoke.cosealg.*` and clean-room smoke of the five packages that have one, all passing.
- **Earlier output.** Messages signed by the published `DataProofsDotnet.Cose` 1.0.0, 1.5.0 and 2.1.0
  (`CoseSign1.SignAsync`, `Cwt.SignAsync`, `VcCose.EnvelopeCredentialAsync`, each of the four algorithms) all
  verify on `de2a750`: 36 of 36.

### Part 2

- **Hosted CI before Part 2:** 12/12 green on `7f7a5ef` (run 50314634816).
- **Files.** `Internal/CoseSign1Codec.cs` (records a `typ` read from the unprotected bucket, whatever its value),
  `CoseSign1Message.cs`, `CoseSign1.cs` (`VerifyCore`: alg presence in the protected bucket, then the `typ`
  bucket, then the alg value; the payload-placement result), `VcCose.cs` (message for an unprotected `typ` of any
  value), XML in those files and `Cwt.cs`, `CoseSign1VerifyOptions.cs`, `CoseVerificationErrorCode.cs`. Tests:
  `CoseHeaderBucketTests.cs` (renamed from `CoseProtectedAlgorithmTests.cs`; `typ` section added),
  `CoseSign1RoundTripTests.cs` (the throw assertion replaced by a result assertion).
- **Revert proof** (head tests at `2b1fda4`, `src/DataProofsDotnet.Cose` from `7f7a5ef`): 29 fail, 292 pass. The
  29 are the `typ` refusals (text, integer and seven other value kinds, both entry points, every tag form), the
  `typ`-before-alg-value order rows, the Decode pass-through row (its Verify half) and the three payload rows (an
  `ArgumentException` on the base). The passing new rows are guards: the protected-`typ` controls, crit and
  alg-presence order, VC-JOSE-COSE's `typ`-first order, `typ` in both buckets, content type unprotected.
- **Mutants** (failing tests out of the Cose project):

  | Mutant | Failing |
  |---|---|
  | `typ` check removed | 8 |
  | codec never sets the `typ` flag | 8 |
  | codec always sets it (over-rejection) | 21 |
  | flag only for text values | 2 |
  | `typ` check before the alg bucket check | 1 |
  | `typ` check after the text and ill-typed alg checks | 1 |
  | `typ` check after the alg mapping | 2 |
  | `typ` check before the crit checks | 2 |
  | wrong code (`MalformedMessage`) | 7 |
  | `typ` check only for tagged messages | 2 |
  | payload: throw again | 2 |
  | payload: check removed | 2 |
  | payload: wrong code | 2 |
  | payload: prefer the detached payload | 2 |
  | alg presence check after the `typ` check | 2 |
  | alg presence check removed | 11 |
  | alg value branch with the wrong code | 3 |
  | VC-JOSE-COSE `typ` message order reverted | 3 |

  (Counts are from the head at the time each mutant ran, before the Cwt and VC-JOSE-COSE rows were added.) A
  probe that throws from the new `typ` branch is reached only by the new tests.
- **Gate** on `2b1fda4`: Release build `/warnaserror` 0 warnings, 0 errors; tests 5,775 passed, 0 failed, 0
  skipped (ApiSurface 9, DI 11, Cose 321, Jose 2,156, Legacy 633, Rdfc 1,702, Core 943); ac-6, ac-7 and ac-9
  coverage exit 0; all 16 samples exit 0; whitespace clean. ac-12 and ac-10 were not rerun locally for Part 2
  (no serialization, packaging or dependency change); hosted CI runs both.

### Part 3

- **Files.** `Internal/CwtClaimsCodec.cs` (`ReadNumericDate`: one inclusive range for integers and floats),
  `Cwt.cs` (skew compared with a date difference; XML), `CwtValidationOptions.cs` (XML). Tests:
  `CwtNumericDateRangeTests.cs` (new).
- **Revert proof** (head tests, `src/DataProofsDotnet.Cose` from `b4d71da`): 57 fail, 413 pass. The 57 are the
  integer dates outside the range inside Int64, the floats from -253402300799 to just below 0001-01-01 (an
  `ArgumentOutOfRangeException` on the base), the floats less than a millisecond before 0001-01-01 (read as
  0001-01-01 on the base), each through both `DecodeClaims` and `Verify` and for `exp`, `nbf` and `iat`, and the
  skew rows that overflowed. The passing new rows are guards: values the base already refused (beyond Int64,
  non-finite, above the maximum), the in-range ends in both encodings, and the skew rows that never overflowed.
- **Mutants** (failing tests out of the Cose project):

  | Mutant | Failing |
  |---|---|
  | integer range check removed | 24 |
  | integer maximum off by one | 6 |
  | integer maximum refused (over-rejection) | 10 |
  | float bound back to ±253402300799 | 12 |
  | float minimum refused (over-rejection) | 3 |
  | float NaN/Infinity check removed | 6 |
  | float minimum with a 1 ms tolerance | 12 |
  | `exp + clockSkew` again | 4 |
  | `nbf - clockSkew` again | 4 |
  | `exp` boundary made exclusive | 1 |
  | `nbf` boundary made inclusive | 2 |
  | floats read as whole seconds | 6 |

- **Gate** on `dee8a75`: Release build `/warnaserror` 0 warnings, 0 errors; tests 5,924 passed, 0 failed, 0
  skipped (ApiSurface 9, DI 11, Cose 470, Jose 2,156, Legacy 633, Rdfc 1,702, Core 943); ac-6, ac-7 and ac-9
  coverage exit 0; all 16 samples exit 0; whitespace clean. ac-12 and ac-10 were not rerun locally (no
  serialization, packaging or dependency change); hosted CI runs both.
- **Same class in COSE/CWT/VC-COSE:** no other date or `TimeSpan` arithmetic and no other Unix-time conversion
  on a decode path; `Cwt.SignAsync` writes `ToUnixTimeSeconds()` of a `DateTimeOffset`, always inside the range.
  Same-class findings outside COSE/CWT are reported to the owner.

### Part 4

- **Files.** `src/DataProofsDotnet.Jose/Jwt/JwtHandler.cs` (three comparisons; XML), `JwtValidationOptions.cs`
  (XML). Tests: `tests/DataProofsDotnet.Jose.Tests/Jwt/JwtDateRangeEdgeTests.cs` (new): `exp`, `nbf` and `iat` at and
  within 30 s of both ends, current time at 2026, `MaxValue`, `MinValue` and at +14:00, skews 0, 60 s, -1 day,
  `TimeSpan.MaxValue` and `TimeSpan.MinValue`, each judged against the documented comparison in 128-bit ticks; the
  boundary at the end of the range for each claim; a current time at +05:30.
- **Revert proof** (head tests, `JwtHandler.cs` from `1329842`): 180 of 312 fail, every one with
  `ArgumentOutOfRangeException`; the 132 that pass are the rows the old form computed without overflow, the
  boundary rows and the offset rows, and each matches the 128-bit comparison.
- **Differential** (scratch, mine): 20,000 checks, the same tokens, current times (including other offsets) and
  skews (including `TimeSpan.MinValue`/`MaxValue` and random 64-bit values) against the published 2.1.0 and the head.
  2.1.0 threw on 8,579 and the head on none; on the 11,421 where 2.1.0 returned a result, the head returned the same
  result every time. The adversarial pass ran a larger one (141,860 verifies, 66,200 compared, no difference;
  reported).
- **Mutants:** each old comparison restored (24 failures each); each boundary made inclusive (2 each); `exp` and
  `nbf` directions flipped (33, 29); the `iat` skew ignored (10); clock time instead of instants (19); a
  `TimeSpan.MinValue` skew read as zero (32). The first seven counts are over the whole Jose project before the
  offset and `TimeSpan.MinValue` rows were added; the last two are over the final test class.
- **Gate** on `59e244f`: Release build `/warnaserror` 0 warnings, 0 errors; tests 6,074 passed, 0 failed, 0 skipped
  (Jose 2,306); ac-6, ac-7 and ac-9 exit 0; all 16 samples exit 0; whitespace clean.

## Adversarial review

Two independent passes, each briefed without my conclusions, in a detached worktree. Every finding below was
reproduced on head and base before it was acted on, except where marked reported.

| # | Finding | Severity | Introduced? | Disposition |
|---|---|---|---|---|
| 1.1 | The docs said an unprotected or empty-bucket `alg` "fails with `MissingAlgorithm`"; the crit checks run first and report their own codes | P3 | yes (wording) | Narrowed in `6db5e46`; the order is pinned by six tests (the reordering mutant fails them) |
| 1.2 | The PRD paragraph was inserted inside the paragraph that ends "Generic COSE payloads are byte strings." | P3 | yes | Fixed in `6db5e46` |
| 1.3 | The narrowing of RFC 9052 §3.1's external-data route was stated only in the CHANGELOG | P3 | yes | Test with external data that encodes `alg` (base verifies it, head refuses it); XML on `Verify` and `ExternalData`; PRD; `6db5e46` |
| 1.4 | "`Decode` still reports such an `alg`" is true only for supported values; a test summary claimed a control for every shape | P3 | yes (wording) | Narrowed in `6db5e46` |
| 2.1 | The untagged, CWT `18()`, untagged CWT and detached-payload paths had no test; two mutants survived (reported) | P3 | yes (test gap) | Tests with controls in `6ec7192`; both mutants now fail |
| 2.2 | The value-kind test summary claimed every value; an out-of-range value fails decoding instead; no unsigned value | P3 | yes | Summary narrowed to values that decode; unsigned row added; its mutant now fails |
| 2.3 | The empty-protected test claimed to cover an empty unprotected bucket | P3 | yes | Rows added |
| 2.4 | Control test summary wording; CHANGELOG line wrap | P3 | yes | Fixed in `6ec7192` |

No P1 or P2 finding. Pass 2 reviewed the pass-1 fixes; its fixes are tests and wording, each backed by a mutant
that fails without it, so there is no pass 3.

### Part 2

One independent pass over `7f7a5ef..fb7d84b`, briefed without my conclusions. Each finding below was reproduced
on head and base before it was acted on.

| # | Finding | Severity | Introduced? | Disposition |
|---|---|---|---|---|
| 3.1 | An empty protected bucket plus an unprotected `typ` reported `InvalidType`, contradicting the `alg` sentences ("the failure is `MissingAlgorithm`") | P3 | yes | Fixed in code (`66c1ccc`): alg presence in the protected bucket is checked before `typ`; two order rows per entry point |
| 3.2 | The PRD put VC-JOSE-COSE in the `typ` order sentence; it checks `typ` first | P3 | yes | Wording narrowed; VC-JOSE-COSE order rows added (`2b1fda4`) |
| 3.3 | "whatever its value" was tested for text and integer only | P3 | yes | Seven more value kinds and a non-preferred label encoding, for both entry points |
| 3.4 | VC-JOSE-COSE said "the header is absent" for an unprotected non-text `typ` | P3 | no (base too) | Message names the bucket (`66c1ccc`); integer row added |
| 3.5 | The payload sentences read as unconditional; earlier checks report their own codes. A null `byte[]` counts as a supplied detached payload | P3 | yes | Wording narrowed; XML note and a test row |

No P1 or P2 in the delta. The fixes are small and each is backed by a mutant that fails without it, so there is
no second pass.

### Part 3

One independent pass over `b4d71da..6710158`, briefed without my conclusions. Findings 4.1, 4.3 and 4.4 were
reproduced on head and base before they were acted on; 4.2 is a wording correction.

| # | Finding | Severity | Introduced? | Disposition |
|---|---|---|---|---|
| 4.1 | A float less than a millisecond before 0001-01-01 was read as 0001-01-01 before and is refused now; the plan said nothing that verified before is refused | P3 | yes | Kept the refusal (the JOSE rule judges the value itself); named in the CHANGELOG and Decision 13; rows pin it (a tolerance mutant fails 12) |
| 4.2 | "kept to the millisecond": the conversion truncates toward zero, so a fraction can read a millisecond early, as before | P3 | yes (wording) | Reworded in the PRD and the codec comment; behaviour unchanged |
| 4.3 | The `exp` overflow needed a skew of a second or more; a sub-second skew did not overflow | P3 | yes (wording) | CHANGELOG narrowed |
| 4.4 | Integers beyond Int64 were already refused as malformed | P3 | yes (wording) | CHANGELOG narrowed |

No P1 or P2. The exception contract held across a 143-shape matrix per claim, 400k mutated claim sets and six
option sets (reported). The skew rewrite matched the old comparison wherever the old one did not throw, over 48,000
random checks (reported). The fixes are wording and test rows, each row backed by a mutant, so there is no second
pass.

### Part 4

One independent pass over `1329842..59e244f`, briefed without my conclusions. No P1 or P2, nothing security-relevant.

| # | Finding | Severity | Introduced? | Disposition |
|---|---|---|---|---|
| 5.1 | No test used a current time in a non-zero offset or a `TimeSpan.MinValue` skew; a clock-time mutant and a MinValue-as-zero mutant survived | P3 | yes (test gap) | Rows added; both mutants fail now (19, 32) |
| 5.2 | The plan inverted RFC 7519 §4.1.4 | P3 | yes (wording) | Fixed |
| 5.3 | "at or within 60 s": exactly 60 s did not throw | P3 | yes (wording) | "less than 60 s" |
| 5.4 | The plan cited a differential it did not record | P3 | yes | Recorded under Verification, Part 4 |
| 5.5 | `ClockSkew` XML, CHANGELOG scope and a code comment were vague | P3 | yes (wording) | Narrowed |

Pre-existing and left as it is: the `Verify` XML says exceptions are for null arguments; an empty `jwt` and a null
`AllowedAlgorithms` also throw (caller misuse).

## Claim audit

| Claim | Kind | Evidence | Verdict |
|---|---|---|---|
| RFC 9052 §3.1 quote; §4.3 external data | citation | read in RFC 9052 text, §3.1 and §4.3 | holds |
| The three verify APIs take `alg` only from the protected header | behaviour, absolute | rows per entry point, per tag form, per algorithm, with external data and a detached payload | holds |
| An unprotected `alg` does not verify "whatever its value" | absolute | four value kinds that decode, four algorithms; out-of-range integers fail decoding (`MalformedMessage`, codec `OverflowException` path) | holds |
| An empty protected header (`h''`, `h'a0'`) does not verify | behaviour | rows for both encodings, with and without other unprotected parameters, at all three entry points | holds |
| `MissingAlgorithm` once decoding and the crit (and VC-COSE `typ`, content type) checks pass | behaviour, order | crit-order rows at three entry points; VC-COSE `typ` and content-type order tests | narrowed (pass 1), holds |
| Refused even when `ExternalData` is set; the sender must move `alg` to the protected header | behaviour, instruction | test with external data, and its protected-`alg` control that verifies with the same data | holds |
| `Decode` unchanged; reports a supported `alg` from either header | behaviour | Decode tests; base and head Decode output equal on the probe set | narrowed (pass 1), holds |
| `alg` in both headers refused as `MalformedMessage`, as before | behaviour | rows at three entry points pass on the base and head | holds |
| Signers have put `alg` in the protected header since 1.0.0; their messages still verify | history, behaviour | `EncodeProtectedHeaders` at every tag; 36 messages from published 1.0.0, 1.5.0, 2.1.0 verify; own-signer test | holds |
| RFC 8392 A.3 still verifies; cose-wg `sign-pass-01` is refused | behaviour | `CwtTests`; `UnprotectedAlgorithmFixtureIsRefused` | holds |
| PROVENANCE: the vector has no external data; the file is unchanged | fact | fixture JSON has no `external` member; `git diff 8f7a102 -- tests/fixtures/cose-wg/sign1-tests` empty | holds |
| Two other implementations refuse `sign-pass-01` | interop | run in the scratchpad: `System.Security.Cryptography.Cose` 10.0.16, go-cose 1.3.0 | holds |
| `JwsParser` takes `alg` only from the protected header | fact | `JwsParser.cs`, `sig.ProtectedHeader.Alg` | holds |

### Part 2

| Claim | Kind | Evidence | Verdict |
|---|---|---|---|
| RFC 9596 §2 quote; values are text or a CoAP content-format integer | citation | RFC 9596 text, §2 | holds |
| `CoseSign1.Verify` and `Cwt.Verify` refuse an unprotected `typ`, whatever its value, with `InvalidType` | behaviour, absolute | rows for text, integer and seven other kinds at both entry points, every tag form | holds |
| Order: after crit and the alg-in-protected check, before the alg value; VC-JOSE-COSE checks `typ` first | order | order theory at three entry points | narrowed (3.1, 3.2), holds |
| `VcCose.Verify` already returned `InvalidType` | behaviour | VC-JOSE-COSE rows pass on the base | holds |
| `Decode` reports a text `typ` from either bucket | behaviour | Decode row | holds |
| Content type: no bucket set by RFC 9052 §3.1; accepted unprotected; only the protected bucket is signed (§4.4) | citation, behaviour | RFC 9052 §3.1, §4.4; unprotected content-type rows at two entry points | narrowed, holds |
| Signers put `typ` only in the protected header since 1.0.0 | history | `EncodeProtectedHeaders` and `EncodeMessage` at every tag | holds |
| No cited example carries a `typ` | fact | cose-wg JSON keys; RFC 9052 Appendix C and RFC 8392 Appendix A text; W3C examples with bytes shown | narrowed (W3C), holds |
| Embedded payload with a detached payload: a result, `PayloadMissing` once earlier checks pass, never verified in place of the caller's, even for equal bytes | behaviour | three rows (equal, different, null array); revert proof (throws on the base) | narrowed (3.5), holds |
| `PayloadMissing` is the code for the opposite case | behaviour | existing detached-without-payload test | holds |

### Part 3

| Claim | Kind | Evidence | Verdict |
|---|---|---|---|
| RFC 8392 §2 and RFC 7519 §2 quotes; no range in either | citation | RFC texts, §2 each | holds |
| Out-of-range NumericDate: `DecodeClaims` throws exactly `CoseException`, `Verify` returns `MalformedClaims` | behaviour, contract | 19 value kinds × `exp`/`nbf`/`iat` × both entry points | holds |
| The ends decode exactly, in both encodings; fractions truncate toward zero to milliseconds | behaviour | in-range rows: ±0.5 s inside each end (exact instants) and, since review round 1, ±1/512 s near the epoch (±1 ms; rounding would give ±2 ms) | narrowed (4.2), corrected in round 1, holds |
| Before: integers inside Int64 and floats down to a millisecond before 0001-01-01 raised `ArgumentOutOfRangeException`; a float less than a millisecond before was read as 0001-01-01 | history | revert proof on `b4d71da` | narrowed (4.1, 4.4), holds |
| JOSE reads JWT and SD-JWT NumericDates with the same range | fact | `JwtClaims.cs` range constants and checks; SD-JWT `ValidityWindow` | holds |
| `exp` at 9999-12-31T23:59:59Z with a skew of a second or more, and `nbf` at 0001-01-01 with any positive skew, raised before; now not expired / valid | history, behaviour | skew rows (1 min, `TimeSpan.MaxValue`, `ValidationTime` at both ends) | narrowed (4.3), holds |
| `ClockSkew` up to `TimeSpan.MaxValue` is allowed | behaviour | maximum-skew rows | holds |
| `Cwt.SignAsync` writes every date inside the range | behaviour | own-signer test with `MinValue`/`MaxValue` dates, with and without skew | holds |

### Part 4

| Claim | Kind | Evidence | Verdict |
|---|---|---|---|
| No `ArgumentOutOfRangeException` for dates near the ends or very large skews | behaviour, contract | 300-row theory; differentials (mine and reported) | holds |
| Results unchanged wherever the old comparison did not throw; `now == exp + skew` still valid | behaviour | differential (11,421 compared, 0 different); boundary rows pass on the base and the head | holds |
| A negative skew narrows the window; `TimeSpan.MaxValue` turns the three checks off | behaviour | rows with -1 day and `TimeSpan.MaxValue` judged by the 128-bit comparison | holds |
| The SD-JWT window already compares differences | fact | `ValidityWindow` source | holds |

## Review

### Merge of `origin/main` at `5119a51` (PR #107), before any review

- Merged, not rebased, as `7b7d0ee`. One conflict, in `CHANGELOG.md` `### Fixed`: both sides added entries at the
  top; all are kept, #107's documentation-correction entry first, then this PR's three (payload placement, CWT
  NumericDates, JWT skew).
- Auto-merged and read together: the XML of `CoseSign1.Verify`, `Cwt.Verify` and `VcCose.Verify`, PRD FR-19 and the
  README "COSE message identity" section. #107's deduplication and reuse text names the protected header values,
  the external AAD, the detached payload and, for CWT, the clock skew; this PR's sentences on the `alg` and `typ`
  buckets, payload placement, the NumericDate range and the skew comparison agree with it. No wording changed.
- `origin/main` changed no COSE or JOSE code (XML only), so the earlier proofs stand.

### PR #108 review, round 1 (review 6415299206 on `7728a7d`, 2026-12-18T17:42:21Z)

The whole round: one thorough review, no PR or inline comments. No P1 or P2; two P3 findings.

1. **Scope the header rules to the verifier that enforces them.** Reproduced on `7728a7d` with one signed envelope:
   protected `alg` and `typ`, unprotected `3 = application/vc`: `CoseSign1.Verify` verifies, `VcCose.Verify` fails
   with `InvalidContentType` (pre-existing VC-JOSE-COSE rule); with label 3 protected, both verify. An unprotected
   `typ` with no `alg` gives `MissingAlgorithm` from `CoseSign1.Verify` and `Cwt.Verify` and `InvalidType` from
   `VcCose.Verify`. Fix (docs and one test): the content-type wording in `CoseSign1Message.ContentType`, PRD FR-19 and
   the CHANGELOG `typ` entry now names `CoseSign1.Verify` and `Cwt.Verify` as accepting either bucket and
   `VcCose.Verify` as requiring `application/vc` protected; PRD AC-4 names VC-JOSE-COSE's two protected headers,
   content type (3) `application/vc` and typ (16) `application/vc+cose`; the `Type` property and the `InvalidType`
   code state the check order (`MissingAlgorithm` first for COSE and CWT); `CoseSign1Message.Algorithm` and the
   cose-wg PROVENANCE name the verifiers. Sweep: every sentence this PR adds about which verifier refuses what was
   read again; the rest already name their verifier or sit on a single method's options. New test
   `OnlyVcCoseRequiresAProtectedContentType` pins the contrast on one envelope.
2. **The CWT tests could not tell truncation from rounding.** Reproduced: `(long)Math.Round(value * 1000d)` at
   `CwtClaimsCodec.cs:224` passed all 470 Cose tests. Fix: `InRangeDates` rows at +1/512 s and -1/512 s (1.953125 ms,
   exact in binary) for `exp`, `nbf` and `iat`, expecting +1 ms and -1 ms. They pass on the head and with the
   `8f7a102` codec (which truncated too), and the rounding mutant fails all six. The plan's claim-audit row for
   truncation now cites them.

No behaviour change; no adversarial pass needed for documentation and test rows. Not folded in (owner's call):
nothing.

### PR #108 review, round 2 (review 6415660969 on `7e56da2`, 2026-12-18T18:05:02Z)

The whole round: one thorough review, no PR or inline comments. Both round-1 findings resolved; no runtime blocker; two
P3 findings.

1. **Attribute the strict header rules to `VcCose.Verify`.** Reproduced on `7e56da2`: an envelope with protected `alg`
   and `typ = application/vc+cose` and no label 3 verifies through `CoseSign1.Verify` and fails `VcCose.Verify` with
   `InvalidContentType`; with protected `3 = application/vc` both verify; a more specific content type is refused by
   `VcCose.Verify` too. W3C VC-JOSE-COSE (Recommendation, 13 October 2026) §3.3.1: "The typ (16) header parameter, as
   described in COSE "typ" (type) Header Parameter, SHOULD be application/vc+cose. The content type (3) header
   parameter SHOULD be application/vc. The content type (3) header parameter is optional, and can be used to express a
   more specific media type than application/vc when one is available." RFC 9596 §2 forbids an unprotected `typ`.
   Fix (wording only; result codes unchanged): the `VcCose` class, constants, `EnvelopeCredentialAsync` and `Verify`
   XML, the `InvalidContentType` and `InvalidType` code docs, the `CoseSign1Message.ContentType` remarks, the
   `CoseSign1VerificationResult.Verified` doc, PRD FR-19 and AC-4, the CHANGELOG `typ` entry and the VC-JOSE-COSE
   sample's COSE comment now describe the exact pair as this library's stricter profile, which `VcCose.Verify`
   enforces, and cite §3.3.1's recommendation. The six `VcCose.Verify` failure messages say "This library's
   VC-JOSE-COSE profile requires …" instead of "VC-JOSE-COSE requires …". The released CHANGELOG sections make no
   such attribution. The JOSE half (PRD AC-3, the sample's JOSE comment) is outside this PR and is reported to the
   owner.
2. **Citation.** CoAP content format 61 (`application/cwt`) is registered in RFC 8392 §9.3.1, not §9.2; the test
   comment now says so.

No behaviour change; no adversarial pass. Not folded in (owner's call): the JOSE-half wording.
