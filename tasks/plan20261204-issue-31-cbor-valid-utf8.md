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

This section records the pre-rebase head `c11274a`, based on #90 at `9cb490b`, when the
conformance class held 10 tests. Review round 1 below records the current coverage and counts.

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

### PR #91 review, round 1 (reviews 6247386514 and 6247551961 on `e06aa49`, 2026-12-08)

Findings:

1. Reviews 6247386514 and 6247551961 found that the invalid-UTF-8 rows for `iss`, `sub` and `aud`
   called only `Cwt.DecodeClaims`. Issue #31 asks for a structured verification failure for each
   claim. The existing signed test, `NonMapClaimsPayloadIsMalformedClaims`, fails before the reader
   reaches a claim value.
2. Review 6247551961 found that the PR body still cited the pre-rebase 4,940-test run without
   saying so. The hosted Ubuntu run on `e06aa49` reports 5,224 tests (job 147721291126).

Reproduction: on `e06aa49` no test covered the signed path, so the gap was in coverage. The new
test shows why it matters. With the claims reader back on `Lax`, which is the base behaviour, a
validly signed CWT with invalid UTF-8 in `iss`, `sub` or `aud` verifies.

Fix, first commit: `e1f5a76` added a signed theory over the same three claim keys. Each row signs
the claims bytes with `CoseSign1.SignAsync` (Ed25519) and calls `Cwt.Verify` with the matching
public key. It asserts `Verified == false` and `Failure.Code == MalformedClaims`. The decode-only
theory stays.

Controls for `e1f5a76`, with the signed theory run alone:

| Production code | Failed | Passed | Failing assertion |
| --- | ---: | ---: | --- |
| `e1f5a76` (Strict) | 0 | 3 | none |
| Claims reader alone back to `Lax` | 3 | 0 | `Verified` was `True` |
| Exact base codec files (`origin/main`) | 3 | 0 | `Verified` was `True` |
| `Cwt.Verify` maps the claims failure to `MalformedMessage` | 3 | 0 | `Failure.Code` was `MalformedMessage` |

With the claims reader on `Lax`, the decode-only theory also fails all three rows.

#### Adversarial pass 1 (over `e1f5a76`)

I reproduced every finding below myself. Finding 1 was measured on the head and on the base codec
files. For findings 2 and 3, I ran the mutants against the `e1f5a76` tests over the whole COSE project:
all 142 tests passed under each of 11 single-call-site mutants and under the ordering mutant.

| # | Finding | Severity | Introduced? | Disposition |
| --- | --- | --- | --- | --- |
| 1 | Strict mode's duplicate-key tracking runs before the signature check. A 16 MB COSE_Sign1 whose unprotected header nests maps as keys took 368 ms to reject (base: 0 ms). A 12 MB header map with 2M entries allocated 111.8 MB (base: 0.0 MB). The cost grows linearly with input size at a fixed depth, and the reader rejects total nesting above 64 (probe: 64 accepted, 65 refused, on head and base). | P3 | Yes | Not folded in (owner's call, below) |
| 2 | The "including text in skipped values" claim had no test for CWT claims or for several header positions. An unchecked skip at any one of those call sites left every test green. | P3 | Yes (claim added here) | Fixed in `fdca378` |
| 3 | The FR-19 sentence "After signature verification, malformed CBOR in the CWT claims set yields `MalformedClaims`" was not pinned. Decoding claims before the signature check left every test green. | P3 | Yes (sentence added here) | Fixed in `fdca378` |
| 4 | This plan's Review section still gave the pre-rebase counts and test descriptions without saying so. | P3 | Yes | Fixed in this record |
| 5 | The released 1.4.0 and 1.5.0 CHANGELOG entries that list the #31 limitation were not annotated, as the #38 entry is. | P3 | Yes | Fixed in `530079b` |

Fix, second commit: `fdca378` gives every header and claims call site that reads or skips a value
a row with invalid UTF-8 in that position. Header rows run through `CoseSign1.Verify`
(`MalformedMessage`) and `CoseSign1.Decode` (`CoseException`). Claims rows run through
`Cwt.DecodeClaims` and through a validly signed `Cwt.Verify` (`MalformedClaims`). New rows cover
text split inside a scalar across indefinite-length chunks (RFC 8949 §3.2.3) and simple value 0 in
the two-byte encoding, in a header and in the claims. `CwtChecksTheSignatureBeforeDecodingClaims`
signs malformed claims with one key and verifies with another, which must give `InvalidSignature`.

Mutants for `fdca378`. Each makes one call site non-validating: an unchecked `SkipValue`, or a text
read through a `Lax` reader.

| Mutant | Rows that fail |
| --- | --- |
| Header text label read | protected and unprotected text label |
| Skip of a text label's value | ignored value of a text label |
| `alg` text read; `alg` other-shape skip | alg text; alg with an array value |
| Content-type text read; other-shape skip | protected content type; content type with an array value |
| `kid` other-shape skip | kid with an array value |
| `typ` text read; other-shape skip | typ text; typ with an array value |
| Skip of an unknown integer label's value | extension array; header simple value |
| `crit` text label read | text label inside crit |
| `iss`, `sub` or `aud` read | that claim, decode-only and signed (`iss` also fails the chunk-split row) |
| Skip of an unregistered integer claim | that row and the claims simple-value row, decode-only and signed |
| Text claim key read; its value's skip | the matching row, decode-only and signed |
| `Cwt.Verify` decodes claims before the signature check | `CwtChecksTheSignatureBeforeDecodingClaims` |
| Exact base codec files (`origin/main`) | 30 of 33; the ordering test and the two interoperability controls pass |

Fix, fourth commit: `25d848f` came out of the claim audit. Header rows also assert
`MalformedMessage` from `Cwt.Verify` and `VcCose.Verify`. Each of those assertions, run alone,
fails all 12 header rows on the base outer reader. A new theory requires an ignored header value
with duplicate encoded map keys, or a two-byte simple value below 32, to fail. Both rows fail when
that skip is unchecked or the outer reader is on `Lax`. The RFC 8949 comments now quote §3.2.3
and §3.3.

Local gate (macOS arm64):

- On `25d848f`: Release build with warnings as errors, 0 warnings and 0 errors. Solution tests:
  5,248 passed, 0 failed, 0 skipped. API Surface 8, Core 796, COSE 163, Dependency Injection 11,
  JOSE 2,071, Legacy 617 and RDFC 1,582. `git diff origin/main...HEAD --check` was clean.
- On the tree of `530079b`: AC-6, AC-7 and AC-9 exited 0, and so did all 16 samples. `25d848f`
  changes only the COSE tests.
- Not run locally: AC-1, AC-8, AC-10 and AC-12. Round 1 changes only the COSE tests, the CHANGELOG
  and this plan. Hosted CI runs those jobs.

Adversarial pass 2, over `fdca378` and `530079b`, was still running when the owner asked for the
push of `9427a5f`. Its results are below.

Hosted CI on `9427a5f`: all 12 checks passed (run 48185626007). The Ubuntu job passed 5,248 tests
with zero skips, including 163 COSE tests.

#### Claim audit

| Claim | File | Kind | Evidence | Verdict |
| --- | --- | --- | --- | --- |
| The Unreleased fix rejects invalid UTF-8 in COSE headers and CWT claims (two dated notes) | `CHANGELOG.md`, 1.5.0 and 1.4.0 | Behaviour | 12 header rows through four entry points; 8 claims rows through `DecodeClaims` and a signed `Cwt.Verify` | holds |
| Invalid UTF-8 is rejected "including text in skipped values" | `CHANGELOG.md` Unreleased, FR-19 | Behaviour | A row per skip site; 11 single-site mutants each fail their row | test added |
| "Verification reports `MalformedMessage` for headers" | `CHANGELOG.md` Unreleased, FR-19 | Behaviour, three verify APIs | `CoseSign1.Verify`, `Cwt.Verify` and `VcCose.Verify` assertions | test added |
| "After signature verification, malformed CBOR in the CWT claims set yields `MalformedClaims`" | FR-19 | Behaviour and order | Signed rows; `CwtChecksTheSignatureBeforeDecodingClaims` | test added |
| Strict decoding rejects duplicate encoded map keys and invalid simple-value encodings | `CHANGELOG.md` Unreleased | Behaviour | Claims: duplicate-key test and simple-value row. Headers: `IgnoredHeaderValuesMustBeStrictCbor` | test added |
| UTF-8 bytes of one scalar cannot span chunks (§3.2.3); `0xF8` followed by a byte below `0x20` is not well-formed (§3.3) | test comments | Citation | RFC 8949 text read at both sections | holds, after the §3.3 wording was corrected |
| The hosted Ubuntu run on `e06aa49` reports 5,224 tests | this record | Count | Job 147721291126 log, summed per project | holds |
| JOSE headers parse with `AllowDuplicateProperties = false` | this record | Code fact | `JwsProtectedHeader.cs:107` uses `JoseJson.StrictDocument` | holds |

#### Adversarial pass 2 (over `fdca378` and `530079b`, reported after the `9427a5f` push)

It found no P1 or P2. For findings 1 to 3 I ran the surviving mutants on `9427a5f`: all 163 COSE tests
passed under each. For finding 6 I probed head and base: both gave the same results.

| # | Finding | Severity | Introduced? | Disposition |
| --- | --- | --- | --- | --- |
| 1 | The generic header skips (an extension value, a text label's value) had rows in the unprotected bucket only. Making them unchecked in the protected bucket alone passed every test. | P3 | Yes (test gap) | Fixed in `7fc919d` |
| 2 | No header control accepted valid rich UTF-8. Refusing non-ASCII text or U+FFFD in the content type passed every test. | P3 | Yes (test gap) | Fixed in `7fc919d` |
| 3 | The chunk-split row had no valid chunked control. Refusing every indefinite-length `iss` passed every test. | P3 | Yes (test gap) | Fixed in `7fc919d` |
| 4 | The §3.3 test comments misstated the rule for simple values 24 to 31. | P3 | Yes | Already fixed in `25d848f` |
| 5 | Header invalid UTF-8 was untested through `Cwt.Verify` and `VcCose.Verify`. Duplicate keys inside a skipped header value were untested. The header simple-value test checked `Verify` only. | P3 | Yes (test gap) | The first two already fixed in `25d848f`; the `Decode` assertion added in `7fc919d` |
| 6 | "Valid noncanonical encodings remain accepted where supported" leaves an exception unstated. Indefinite-length text is refused as a header label or claim key and ignored as a `typ` value. A chunked `iss` decodes. | P3 | No (same on base) | Fixed in `84a74c0` at the owner's request (below) |
| 7 | In `HeaderTextMustBeValidUtf8`, `Verified.Should().BeFalse` cannot fail, because every header row has an empty signature. The failure code and `Decode` assertions are the ones that discriminate. | P3 nit | Yes | Kept; the test name claims no more |

Fix: `7fc919d` adds the two protected-bucket rows. It runs the ignored-header-value theory in both
buckets and through `Decode`. The header acceptance control now decodes rich UTF-8, including a
literal U+FFFD, in the content type and `typ`. The claims control decodes an issuer split into
valid chunks. With those tests, each of the six mutants fails its target:

| Mutant | Rows that fail |
| --- | --- |
| Extension skip unchecked in the protected bucket | the protected extension row; both protected ignored-value rows |
| Text label value skip unchecked in the protected bucket | the protected text-label-value row |
| Content type refuses non-ASCII text; refuses U+FFFD | the header acceptance control |
| `typ` refuses non-ASCII text | the header acceptance control |
| `iss` refuses every indefinite-length text | the claims acceptance control |

Local gate on `7fc919d`: Release build with warnings as errors, 0 warnings. 5,252 tests passed,
0 failed, 0 skipped (COSE 167). `git diff origin/main...HEAD --check` was clean.

#### Chunked strings (pass 2 finding 6, fixed at the owner's request on 2026-12-08)

I swept for every type check that accepted only a definite-length string. Seven sites read text or
a byte string only in definite-length form. `ParseHeaderMap` text labels, `ReadCriticalHeaders`
text labels and `CwtClaimsCodec` text claim keys refused chunked strings. The `alg` text branch
reported them as an invalid value. The content-type, `typ` and `kid` branches ignored them. The
outer protected bytes, payload and signature already use `ReadByteString`, which joins chunks.
Neither codec file changed between `v2.1.0` and `origin/main`.

Tests first, on the decoder before the fix (`d6fcfc2`), six tests failed for the stated reason:

- `CoseAcceptsChunkedTextAndByteStringsInHeaders`: chunked header labels refused.
- `VcCoseVerifiesChunkedTypAndContentType`: a validly signed envelope with chunked `typ` and
  content type returned `InvalidType`.
- `ChunkedHeaderTextIsReadLikeDefiniteText`:
  - for `alg`, a different failure message ("neither an integer nor a text string");
  - for `crit`, `MalformedMessage` instead of `UnknownCriticalHeader`.
- `CwtAcceptsValidNoncanonicalMapWithRichUtf8`: a chunked claim key refused.
- The new claims row with a chunked key split inside a scalar: a shape error instead of a
  malformed-claims error.

Fix: `84a74c0` adds the indefinite-length state to each of the seven checks. Each check then calls
the same `ReadTextString` or `ReadByteString`. `d6fcfc2` first moves the hand-signed COSE_Sign1
helper into `TestCose`, as a separate refactor commit that passes alone.

Mutants on `84a74c0`. Each reverts one site:

| Reverted site | Tests that fail |
| --- | --- |
| Header text label | chunked header acceptance; `crit` equivalence |
| `alg` text | `alg` equivalence |
| Content type | chunked header acceptance; signed VC-COSE |
| `kid` | chunked header acceptance |
| `typ` | chunked header acceptance; signed VC-COSE |
| `crit` text label | `crit` equivalence |
| Claim key | the claims acceptance control (the tests-first run above) |
| Claim key read through an unchecked skip | the claim-key UTF-8 rows, decode-only and signed |

All 17 UTF-8 call-site mutants still fail at their new line numbers.

Local gate on `84a74c0`:

- Release build with warnings as errors: 0 warnings, 0 errors.
- Solution tests: 5,260 passed, 0 failed, 0 skipped (COSE 175).
- AC-6, AC-7 and AC-9 exited 0, and so did all 16 samples. `git diff origin/main...HEAD --check`
  was clean.
- Not run locally: AC-1, AC-8, AC-10 and AC-12. The decoder change adds no dependency or
  reflection. Hosted CI runs those jobs.

#### Adversarial pass 3 (over `84a74c0`, the chunked-string commit)

It found no bypass, no exception escape and no unbounded cost introduced by the chunked reads.
All seven revert mutants fail; a chunked read of 8M one-byte chunks costs about 1.2 times
the same input as definite labels. I reproduced findings 1 and 2 through the public API on the
head, the parent and `main`; findings 3 by the mutants below.

| # | Finding | Severity | Introduced? | Disposition |
| --- | --- | --- | --- | --- |
| 1 | CWT claim keys were left to the CBOR reader to deduplicate, and it compares encodings. Repeated claim keys still decoded in some shapes, so the CHANGELOG sentence "Strict decoding also rejects duplicate encoded map keys" overstated it. 2.1.0 accepted every repeated claim key. | P2 | No | Fixed in `c635a81` at the owner's request (2026-12-08): claim keys are compared by value; the sentence is replaced |
| 2 | Chunked claim keys let `{"a": 1, (_ "a"): 2}` decode. | P3 | Yes (`84a74c0`) | Fixed in `c635a81` |
| 3 | Four mutants passed every test: chunked text labels compared unequal to definite ones; a chunked `typ` always marked protected; every text `alg` reported as an invalid value; text-label deduplication removed (that gap predates this PR). The chunk-split header rows asserted only the failure code. | P3 | Yes (test gaps) | Fixed in `c635a81` |
| 4 | The fix commit's message said a chunked `alg` had been ignored, and "2.1.0 refused those labels" read as if chunked `crit` labels now pass. | P3 | Yes | Message corrected before the push; CHANGELOG reworded |
| 5 | CWT integer claim keys were compared by encoding, so `1` and `18 01` were two keys. | P3 | No | Fixed in `c635a81` with finding 1 |

Fix: `c635a81` keeps a set of integer keys and a set of text keys (ordinal) in `CwtClaimsCodec`.
A repeated key returns `Duplicate CWT claim key …`, which `Cwt.Verify` reports as
`MalformedClaims`. This mirrors `HeaderBag.TryClaimLabel` for header labels. New tests:

- `CwtClaimKeysMustBeUniqueByValue`: four rows, through `DecodeClaims` and a signed
  `Cwt.Verify`. `CwtIntegerAndTextClaimKeysAreDistinct` is the control: `1` and `"1"` are two
  keys.
- `HeaderIntegerLabelsMustBeUniqueByValue` and `HeaderTextLabelsMustBeUniqueByValue`, with
  `ChunkedAndDefiniteTextLabelsInOneBucketAreDuplicates`.
- `VcCoseRefusesChunkedTypOrContentTypeInTheUnprotectedBucket`.
- `ChunkedHeaderTextIsReadLikeDefiniteText` now also pins the definite outcome, and every
  invalid-UTF-8 header row asserts a UTF-8 reason.

| Mutant on `c635a81` | Tests that fail |
| --- | --- |
| Integer claim-key check removed | iss in two integer encodings |
| Text claim-key check removed | the three text-key rows |
| Integer and text keys pooled as strings | the integer-versus-text control |
| Chunked text labels compare unequal | the three chunked duplicate-label tests |
| Chunked `typ` always protected | the unprotected-bucket VC-COSE test (and an existing VC-COSE test) |
| Every text `alg` is an invalid value | the `alg` row of the equivalence theory |
| Text-label deduplication removed | the four duplicate-text-label tests |
| Integer-label deduplication removed | both integer-label rows and an existing cross-bucket test |

Local gate on `c635a81`: Release build with warnings as errors, 0 warnings; 5,273 tests passed,
0 failed, 0 skipped (COSE 188). AC-6, AC-7, AC-9 and all 16 samples exited 0 on the same
production code, before an amend removed two test rows. `git diff origin/main...HEAD --check`
was clean.

#### Not folded in (owner's call)

- Finding 1, the Strict pre-signature cost. On 2026-12-08 the owner chose to keep the Strict
  readers and record the cost as P3. Round 2 removed it: `84e4390` validates ignored values without the reader's
  key tracking (see "Ignored values" under round 2).

### PR #91 review, round 2 (review 6252090573 on `aba7e45`, 2026-12-09)

Findings:

1. The claim-key set from `c635a81` kept integer keys in a `HashSet<long>`. Keys chosen to share a hash code
   make each insert walk one chain, so the check is quadratic. `Cwt.DecodeClaims` reaches it directly, and
   `Cwt.Verify` reaches it after the signature check.
2. The CHANGELOG said 2.1.0 accepted the repeated-key examples above it, but 2.1.0 refused chunked text keys. The
   PR body's "those values were ignored" also covered `alg`, which 2.1.0 refused as an invalid value.

Reproduction, through the public API, with 40,000 integer keys `(k << 32) | k` (400 KB):

| Path | `aba7e45` | `84a74c0` | `main` (2.1.0 decoder) |
| --- | ---: | ---: | ---: |
| `Cwt.DecodeClaims` | 1,404 ms | 1 ms | 0 ms |
| `CoseSign1.Decode`, unprotected integer labels | 1,457 ms | 1,451 ms | 1,462 ms |

Sequential keys took 2 ms or less on every row. I read the runtime source at v10.0.0. `Int64.GetHashCode` is
`(int)value ^ (int)(value >> 32)`, so these keys all hash to 0. `HashSet<T>` walks the bucket chain on insert.
It rehashes with randomized hashing only for strings ("Value types never rehash").

Same-class sweep: `HeaderBag` keeps integer header labels and protected integer labels in `HashSet<long>`, and the
headers are decoded before the signature check. The second row shows that this predates the PR. The owner chose
on 2026-12-09 to fix it publicly in this PR. Text label and text key sets are `HashSet<string>`, which the runtime
rehashes with randomized hashing after `HashCollisionThreshold` collisions.

Fix: `6d24693` makes the three integer sets `SortedSet<long>`. Three new tests decode 200,000 colliding keys with a
5 s bound: CWT claim keys, and header labels in each bucket.

| Test | `aba7e45` | `6d24693` (first run) |
| --- | ---: | ---: |
| CWT claim keys | 37.7 s | 53 ms |
| Protected header labels (both sets) | 30.7 s | 212 ms |
| Unprotected header labels | 15.6 s | 37 ms |

Reverting any one set to `HashSet<long>` fails its tests: the header label set fails both header rows, the
protected set fails the protected row, and the claim-key set fails the claims test.

The CHANGELOG adds a Security entry for the header labels. It also corrects the 2.1.0 note: 2.1.0 accepted
repeated integer keys and repeated definite-length text keys, and refused every chunked text key. The PR body
names content type, `typ` and `kid` as the ignored values.

#### Adversarial pass 4 (over the sorted-set fix)

It confirmed the sorted sets. `SortedSet<long>` behaves like `HashSet<long>` in every use here (only `Add` and
`Contains`), each revert mutant fails, and integer labels and claim keys stay linear up to 800,000 keys. It also
reported:

| # | Finding | Severity | Introduced? | Disposition |
| --- | --- | --- | --- | --- |
| 1 | Skipping ignored values through the Strict reader cost more than adversarial pass 1 had measured, before the signature check. | P1 | Yes (`e06aa49`) | Fixed in `84e4390` at the owner's request: ignored values are validated by `CborSkip` |
| 2 | The Security entry said "Header labels and the new CWT claim-key check now use sorted sets", but text labels and keys keep hash sets. The runtime rehashes those with randomized hashing after 100 collisions. | P3 | Yes | The entry now names integer labels and keys |
| 3 | The commit message's timing range did not match repeated runs of the protected-bucket test. | P3 | Yes | The message now says "under 0.25 s"; the 2 s bound is now 5 s for slower runners (the mutants take 15 to 37 s) |
| 4 | Duplicate keys inside an ignored value were refused, a change from 2.1.0 that the CHANGELOG did not mention. | P3 | Yes | Moot: `84e4390` ignores them with the value, as 2.1.0 did |

#### Ignored values (`84e4390`)

`CborSkip.SkipValidated` replaces every `SkipValue()` in the two decoders: six in `CoseSign1Codec` and two in
`CwtClaimsCodec`. It reads the item with `ReadEncodedValue(disableConformanceModeChecks: true)`, then walks it
with a Lax reader. Every text string must be valid UTF-8, checked chunk by chunk, and a two-byte simple value must
not be below 32. A spike showed that a Lax reader reports every `F8 xx` as `SimpleValue`, including two-byte
`false` and `null`. One-byte `false` and `null` keep their own states and are always valid. Modeled reads keep
the Strict readers, and the library deduplicates header labels and claim keys itself.

The P3 cost recorded under "Not folded in" came from the reader's key tracking inside ignored values, and the walker
removes it. Through `CoseSign1.Decode` on `84e4390`:

- A 16 MB message whose unprotected header nests maps as keys decodes in 0 ms (it was 368 ms).
- A 12 MB header map with 2M entries decodes in 88 ms and allocates 0 MB (it was 111.8 MB).

Behaviour change from the parent: duplicate keys inside an ignored value are ignored with it, as in 2.1.0.
`DuplicateKeysInsideAnIgnoredHeaderValueAreIgnoredWithIt` (both buckets) and
`DuplicateKeysInsideAnIgnoredClaimAreIgnoredWithIt` pin this. New rows cover invalid text under a tag, as a nested
map key and split across chunks in an ignored value, and a two-byte `false`.

| Mutant on `84e4390` | Tests that fail |
| --- | --- |
| Strict `SkipValue` restored in the header decoder | both header duplicate-ignored rows |
| Strict `SkipValue` restored in the claims decoder | the claims duplicate-ignored test |
| UTF-8 check removed | 19 rows across headers and claims |
| Chunks skipped without checks | the three chunk-split rows in ignored values |
| Map keys not validated | the nested-map-key row |
| Tag content not validated | the three tagged rows |
| Array items not validated | six header array rows |
| Simple-value check removed | seven simple-value rows |

Local gate on `84e4390`:

- Release build with warnings as errors: 0 warnings, 0 errors.
- Tests: 5,287 passed, 0 failed, 0 skipped (COSE 202).
- AC-6, AC-7 and AC-9 exited 0, and so did all 16 samples. `git diff origin/main...HEAD --check` was clean.
- Not run locally: AC-1, AC-8, AC-10 and AC-12. `CborSkip` uses only `CborReader` and `Utf8.IsValid`. Hosted CI
  runs those jobs.

### PR #91 review, round 3 (review 6253026267 on `a65aed0`, 2026-12-09)

Findings:

1. `CborSkip.Validate` recursed once per tag, and the reader's depth limit does not count tags. A long tag chain
   inside an ignored value could exhaust the stack before the signature check. The comment "Recursion is bounded
   by the reader's maximum nesting depth" was false for tags.
2. FR-19 did not say that maps inside ignored values may repeat keys.

Reproduction, in a separate process through `CoseSign1.Decode` on `a65aed0`: 1,000 tags decoded, but 100,000 tags
(about 100 KB) ended the process with "Stack overflow." Adversarial pass 5, which ran over `84e4390` at the same
time, reported the same finding. It put the threshold at about 7,700 tags on a thread-pool thread and found the
crash at all ten skip positions. The parent and `main` returned structured results.

Fix: `041812d` makes the walker one flat pass over the item's tokens, so the reader keeps the nesting. Tags,
containers and string chunks no longer use the call stack, whatever depth limit the host configures. One million
tags decode in a separate process. New tests cover:

- a 100,000-tag chain around valid and around invalid text;
- three tags around valid and around invalid text;
- text after a chunked byte string.

Against the recursive walker, the chain test crashes the test host with a stack overflow. Making any one branch of
the flat walker non-validating fails at least one test. FR-19 now says that values the decoders do not model are
checked for UTF-8 and simple-value encodings, but not for unique map keys.

#### Adversarial pass 5 (over `84e4390`, reported after the `a65aed0` push)

| # | Finding | Severity | Introduced? | Disposition |
| --- | --- | --- | --- | --- |
| 1 | The tag-chain stack overflow above. | P1 | Yes (`84e4390`) | Fixed in `041812d` |
| 2 | Five tests were missing: invalid text as a nested map value, a valid chunk followed by an invalid one, two-byte simple values 24 to 31, and repeated keys at six of the eight skip sites. With them missing, restoring the strict skip at those sites passed every test. | P3 | Yes | Fixed in `b4939ba` |
| 3 | "A simple value below 32 must use its one-byte form" is wrong for 24 to 31, which have no one-byte form. The `84e4390` commit message claimed every walker check had a failing test. | P3 | Yes | The text and exception now say a two-byte simple value must be 32 or more. The commit message is pushed, so this record corrects it |
| 4 | Each ignored entry allocated a second reader. A header or claims map with 1M ignored entries allocated 238 MB, against 102 MB on the parent. | P3 | Yes | Fixed in `b4939ba`: scalars are skipped in place, and the same input allocates 102 MB |

Pass 5 found no validation difference from the parent except the intended one for repeated keys: 116 values at 10
positions, plus 400,000 fuzzed values. It found no exception escape other than the stack overflow.

`b4939ba` mutants, each applied alone:

| Mutant | Result |
| --- | --- |
| Strict skip restored at any one of the eight sites | Its repeated-key row fails (one or two rows) |
| Two-byte simple-value threshold `< 0x18` | 3 rows fail |
| Maps put on the scalar fast path | 9 rows fail |
| Text put on the scalar fast path | Passes. This is an equivalent mutant: the outer readers are Strict, and their skip validates UTF-8 |

Remaining cost, recorded as P3: decoding a header or claims map with 1M ignored integer entries (5.9 MB) allocates
102 MB in 133 ms. `main` allocates 54 MB for the header map and 0 MB for the claims map. The difference is the
value-based integer sets plus the strict reader's tracking of the one top-level map. It is linear, about 17 bytes
per input byte.

Local gate on `b4939ba`:

- Release build with warnings as errors: 0 warnings, 0 errors.
- Tests: 5,306 passed, 0 failed, 0 skipped (COSE 221).
- AC-6, AC-7 and AC-9 exited 0, and so did all 16 samples. `git diff origin/main...HEAD --check` was clean.
