# Plan — issue #93: make JOSE Multikey conversion consistent

Owner intent: complete milestone 2.2.0 through the stacked PR workflow. The owner approved rejecting BLS12-381 Multikeys in JOSE and directing callers to Core for validated BLS conversion.

## Decisions

0. Use the 2.2.0 release line. Base `fix/issue-93-jose-multikey` on PR #95 at `51dac74dfbad9e31431916702eb7f4e712dd374b`. Main after #80 is `fa9e0a4cff8607d5df6940ea48dea6c23eff79af`. On 2026-12-08, after #90 merged, the branch was replayed onto the replayed PR #95 (`16e58cf`, on `main` `95c3272`); see the sync record below.
1. NetCid 1.6.0 decodes the Multikey envelope and checks the supported codec, key width and compressed SEC1 framing. NetCrypto 1.9.1 converts the eight decoded key types to public JWKs. Its NIST decompression reports an invalid point as `CryptographicException` and its secp256k1 decompression reports `ArgumentException`. Wrap both at `FromMultikey` and retain the cause. (2026-12-08: `ToMultikey` now wraps `CryptographicException` too; see the sync record.) Preserve parameter errors for null and empty input and scope the catch to this conversion.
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

### Sync after #90 merged (2026-12-08)

- The owner rebased #91 onto `main` (`95c3272`) as `e06aa49`, and chose to replay #95 and this branch the same way and
  force-push them. This branch replayed without conflict.
- Two test gaps found after the replay, closed with tests:
  - `be00084`: the wrong-width EC cases are refused by Multikey framing before the conversion step, so nothing pinned
    the `MalformedJoseException` wrapping. This commit adds issue #93's four off-curve EC payloads and four invalid BLS
    payloads. Removing the `catch` fails the 4 EC rows; removing the BLS refusal fails the 6 BLS tests.
  - `fb008cd` runs the documented workaround, `PublicKeyMaterial.FromMultikey(value).ToJsonWebKey()`, for G1 and G2.

#### Adversarial pass 1 (`e06aa49..7e65342`)

An independent agent attacked the replayed #95 and #96 range. It reported no P1, and no P2 introduced by the change.
I re-ran its probe for each finding on head and base. The rows for this PR:

| # | Finding | Severity | Introduced? | Disposition |
| --- | --- | --- | --- | --- |
| 1 | `ToMultikey` documented only `MalformedJoseException` but let `CryptographicException` escape for an off-curve EC JWK: issue #93's defect 1 on the sibling method | P2 | No (on base too) | `445d132` wraps it as `FromMultikey` does. Its tests fail on all four curves without the fix. Catching only `CryptographicException` fails the 2 unsupported-JWK rows, which pin the existing `ArgumentException` wrapping |
| 2 | `ToPublicJwk` returns unvalidated keys (the BLS identity, a 31-byte Ed25519 key) and documents no exceptions | P3 | No | Owner's call (not folded in) |
| 3 | The BLS refusal sat under Fixed and did not say this library's own output is refused, as RELEASING.md requires | P3 | Yes | `c27afec` moves it to Changed and names the own output |
| 4 | FR-15 said a malformed Multikey throws `MalformedJoseException`, but an empty value throws `ArgumentException` | P3 | Yes | FR-15 states the null and empty argument errors |
| 5 | This plan's base, scope and counts were stale after the replay | P3 | Yes | Decisions 0 and 1 annotated; this record |

#### Adversarial pass 2 (the repair, reviewed at `c92fbe8`, since replayed as `c27afec`)

A second independent agent attacked the repair commits. It reported no P1, and no P2 introduced by the repair. It
found nothing escaping `ToMultikey` or `FromMultikey` beyond `ArgumentNullException`, `ArgumentException` for an
empty value, and `MalformedJoseException`, across 100+ adversarial inputs. I reproduced rows 1 and 3 myself.

| # | Finding | Severity | Introduced? | Disposition |
| --- | --- | --- | --- | --- |
| 1 | W3C CID 1.0 §2.2.2 defines only the G2 Multikey header (`0xeb01`), but the CHANGELOG cited it for G1 too | P3 | Yes | `d683ac5` states the spec-valid narrowing for G2 only. §2.2.2's table was read at the W3C TR page |
| 2 | Under RELEASING.md, a narrowing whose refused shape has a known conformant use is a major | P3 | Yes | Owner's call |
| 3 | "NetCrypto's error as the inner exception" is false for invalid points that Multikey framing refuses (P-521 `02` with x ≥ p; a SEC1 prefix other than `02`/`03`) | P3 | Yes | `d683ac5` scopes the sentence to points NetCrypto's conversion refuses |
| 4 | Exempting BLS curves from `ToJsonWebKey`'s 32-byte OKP guard failed no test | P3 | No | `efa9932` runs Core's BLS JWKs through `ToMultikey` and `ExtractPublicKey`; that mutant fails it |
| 5 | Changing `ToMultikey`'s wrap message failed no test | P3 | No | `efa9932` asserts it; that mutant fails 6 rows |
| 6 | `ToMultikey`'s doc said malformed JWKs are refused, but it accepts an EC `y` with extra leading zero bytes, as on base | P3 | No | `d683ac5` names what is checked. Coordinate widths stay with the owner's EC width item |
| 7 | #95's gate record read as covering its repair commits; this plan had no record of the round | P3 | Yes | `16e58cf` on #95; this record |

There is no third pass. The pass-2 fixes are tests, each backed by a mutant that fails without it, and wording.

Gate on `d683ac5`, the last code commit:
- Release build with `/warnaserror`: 0 warnings.
- 5,258 tests passed with 0 skipped: ApiSurface 8, DI 11, COSE 139, JOSE 2,095, Core 806, Legacy 617, RDFC 1,582.
- ac-6, ac-7 and ac-9 clean, and all 16 samples exit 0.
- The four macOS arm64 AC-12 legs passed: 29 deterministic values identical, cross-verification and the IL scan.

**Not folded in (owner's call):**
- `ToPublicJwk`: validate its input, or document what it throws (pass 1, row 2).
- EC JWK coordinates that are not full size (RFC 7518 §6.2.1.2-3), accepted by Core `FromJsonWebKey` and Jose
  `ToMultikey`, as on base.
- Whether the BLS refusal makes the next release a major (pass 2, row 2).

### Sync after #95 merged (2026-12-09)

- #95 merged to `main` as `ee1a8a5` at 02:56:31Z. GitHub retargeted this PR to `main`, and the branch was rebased onto
  `ee1a8a5` and force-pushed as `31f0eaa` at 02:56:35Z, under the owner's account. I did not run that rebase.
- `git range-diff 16e58cf..0ef2ec5 ee1a8a5..31f0eaa` shows all 8 patches identical. Over `main`, `31f0eaa` adds exactly
  the lines that `0ef2ec5` added over `16e58cf`. The #93 Fixed entry follows #94's in the changelog.
- SHAs cited above, old → new: `11ac55e` → `fbe6436`, `be00084` → `5c18142`, `fb008cd` → `a6e0b92`,
  `445d132` → `4253277`, `c27afec` → `a92f38c`, `efa9932` → `bb82076`, `d683ac5` → `d676a2f`, `0ef2ec5` → `31f0eaa`.
- This is the first tree that combines this PR with #91's review-round commits (`e06aa49..70b57a6`).

Gate on `31f0eaa` (macOS arm64):
- Release build `--no-incremental` `/warnaserror`: 0 warnings, 0 errors.
- 5,340 tests passed with 0 skipped: ApiSurface 8, DI 11, COSE 221, JOSE 2,095, Core 806, Legacy 617, RDFC 1,582.
- ac-6, ac-7 and ac-9 exit 0, and all 16 samples exit 0. `git diff origin/main...HEAD --check` is clean.
- Not run locally: ac-1, ac-8, ac-10 and ac-12. The sync changes no line of this PR's diff, so hosted CI on the pushed
  head covers them.

No adversarial pass ran over the sync: it changes no line of this PR's diff.
