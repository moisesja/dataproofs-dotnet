# Plan — issue #94: require the Ed25519 and X25519 width on Core JWK import

Owner intent: fix the issues in milestone 2.2.0 through the approved stacked PR workflow. Issue #94 requires the public factory to accept 32-octet Ed25519 and X25519 public keys and reject any other width as `ArgumentException`.

## Decisions

0. Use the 2.2.0 release line. Base this branch on PR #91 at `c11274a85a86bcc7ae6a72501252ac49f5675be9`. Main after #80 is `fa9e0a4cff8607d5df6940ea48dea6c23eff79af`. On 2026-12-08, after #90 merged, the branch was replayed onto the rebased PR #91 at `e06aa49` (main `95c3272`); see the sync record below.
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

### Sync after #90 merged (2026-12-08)

- The owner rebased #91 onto `main` (`95c3272`) as `e06aa49` and chose to replay this branch the same way and force-push
  it. `51dac74` was replayed as `1879626`.
- One conflict, in `PublicKeyMaterial.FromJsonWebKey`: #80's owned snapshot and BLS-only exception filter met the width
  guard. Resolved as recorded above. The guard runs after extraction from the snapshot, inside the `try`. A width
  failure is an `ArgumentException` with `isBls` false, so the filter does not catch it. CHANGELOG and PRD merged
  without conflict.
- Removing the guard fails 8 of the 10 `OkpJwkImportTests`; the 2 that pass are the valid-key cases.
- Verify gate on the then stack head `7e65342`, which contains `1879626` but predates the repair commits below:
  - Release build with `/warnaserror`: 0 warnings.
  - 5,250 tests passed with 0 skipped: ApiSurface 8, DI 11, COSE 139, JOSE 2,087, Core 806, Legacy 617, RDFC 1,582.
  - ac-6, ac-7 and ac-9 clean, and all 16 samples exit 0.
  - The four macOS arm64 AC-12 legs passed: 29 deterministic values identical, cross-verification and the IL scan.

#### Adversarial pass over the replay (`e06aa49..7e65342`)

An independent agent attacked the replayed range. It reported no P1 and no P2 introduced by the change. I re-ran its
probe for each finding below on head and base:

| # | Finding | Severity | Introduced? | Disposition |
| --- | --- | --- | --- | --- |
| 1 | The class remark did not state the JWK width rule (issue #94, done-when 4) | P3 | No | The remark now states it. It does not say all three factories check every width, because EC JWK coordinates are not checked (row 2) |
| 2 | `FromJsonWebKey` accepts an EC `x` missing a leading zero byte and a `y` with an extra leading `00`, on all four curves. RFC 7518 §6.2.1.2-3 require full-size coordinates | P3 | No (on base too) | Owner's call (not folded in) |
| 3 | `FromJsonWebKey` names different parameters by failure: `publicKeyJwk` for the new width check; `jwk` or none for NetCrypto's errors | P3 | No (only `publicKeyJwk` is new, and it is the factory's) | No change. FR-8 says JWK import preserves the converter's invalid-key errors (#80) |
| 4 | The CHANGELOG did not name the accept-set narrowing (issue #94, done-when 3) | P3 | Yes | Names it, cites the RFC widths, and scopes the own-output statement to Core |
| 5 | Mutant: deleting the pre-copy length check in `FromCanonicalKey` failed no test | P3 | No (the guard predates #95; #95 moved it into a helper) | `FromRaw_RejectsInvalidLengths` now asserts the check's message and no inner exception. The mutant fails all 3 rows. NetCid framing refuses a wrong-width Multikey before that check runs |
| 6 | This plan's base and counts were stale after the replay | P3 | Yes | This record |

The agent's other mutants of the width guard were killed (whole check, either curve, parameter name, short-only or
long-only, exception type). Applying the check to every key type is an equivalent mutant: NetCrypto returns canonical
EC and BLS lengths.

The gate re-ran on the #96 stack head after this repair and after a second adversarial pass; the #96 plan
records both.

**Not folded in (owner's call):** EC JWK coordinate widths (row 2). Refusing them would narrow RFC-invalid input, but
I have not measured which producers emit trimmed coordinates. Proposed home: a follow-up issue.

### PR #95 review, round 1 (review 6253264843 on `16e58cf`, 2026-12-09T02:43:11Z)

**Finding:** the branch conflicted with `main` in `CHANGELOG.md` once #91 merged as `b2e9825`. Both sides added
entries after #31's invalid-UTF-8 note under Unreleased → Fixed. The reviewer asked to keep all three entries and
rerun CI. The review found the code change ready.

**Reproduction:** `git merge origin/main` on `16e58cf` stopped with a conflict in `CHANGELOG.md` only.

**Fix:** merge commit `f9b9663` brings `main` in by merge, with no rewrite of pushed history. The resolution keeps
#31's duplicate CWT claim-key entry and its indefinite-length text entry, then #94's entry. Over `origin/main`, the
merged tree adds exactly the lines that `e06aa49..16e58cf` adds, in all six files.

**Gate on `f9b9663`** (macOS arm64):

- Release build `--no-incremental` `/warnaserror`: 0 warnings, 0 errors.
- Tests: 5,316 passed, 0 failed, 0 skipped. ApiSurface 8, DI 11, Cose 221, Jose 2,071, Core 806, Legacy 617,
  Rdfc 1,582.
- ac-6, ac-7 and ac-9 exit 0. All 16 samples exit 0.
- `git diff origin/main...HEAD --check` is clean.
- Not run locally: ac-1, ac-8, ac-10 and ac-12. The merge changes no source line beyond the reviewed diff, so hosted
  CI on the pushed head covers them.

No adversarial pass ran over the merge. It adds no source change, and its only new text is the conflict resolution.
