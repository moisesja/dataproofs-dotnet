# PR #80 review — Validate raw and Multikey public key imports

**Owner intent:** first review of PR #80 (closes #76, milestone 2.2.0); brutally honest, very specific; post the
review on the PR.

## Decisions

- Base `f7ce329d7d9c9e06e3945ccdaeb647e7865c52ad` (main after #79), head
  `c5a1804173f8163f4f77d7b9199887d06bd4cc59`.
- Review only. No production edits. The owner's workspace edits (`tasks/plan20261204-pr79-review.md` and the
  untracked PR #79 re-review records) are left untouched.
- Isolated copies: `<scratchpad>/pr-80-c5a1804` (head) and `<scratchpad>/pr-80-base-f7ce329` (base), detached
  worktrees.
- One adversarial reviewer sub-agent, not a workflow.
- Posting is authorized by the owner's request ("post a review comment"). State is COMMENT.

## Checklist

- [x] 1. Identify the PR: title, body, commits, every review and comment, issue #76, lessons.
- [x] 2. Read the complete diff, its callers, the PRD and the tests.
- [x] 3. Run the tests, reproduce, and have the adversarial reviewer challenge the diff.
- [x] 4. Recheck the head and CI, then post.
- [x] 5. Record the outcome.

## Results

**Verdict posted:** do not merge until the two P2 findings are fixed. Review
[6203749618](https://github.com/moisesja/dataproofs-dotnet/pull/80#pullrequestreview-6203749618), state COMMENT,
on head `c5a1804173f8163f4f77d7b9199887d06bd4cc59`. No product source changed.

### Findings

- **P2 — tests protect 2 of the 6 validated key types.** Skipping `KeyGenerator.FromPublicKey` for every key type
  except `P256` and `Bls12381G2` leaves all 39 focused and all 761 Core tests green (control: skipping it for all
  key types fails 9). Untested: P-384, P-521, secp256k1, every G1 rejection, and non-subgroup and off-curve BLS
  points. Two G1 vectors given in the review (`a0…05` outside the subgroup, `80…07` off the curve).
- **P2 — missing blst turns a valid bbs-2023 proof into a failed result on the resolver path.** With
  `libblst.dylib` deleted and the BBS library present: base verifies (`Verified = true`); head returns
  `PROOF_VERIFICATION_ERROR: Verification method resolution failed (ArgumentException).` while
  `Bbs2023Cryptosuite.IsAvailable` stays `True`. Fail-closed is right; the diagnosis is wrong. The "#78 contract"
  being preserved is unreleased (latest release is v2.1.0).
- **P3 — `JwkConversion.FromMultikey` (Jose) has the same defect, pre-existing.** BLS G1 and G2 identity Multikeys
  are returned as a `Jwk`; an off-curve P-256 Multikey throws an undocumented `CryptographicException`.
- **P3 — the JWK snapshot has no test.** Passing the caller's JWK to `ExtractPublicKey` keeps 761 Core tests green.
  The two BLS guards (`isBls`, the key-type condition on the raw catch) are also unprotected.
- **P3 — failure type still depends on the encoding**, and `PublicKeyMaterialTests.cs:94` and `:128` pin it
  (`CryptographicException` for JWK EC, `ParamName == "jwk"` for JWK BLS).
- **P3 — import cost** rose from about 10 ns to 44 µs (P-256), 222 µs (P-384), 317 µs (P-521), 52 µs (G2); the
  CHANGELOG does not say so.
- **P3 — commits and scope:** empty commit bodies, a default merge subject, a history that reverses its own
  documented contract, and a title that omits the `FromJsonWebKey` change.

### Verified

- Exception contract: 4,023 inputs per key type through `FromRaw` on head and base; every head rejection is
  `ArgumentException("keyBytes")`.
- NetCid rejects wrong-length Multikeys on base, as the PR says (issue #76 was wrong on that point).
- The PR's tests on base source: 11 of 39 fail.
- Head: 39 focused tests pass; 4,866 solution tests pass, none skipped; Release build clean.
- `Nethermind.Crypto.Bls` 1.0.5 ships the five RIDs the CHANGELOG lists. `JwkConverter.ExtractPublicKey` at
  NetCrypto 1.9.1 reads `Kty`, `Crv`, `X`, `Y` only.
- CI: 12 of 12 checks pass on the head.

### Adversarial reviewer

One sub-agent, briefed with the diff and the PR's claims and not with these findings. It reported after the first
review was posted.

- **Confirmed by re-running:** the Native AOT duplicate-resolver escape; `FromJsonWebKey` accepting Ed25519 keys of
  31 and 33 bytes; the Native AOT missing-library case reporting correctly.
- **Agreed with my own runs:** the surviving mutants (validation kept for two key types, caller JWK instead of the
  snapshot, both BLS guards), the Jose `JwkConversion.FromMultikey` sibling, the five RIDs, the four JWK fields.
- **Cited as reported, not re-run:** verify-cost context, the G1 availability-row gap, the absence of any bypass
  across its EC oracle sweep.
- **Not cited:** escapes it produced by deleting the managed binding or by injecting exception types the real
  loader was not shown to raise.

### Follow-up review

The author pushed `cd488aee9b18729af949e2707080b1f2122d45c5` and replied about ten minutes after the first review.
Follow-up [6203850234](https://github.com/moisesja/dataproofs-dotnet/pull/80#pullrequestreview-6203850234), state
COMMENT. It is a replay, not a re-review of `cd488ae`.

- **Both P2 findings are fixed on `cd488ae`.** The two-key-type mutant fails 12 of 779 Core tests. With blst
  deleted, import throws `BlsPublicKeyValidationUnavailableException` and the resolver-path diagnostic names it.
  CI is 12 of 12 on `cd488ae`.
- **New P3 — Native AOT.** With a host resolver registered on the binding, all three factories throw
  `TypeInitializationException` under Native AOT, on `c5a1804` and `cd488ae`, because
  `TypeInitializationException.TypeName` is empty there and the classifier compares it to
  `"Nethermind.Crypto.Bls"`.
- **New P3 — JWK length.** `FromJsonWebKey` accepts Ed25519 keys of any length (pre-existing); the class remark
  added by this PR says NetCrypto checks canonical lengths.
- **Open:** a full re-review of `cd488ae` (new public exception type, new tests, sample change) has not been done.

### Limits

- macOS arm64 only. Samples, JavaScript interop and Native AOT legs not re-run locally (CI covers them).
- Mutants ran against the Core test project, not the whole solution.
- The classifier's `TypeName == "Nethermind.Crypto.Bls"` comparison under Native AOT was not checked.
