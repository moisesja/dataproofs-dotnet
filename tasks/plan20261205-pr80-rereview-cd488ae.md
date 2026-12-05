# PR #80 re-review at `cd488ae` — Validate Core public keys and distinguish BLS host failures

**Owner intent:** "please re-review" — a full re-review of PR #80 at its current head, after the replay-only
follow-up of earlier today.

## Decisions

- Base `f7ce329d7d9c9e06e3945ccdaeb647e7865c52ad`, previous reviewed head
  `c5a1804173f8163f4f77d7b9199887d06bd4cc59`, head `cd488aee9b18729af949e2707080b1f2122d45c5`.
- Scope: `c5a1804..cd488ae` in full, plus the status of every finding in reviews 6203749618 and 6203850234.
  Behaviour changes are judged against the base.
- Review only. No production edits. The owner's workspace edits (the PR #79 review records) stay untouched.
- Isolated copies: `<scratchpad>/rr80-head-cd488ae`, `<scratchpad>/rr80-prev-c5a1804`, `<scratchpad>/rr80-base-f7ce329`.
- One adversarial reviewer, not a workflow: the same sub-agent as the first review, continued, briefed with the
  new diff and the PR's claims and not with my findings.
- Posting is authorized (the owner asked for the review on the PR and for this re-review). State is COMMENT.
- Owner, mid-review: post the P3 findings now and do not tell the author to merge yet. The posted review
  therefore carries no merge verdict.
- This is round 2. The whole-PR final pass in the `pr-review` skill applies from round 3.

## Checklist

- [x] 1. Identify the PR state: head, body, commits, every review and comment.
- [x] 2. Read the complete `c5a1804..cd488ae` diff, its callers, the PRD and the tests.
- [x] 3. Replay the prior findings; run the tests; mutate; have the adversarial reviewer challenge the diff.
- [x] 4. Recheck the head and CI, then post.
- [x] 5. Record the outcome.

## Results

**Posted:** review [6203988934](https://github.com/moisesja/dataproofs-dotnet/pull/80#pullrequestreview-6203988934),
state COMMENT, on `cd488aee9b18729af949e2707080b1f2122d45c5`. It states that no merge verdict is given yet. No
product source changed.

### Prior findings on `cd488ae`

- **Fixed:** both P2 findings (the two-key-type mutant fails 12 of 779 Core tests; missing blst raises
  `BlsPublicKeyValidationUnavailableException` and the resolver diagnostic names it); the import-cost note; the
  title.
- **Open (P3):** Native AOT duplicate-resolver escape; `FromJsonWebKey` accepting Ed25519 keys of any length while
  the class remark says lengths are checked; JWK snapshot and BLS guards untested; Jose `JwkConversion.FromMultikey`
  (no issue filed, recorded only in the PR's plan file); failure type depends on the encoding (kept by decision).

### New on `cd488ae` (P3)

- The BBS sample's new `catch (BlsPublicKeyValidationUnavailableException)` cannot run: with `libblst.dylib`
  deleted the sample exits 134 at `Program.cs:70` (key generation) on base, `c5a1804` and `cd488ae`. The coverage
  report counts the type as covered.
- Four mutants of `PublicKeyMaterial.cs` leave all 779 Core tests green: caller JWK instead of the snapshot,
  `isBls = true`, no key-type guard on the raw catch, host fault classified for G2 only. Control: reverting the raw
  host fault to `ArgumentException` fails 5.
- Design notes: internal-only constructor; two unrelated "native unavailable" exception types for a bbs-2023
  verifier; the resolver-path signal is a type name inside a message string that a test now pins (issue #71).

### Verified

- `c5a1804..cd488ae` changes in `src/`: the new type, two `throw` sites, doc text. No library code catches
  `DataProofsException`; nothing in `src/` calls the three factories.
- Release build clean; 4,885 solution tests pass, none skipped; the 4,023-input matrix is unchanged; CI 12 of 12.

### Still owed

- [x] The adversarial reviewer's report on `cd488ae`: re-run what it claims, post it as a separate review.
- [ ] The merge verdict, when the owner asks for it.

### Addendum from the adversarial pass

Posted as a separate COMMENT review on `cd488ae`, again with no merge verdict (URL in the session summary). The
pass found nothing above P3 and no bypass, false rejection or contract escape on CoreCLR.

- **Re-run and cited (P3):** rejecting every X25519 key in all three factories passes all 4,885 solution tests;
  classifying the raw and Multikey host fault for G2 only passes all 4,885; the coverage tool matches a type name
  as a substring of the sample sources (`tasks/samples-coverage/Program.cs:195`); with the BBS library deleted
  `VerifyAsync` throws `BbsUnavailableException`, while with blst deleted it returns a failed result.
- **Read, not run:** only `ci.yml:166-171` fails on a skipped test, and its filter excludes the new
  `[BbsFact]` resolver test, which is the one test that pins the type name in the pipeline message.
- **Cited as reported:** the AOT pipeline message naming `TypeInitializationException`; sample exit codes with the
  BBS library or both libraries deleted; 16 samples exit 0; the 20-failure control; raw-key issuance and key
  generation throwing `DllNotFoundException` without blst; `InnerException` being the type-initializer wrapper;
  the `PublicAPI.Unshipped.txt` line order.
- **Not cited:** escapes produced by injected exception types the real loader was not shown to raise, or by
  deleting the managed binding.

### Limits

- macOS arm64 only; Native AOT checked on `osx-arm64`. The other 15 samples and JavaScript interop not re-run.
