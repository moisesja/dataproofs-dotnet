# PR #80 re-review at `e9c685a` — Validate Core public keys and distinguish BLS host failures

**Owner intent:** "please re-review" — review PR #80 at its current head, after the author's third round of fixes.

## Decisions

- Base `f7ce329d7d9c9e06e3945ccdaeb647e7865c52ad` (still `origin/main`), previous reviewed head
  `cd488aee9b18729af949e2707080b1f2122d45c5`, head `e9c685a309b5675c5c9423542925df3a9d087226`.
- This is round 3 (`c5a1804`, `cd488ae`, `e9c685a`). Per the `pr-review` skill and the owner's standing request from
  PR #62, the round includes one whole-PR pass against the **base** with fresh sub-agents: a behaviour differential
  over the public surface, a mutation sweep over every changed source line, a statement-by-statement doc audit, and
  an adversarial pass. None of them is given my findings.
- Incremental scope as well: `cd488ae..e9c685a` in full, and the status of every finding in reviews 6203749618,
  6203850234, 6203988934 and 6204092060.
- Review only. No production edits. The owner's workspace edits (the PR #79 review records) stay untouched.
- Isolated copies under `<scratchpad>/r3/`: pristine `head` and `base` worktrees that the sub-agents copy from, and
  `mine-head` for my own runs.
- Owner, mid-review: open issues for the two untracked findings. Opened
  [#93](https://github.com/moisesja/dataproofs-dotnet/issues/93) (Jose `JwkConversion.FromMultikey`) and
  [#94](https://github.com/moisesja/dataproofs-dotnet/issues/94) (`FromJsonWebKey` accepts Ed25519 and X25519 keys
  of any length), label `bug`, no milestone or assignee. Evidence for both was run on `e9c685a`.
- Posting is authorized, state COMMENT. The owner's instruction from the previous round stands until lifted: do
  not tell the author to merge. The posted review carries findings and status, not a merge verdict; the verdict goes
  to the owner.

## Checklist

- [x] 1. Identify the PR state: head, body, commits, every review and comment.
- [x] 2. Read the complete `cd488ae..e9c685a` diff, its callers, the PRD and the tests.
- [x] 3. Replay the prior findings on the new head; run the tests.
- [x] 4. Whole-PR pass against the base: four fresh sub-agents; re-run every claim before citing it.
- [x] 5. Recheck the head and CI, then post.
- [x] 6. Record the outcome.

## Results

**The PR merged as `fa9e0a4cff8607d5df6940ea48dea6c23eff79af` on 2026-12-05 while this round was running.** The
review was posted afterwards as a record:
[6204624561](https://github.com/moisesja/dataproofs-dotnet/pull/80#pullrequestreview-6204624561), state COMMENT, on
`e9c685a309b5675c5c9423542925df3a9d087226`. Verdict on the merged head: no P1 or P2. No product source changed.

### Earlier findings on `e9c685a`

- **Fixed:** the Native AOT duplicate-resolver escape (my own `osx-arm64` probe; removing the new classifier branch
  fails 5 Core tests; the `bls-resolver-conflict` smoke mode passes under JIT); the unreachable sample `catch`
  (removed, type allowlisted); the G1 host-fault gap (mutant fails 2); the X25519 acceptance gap (mutant fails 1);
  the skippable resolver-diagnostic test (a plain `[Fact]` now pins the message); the class remark.
- **Tracked:** #94 (`FromJsonWebKey` and Ed25519/X25519 lengths), #93 (Jose `JwkConversion.FromMultikey`).
- **Open by the author's decision:** the JWK snapshot and both BLS guards are untested (three mutants pass all 785
  Core tests); the failure type depends on the encoding.

### Whole-PR pass against base

Four fresh sub-agents, none given my findings.

- **Behaviour differential** (reported): 15,085 inputs, 1,344 differences, all base-accepts-invalid to
  head-rejects. No over-rejection, no changed bytes. AOT output identical to JIT.
- **Doc audit** (reported, spot-checked): six overstated sentences, all P3; the PR body's numbers reproduce.
- **Adversarial pass** (reported, key items re-run): no bypass; no attacker input yields the host-fault exception
  on a healthy host.
- **Mutation sweep** (reported, one item re-run): 176 mutants; 124 killed by the Core tests, 4 do not compile, 48
  survive. Of the survivors 14 are equivalent, 2 are caught only by the smoke mode and 32 are gaps. New and re-run
  by me: changing the exception's base class to `ArgumentException` passes all 4,891 tests and the smoke mode.
  Posted as an addendum (URL in the session summary).
- **Re-run by me before citing:** a missing `Nethermind.Crypto.Bls.dll` gives a raw `FileNotFoundException` from
  `FromMultikey` on head (base accepts); a missing `NBitcoin.Secp256k1.dll` does the same to an Ed25519 Multikey
  import on head only.
- **My runs:** Release build clean; 4,891 solution tests pass, none skipped; the 4,023-input matrix unchanged; CI
  12 of 12 before the merge.

### Follow-up material (P3, in the posted review)

Doc wording in three places (CHANGELOG "Imports reject", "Its package", "loader failures"; FR-8 on Ed25519/X25519
lengths); two more untested lines (validated copy stored, length precheck); undisclosed native-library
combinations on the resolver path; two more Jose contract deviations for #93.

### Not in this record

One item from the adversarial pass was reported to the owner only and is neither in the posted review nor here.

### Limits

- macOS arm64 only; Native AOT on `osx-arm64`.
- `PlatformNotSupportedException` and `BadImageFormatException` classification is exercised by test doubles only.
