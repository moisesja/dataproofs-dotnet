# Plan — PR #81 re-review at 74a7c55

**Owner intent:** re-review PR #81 at the new head as the reviewer, and post the result.

## Decisions

- Base `fa9e0a4cff8607d5df6940ea48dea6c23eff79af`, previous reviewed head
  `b09c70701e1ee5e0408b5ffcef3f79686f9020a2`, new head `74a7c559804122adddfa1ae7cdf53ec6130a9817`.
  Round diff `b09c707..74a7c55` (six commits); behaviour judged against the base.
- Review only. No production edits. This file is the only file written in the checkout.
- Isolated copies: detached worktrees of the new head, the previous head and the base in the session
  scratchpad, plus one for the adversarial reviewer.
- One adversarial sub-agent on the round diff, given the round's claims and none of my findings.
- Posting authorized, as for the first review (the owner asked for the re-review in the same session
  and the first review was posted on request). State is COMMENT.
- The owner's decision on the compatibility question is recorded by the author in `tasks/lessons.md`
  (strict indexes and dates, no prerelease exception). I take it as given and do not reopen it.

## Checklist

- [x] 1. Read the new commits, the author's response comment, the updated PR body and plan.
- [x] 2. Replay every prior finding's probe on the new head; mark each fixed or open.
- [x] 3. Look for regressions from the fixes and for new findings; check the new fixtures on the base.
- [x] 4. Tests at the head, the round's tests against the previous head, CI.
- [x] 5. Recheck head, post, record.

## Results

**Posted:** https://github.com/moisesja/dataproofs-dotnet/pull/81#pullrequestreview-6205054035
(COMMENT, on `74a7c559804122adddfa1ae7cdf53ec6130a9817`; head rechecked before posting; the only new
item on the PR since the first round was the author's response comment 7442494957).

**Verdict:** ready to merge from my side; both P2 findings resolved, no new P1 or P2; three P3 items
open. The adversarial pass on this round was still running at posting time.

**Prior findings, replayed on the new head**

- P2 recheck record (a) `created` at verification: fixed. Reveal issued on `fa9e0a4` with
  `created: "yesterday"` now fails suite and pipeline; `DeriveProof` throws for such a base.
- P2 recheck record (b) selective indexes: fixed in PROVENANCE and FR-12. Upstream claims confirmed
  against the fetched 30 September and 4 December DI 1.1 drafts and the w3c/vc-data-integrity#370
  comment.
- P2 recheck record (c) scope: stated.
- P2 derivation break: decided by the owner (strict), documented for holders, fixture-tested, specific
  message.
- P3 `expires` at bbs-2023 issuance, RDFC `created`, parser newline and `02023`, stale references,
  commit and title hygiene: fixed (commit bodies still empty).

**New findings (all P3)**

- `expires` still accepted where `created` is refused: RDFC issuance (`RdfcCryptosuite.cs:114` checks
  `created` only) and `DeriveProof` from a stored base (`Bbs2023Cryptosuite.cs:552`). The pipeline then
  refuses the result. The author's plan records the RDFC limit as deliberate.
- FR-11 cites §3.2.5 step 3 for verification in both suites; vc-di-ecdsa §3.2.2 does not run §3.2.5.
- Parser profile wording: "representable by `DateTimeOffset`" although `24:00:00` is refused.

**Evidence**

- Fixtures checked on a `fa9e0a4` build: all five derive or verify there as their PROVENANCE says, and
  are refused on the head.
- Round tests against `b09c707` source: every assertion for a guard added this round fails there;
  controls pass.
- Local at head: `DataProofsDotnet.Rdfc.Tests` 1,317 passed, `DataProofsDotnet.Core.Tests` 788 passed.
  CI 12 of 12 on the head.
- DI 1.1 drafts of 2 September and 4 December diffed on the baseline-path sections; vc-di-eddsa and
  vc-di-ecdsa Recommendations read for §3.2.2 and §3.2.5.

**Adversarial pass:** finished after the re-review was posted. Follow-up posted as a COMMENT review:
https://github.com/moisesja/dataproofs-dotnet/pull/81#pullrequestreview-6205170480

- No P1 or P2. It reached the two `expires` gaps independently and contradicted nothing.
- New, re-run by me on `74a7c55` and on base:
  - The stored-pointer message claims an array-index fault for any stored mandatory pointer that
    does not resolve. With the unmodified W3C base and `issuer` removed from the holder's copy,
    `DeriveProof` throws the RFC 6901 array-index message; base threw the generic one. P3.
  - A reveal with `created: "2023-08-15T23:36:38"` (no offset) verified on base and fails on the head.
    Allowed by DI 1.1 §2.1, which also says a processor MAY consume such values. Note for the release
    entry, not a defect.
- Cited as "reported", not re-run: every guard added in the round has a killing test; two mutants
  survive for the CHANGELOG sentence about JCS and pipeline expiry (trailing newline); 1.2 million
  candidate differential against an XSD reference accepts no non-XSD value; fixtures re-issue byte for
  byte on `fa9e0a4` (ECDSA differs only in its signature); the `created` check cannot be skipped; the
  resolver runs before the suite's `created` check; Legacy `Ed25519Signature2020` still issues and
  verifies `created: "yesterday"` (outside the PR).

**Head moved before the follow-up was posted.** The PR is now at
`dc3f5262960cb4dc9cb8c43cb1d967369606ed97` (`cef6ae9` "Validate expiry format at BBS and RDFC proof
boundaries", `dc3f526`), with author comment 7443157009 answering the three P3 items. The follow-up
says it covers `74a7c55` and that the "ready" verdict does not extend to `dc3f526`. Probe replay on
`dc3f526` (not a review): the `expires` gaps are closed at RDFC issuance, bbs derivation and bbs
verification; the stored-pointer message item is still open. CI on `dc3f526` was 4 passed, 8 pending.
A review of `dc3f526` would be the third round, which calls for the whole-PR pass before "ready".

**Limits:** full suite, AOT legs, samples and the JavaScript harness not run locally. Legacy suites'
`created` handling not checked. Second round, so no whole-PR pass.

**No product source changed.**
