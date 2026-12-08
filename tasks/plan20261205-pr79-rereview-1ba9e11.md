# PR #79 re-review at 1ba9e11

**Owner intent:** re-review PR #79 after the author's response to review 6200663344, and say whether the PR also fixes issue #92; if it does not, #92 stays with its own issue.

## Decisions

- Base: `main` at `329c4b9579920709f30ea2046a9d23ad83a71cb0` (the PR's merge base; `main` is at `79e3bff`, plan files only). Previous head `92d28a8ed48c91f44a56533e4d37903cc4b7fd28` (review 6200663344). New head `1ba9e1154af3d05505b800fd9cbc19226548b5b6` (one commit, "Check the BBS message budget before proof verification").
- Scope: the open findings of review 6200663344 first (P3-4, P3-8, P3-9, P3-10), then `92d28a8..1ba9e11`, judged against the base.
- This is the fourth round, so one whole-PR pass against the base ran before "ready": fresh sub-agents for the behaviour differential and adversarial pass, and for the doc audit and mutation sweep. They got the diff and the PR's claims, not my findings. Individual sub-agents, not a workflow.
- Review only. No production edits; nothing for #92 was written. This record is the only file written in the owner's checkout.
- Isolated copy: a detached worktree of the new head in the session scratchpad (`pr-79-1ba9e11`), plus the sub-agents' own.
- Posting is authorized by the owner's request. The post is a COMMENT review.
- Details of any undisclosed vulnerability in released code go to the owner only.

## Checklist

- [x] 1. Read the new commit, the PR body, the author's reply (7432378564) and the plan's new review section.
- [x] 2. Replay the prior probes on the new head and mark each open finding fixed or open.
- [x] 3. Check that the new tests bite; run the suite; check the #92 measurements on this head.
- [x] 4. Whole-PR pass against the base; re-run what the sub-agents report.
- [x] 5. Recheck the head and CI, then post.
- [x] 6. Record the outcome.

## Results

**Verdict posted:** ready to merge; no P1 or P2.
Review: https://github.com/moisesja/dataproofs-dotnet/pull/79#pullrequestreview-6203430580 (COMMENT, on `1ba9e11`).

**Prior findings:** P3-4 fixed (moving the budget check after the provider call fails `MessageBudget_IsAppliedBeforeCallingTheProofVerifier`). P3-8 and P3-9 fixed (docs). P3-10 fixed (suppressing the refusal at the default limit fails `DefaultMessageBudget_UsesTheSamePreflightAndDiagnostic`). All earlier probes replayed with the same verdicts.

**New, all P3, all introduced by this PR:**

| # | Finding | Evidence | Source |
|---|---|---|---|
| P3-11 | No test checks that an over-limit result carries its proof | Dropping the `proof` argument passes all 1,283 RDFC tests | Mutation sweep; re-run by me |
| P3-12 | The key-length exemption is untested and unreachable through the import paths tried | Removing it passes all 1,283 RDFC tests; `FromRaw` and `FromJsonWebKey` reject every other length (run), `FromMultikey` too (reported) | Mutation sweep and adversarial pass; re-run by me |
| P3-13 | Wording: the unconditional "refuses before calling the proof verifier" (an unavailable provider is called and throws); the CHANGELOG omits the register-last rule; the residual bound at `int.MaxValue` is unstated | The PR's own unavailable-provider test; about 24,000 messages and 11 s per forged proof (reported) | Doc audit and adversarial pass |

**Whole-PR pass:**

- Behaviour differential (reported): across about sixty inputs the only base-to-head differences are the over-limit message and the new factory. Issued `proofValue` bytes identical; issue, derive and verify interoperate both ways.
- Mutation sweep (reported; two survivors re-run): 42 mutants, 33 killed. Survivors: P3-11, P3-12 (two variants), two in the internal test-only constructor, four equivalent.
- Doc audit (reported): 49 sentences, none false, the overstated ones are P3-13.
- "Zero permits only proofs covering zero BBS messages": both sub-agents could not check it; it holds on this head with the zero-message presentations generated earlier on `ed18055`.
- Refuted: none.

**Issue #92:** not fixed by this PR. On `1ba9e11`, one array of 4,000 strings takes 4,539 ms in `CanonicalizeJsonLd` and 4,540 ms in `bbs-2023` `VerifyProof` under a limit of 64. It stays with #92.

**Tests and CI on `1ba9e11`:** CI 12 of 12 pass. Local Release build: 0 warnings. Full suite: 4,844 passed, 0 failed, 0 skipped.

**Limits:** macOS arm64 only. JavaScript interoperability, the other 15 samples and the AOT gate were not re-run locally. No run of mine on a host without the native BBS library. #80 to #86 were not reviewed.

No product source changed. Probe files and scratch mutants were removed; the scratch worktrees were removed.
