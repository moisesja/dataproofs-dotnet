# Plan — PR #82 review (first review)

**Owner intent:** review PR #82 ("Support mandatory-only and all-mandatory BBS disclosure", closes #70)
as the reviewer, be blunt and specific, and post the review.

## Decisions

- The review started on head `ed18055b57025da9abcc08351fb04d12208d577a` (one commit, forked from
  `5a4753fad97a9d4917f55015346859db1b9d53e8`, an early head of #81). During the review the author pushed
  `30784b64300589fa18d843bee3494dd50c3a55ff`, a merge of `ed18055` with `main` at
  `799a66871eb21a27b3a73d17c698f05d511fa0bf`. The posted review covers `30784b6` against `799a668`.
- Review only. No production edits. The owner's workspace edits are left alone; this file is the only
  file written in the checkout.
- Isolated copies: detached worktrees in the session scratchpad (head, fork point, a trial merge that
  later became the `30784b6` checkout, a base copy for the fails-on-base run, one for the adversarial
  reviewer).
- One adversarial sub-agent, given the diff and the PR's claims and none of my findings. No workflow.
- Posting is authorized by the request ("post a review comment"). State is COMMENT.

## Checklist

- [x] 1. Identify the PR: title, body, commits, reviews and comments (none), issue #70, lessons.
- [x] 2. Read the complete diff, callers, PRD FR-12, tests.
- [x] 3. Run tests, reproduce on head and base, adversarial reviewer (started; see Results).
- [x] 4. Recheck head and CI, post.
- [x] 5. Record the outcome.

## Results

**Posted:** https://github.com/moisesja/dataproofs-dotnet/pull/82#pullrequestreview-6205352879
(COMMENT, on `30784b64300589fa18d843bee3494dd50c3a55ff`; head and comments rechecked immediately before
posting, no other review or comment on the PR).

**Follow-up posted:** https://github.com/moisesja/dataproofs-dotnet/pull/82#pullrequestreview-6205396050
(COMMENT, same head), after the adversarial pass finished.

**Verdict:** no P1, no P2; no defect found in the change. The first comment said "ready to merge". The
follow-up withdraws that until the negative verification tests in P3-5 are added, because a verifier
mutant that accepts every zero-selective-index proof passes the whole Rdfc suite.

**Findings (all P3)**

- **P3-1, PR body stale.** It still describes `ed18055`: "stacked on #81", "CI will run when the stack is
  retargeted", "4,862 tests" (the head has 4,940), "both negative controls" (three tests over two
  guards). Commit `ed18055` has an empty body and a subject that omits all-mandatory issuance.
- **P3-2, cross-version.** A base issued by this head with mandatory `[""]` cannot be derived from by the
  published 2.1.0 package: every selection throws "A mandatory-only disclosure is not supported…".
  Verification on 2.1.0 accepts both new shapes. The CHANGELOG does not say holders need this release.
- **P3-3, CHANGELOG wording.** "holders can disclose only mandatory statements" reads as a restriction;
  "Support was added after 2.1.0" names no version.
- **P3-4, XML docs untouched.** `selectivePointers`, `mandatoryPointers` and the key-store overload's
  "What the store sees" do not mention the empty selective list, `""`, the zero-statement refusal, or
  that the store now receives an empty message list (NetCrypto 1.7.1's in-memory store throws
  `ArgumentException` for one; 1.9.1 signs).
- **P3-5, test gaps.** No .NET test tampers with either new shape (the only tamper check is the
  JavaScript verifier's). No lying-store test with zero messages. No test for
  `CreateWithProofMessageLimit(0)`. The plan's Review ("five failures and two passes") does not match
  the committed tests (8 fail on base). Each gap was probed and holds.

**Tests and CI**

- PR tests on `main`'s source (`799a668`): 8 fail, as expected (5 new positives, 2 rewritten tests,
  and `DocumentWithoutRdfStatements_IsRefused` on its message text only).
- Mutations on `30784b6`: removing the issuance guard fails 2 tests; removing the derivation guard
  fails 1.
- Full suite on `30784b6`'s tree: 4,940 pass, 0 skipped. `gh pr checks 82`: 12 of 12 pass.
- Probes (suite and pipeline, raw key and key store): tamper, cross-shape proof swaps, index-list
  rewrites, zero-statement documents, limit 0 and 1. All hold.
- Interop: `tasks/check-bbs-interop` passes; in the reverse direction the pinned JavaScript reference
  derived from this head's mandatory and all-mandatory bases, and the head verified the results.
- Spec: the new `§3.3.2 step 3` citation and the plan's step numbers match the 10 September CRD
  (read through a fetch of the published snapshot).

- **P3-6 (follow-up), stale XML doc.** `Bbs2023Cryptosuite.cs:74-75` still says the cross-stack check
  exercises two sample disclosures; it is four.

**Adversarial reviewer** (one sub-agent, given the diff and the PR's claims, not my findings). It found
no defect in the change.

| # | Claim | Severity | Introduced? | Disposition |
|---|---|---|---|---|
| 1 | Verifier mutant `SelectiveIndexes.Count == 0 \|\| _bbs.VerifyProof(` passes all Rdfc tests | P3 (test gap) | Yes, the shapes are new | Reproduced on `30784b6` (1,327 pass). Posted in the follow-up; strengthens P3-5. |
| 2 | Derivation-guard mutant `combinedPointers.Count == 0` passes all Rdfc tests | P3 (test gap) | Guard moved by this PR | Reproduced on `30784b6` (1,327 pass). The real code refuses the six rows I tried (mandatory `/id` or `/@context` on a document with no `type`). Minor; reported to the owner in the session summary, not posted. |
| 3 | `Bbs2023Cryptosuite.cs:74-75` says "two sample disclosures" | P3 (docs) | Yes | Confirmed by reading the head. Posted as P3-6. |
| 4 | Both overloads give the same `proofValue` for `[""]`, untested | P3 (test gap) | Yes | Reported, not rerun. Posted as "reported". |
| 5 | Issuance, hostile-base and tamper matrices hold | none | n/a | Reported, not rerun in full; my own smaller probes agree. Posted as "reported". |
| 6 | Fails-on-base count of 8, the 2.1.0 holder result, the plan's Review mismatch, XML docs | P3 | Yes | Same results as my review, reached independently. |

**Limits:** Native AOT and JIT parity and the 16 sample runs were not rerun locally (CI `ac-12` and
`ac-9` are green on `30784b6`).

**No product source changed.** The scratch worktrees held the only edits (probe files, reverted
mutations).
