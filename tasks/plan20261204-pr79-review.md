# PR #79 review at 8bc09cb

**Owner intent:** first review of PR #79 (Configure the BBS proof message limit, closes #75): read it, look for missing tests, unclear commits, scope and critical-path risk, and post the result. Blunt and specific.

## Decisions

- The review started on head `e3c7af729aafa6bc1717b5da6e4b2eb92ffcc8ba`, which forked from `e07e6fb2dfcf11e1e67b2732a7342a297bc76ea1` (the first commit of PR #78). The author pushed during the review. The reviewed head is `8bc09cb6eb9451a89d2ac26fccb2f1d8ca8626fd` (adds `3d96c8d`, a merge of `main`, and `8bc09cb`, the distinct over-limit message).
- Base: `main` at `329c4b9579920709f30ea2046a9d23ad83a71cb0`. Diff scope: `329c4b9...8bc09cb`.
- Review only. No production edits. This record is the only file written in the owner's checkout.
- Isolated copies: detached worktrees in the session scratchpad (`pr-79-e3c7af7`, `pr-79-8bc09cb`, `base-329c4b9`, `merge-79`, and the adversarial reviewer's own).
- One adversarial reviewer, not a workflow. It got the diff and the author's claims, not my findings. It was told of the new head when the head moved.
- Posting is authorized by the owner's request. The post is a COMMENT review.
- Details of any undisclosed vulnerability in released code go to the owner only.

## Checklist

- [x] 1. Identify the PR. Read the title, body, commits, reviews and comments (none), issue #75, the PR #78 review thread and the lessons.
- [x] 2. Read the complete diff, its callers, NetCrypto 1.9.1's provider source, the PRD sentence and the tests.
- [x] 3. Run the tests, check that they bite, reproduce findings on the head, and have the adversarial reviewer attack the change.
- [x] 4. Recheck the head and CI, then post.
- [x] 5. Record the outcome.

## Results

**Verdict posted:** ready to merge; no P1 or P2. Six P3 findings.
Review: https://github.com/moisesja/dataproofs-dotnet/pull/79#pullrequestreview-6200473704 (COMMENT, on `8bc09cb`).

**Dropped, fixed by the author's push during the review:** on `e3c7af7` the PR conflicted with `main` (in `dataproofs-prd.md`), had no CI run, and reported an over-limit proof as "The BBS derived proof did not verify."

**Findings, all P3, all introduced by this PR:**

| # | Finding | Evidence |
|---|---|---|
| P3-1 | The README does not say what the limit counts (non-mandatory N-Quads of the issued credential), and the message gives no numbers | W3C vector 14; N claims plus `/issuer` mandatory is N + 1; no public API reports the count |
| P3-2 | `Register(limited)` followed by `AddBbs2023()` silently restores 4,096; none of the three helpers takes the limit | Probe: the vector verifies again. DI builder path read, not run |
| P3-3 | XML doc and README omit: verification only, 0 refuses everything, `int.MaxValue` removes the bound; none tested | Limit-3 suite issued and derived 41 messages, then refused them; limit 0 refuses the vector; 4,097 messages verify at `int.MaxValue` |
| P3-4 | Issue #75's "without the full cost" criterion has no test; the plan uses source inspection | Measured: 3 ms against 1,814 ms (3,999 hidden); 109 ms against 1,952 ms (4,001 revealed) |
| P3-5 | Raising the limit above 4,096 is untested, as is the default constructor's message at 4,097 | Probe: default and 4,096 refuse with the distinct message; 4,097 verifies |
| P3-6 | The plan records "independent static" reviews, not the adversarial pass AGENTS.md §2 requires; commit bodies are empty | Plan lines 34 and 43 |

**Tests and CI:** CI on `8bc09cb`: 12 of 12 pass. Local Release build: 0 warnings. Full suite at `8bc09cb`: 4,835 passed, 0 failed, 0 skipped. A scratch merge of `e3c7af7` into `329c4b9` passed 4,834 before the author's own merge.

**Tests bite:** nine mutants, all killed. Factory, run at `e3c7af7` (the factory is unchanged at `8bc09cb`): ignores the limit, limit + 1, drops the canonicalizer, no negative check. Diagnostic, run at `8bc09cb`: never distinct, always distinct, `>=`, revealed count only, hidden count only.

**Adversarial reviewer:** still running when the review was posted. Its results go in a separate review once each claim is re-run.

**Limits:** macOS arm64 only. JavaScript interoperability, the samples and the AOT gate were not re-run locally (CI's ac-9, ac-10 and ac-12 pass). #80 to #86 were not reviewed.

No product source changed. The probe file and the scratch mutants were removed from the worktrees again.
