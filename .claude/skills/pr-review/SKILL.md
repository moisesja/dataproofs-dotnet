---
name: pr-review
description: Review a dataproofs-dotnet pull request as the reviewer, for a first review or a re-review at a new head SHA. Work in an isolated copy, reproduce every finding on head and base, use one adversarial sub-agent, check that tests bite, audit claims, and, when posting is authorized, promptly post a COMMENT review via gh that names the reviewed SHA and P1, P2 or P3 findings. Use when asked, as the reviewer, to review, re-review, take another look at, or do a thorough or final pass on a PR in this repo. For answering reviews of a PR I authored, use review-response.
---

# Reviewing a PR

The review records in `tasks/plan*-pr*-review*.md` share this shape. The owner wants findings published
promptly once they are reproduced (lessons 2026-11-20).

## 1. Record

Write `tasks/plan{YYYYMMDD}-prN-review.md` (or `-rereview-<short-sha>.md`) with:

- **Owner intent**, in one line.
- **Decisions**: full base and head SHAs; review only, no production edits; preserve the owner's workspace
  edits; where the isolated copy lives; one adversarial reviewer, not a workflow; whether posting is authorized.
- A checklist:
  1. Identify the PR. Read the title, body, commits, every review and comment, the linked issue and the lessons.
  2. Read the complete diff, its callers, the PRD and the tests.
  3. Run the tests, reproduce, and have the adversarial reviewer challenge the findings.
  4. Recheck the head and CI, then post if posting is authorized (otherwise hand the body to the owner).
  5. Record the outcome.
- **Results** at the end (step 6).

Undisclosed vulnerabilities are **not** recorded here: `tasks/` reaches public `main`. They go to the owner only.

## 2. Gather and isolate

- `gh pr view N --json title,body,baseRefOid,headRefOid,commits,files`, then every review, PR comment and
  inline comment:
  `gh api repos/moisesja/dataproofs-dotnet/pulls/N/reviews --paginate`, `.../issues/N/comments --paginate`,
  `.../pulls/N/comments --paginate`.
- Make an isolated copy of the exact head: `git fetch origin pull/N/head`, then
  `git worktree add --detach <scratchpad>/pr-N-<short-sha> <sha>` (or `git archive`). Never edit product files
  in the owner's checkout; the review record in `tasks/` is the only file written there. Remove the worktree
  with `git worktree remove`; never run `git worktree prune`.
- Diff scope: `base...head` for a first review. A re-review also covers `<previous head>..<head>`. A PR that
  carries a predecessor PR by merge is reviewed against the predecessor's head, i.e. its effective diff.

## 3. Review

- Correctness and security, using the `adversarial-review` attack list as the checklist.
- Tests bite: copy the new tests onto the base and expect failures (`test-proof`).
- Scope and commits: one concern per PR, and separable commits. Flag unrelated review logs or other PRs'
  plan files in a feature commit (PR #39). The PR's own plan file in `tasks/` is expected.
- Docs and PR body: `claim-audit`.
- Compatibility: report the break precisely, then weigh it against `RELEASING.md` policy. It is not an
  automatic veto, and a waived compatibility constraint waives no correctness or security finding (lessons
  2026-08-05).

## 4. Verify each finding

- Write a scratch probe through the public API and run it on head **and** base, to tell a regression from a
  pre-existing defect. Use positive and negative controls. A candidate fix may be tried in scratch, then
  reverted.
- One adversarial sub-agent gets the diff and the PR's claims, **not my findings**. Re-run every claim it makes
  before citing it; otherwise omit it or mark it "reported".
- Run the suite (or the affected projects) at the head, and check CI on the head with `gh pr checks N`. A
  stalled run is not a pass.

## 5. Re-review and the final pass

- Lead with the prior findings: replay their probes on the new head and mark each one fixed or open. Then look
  for regressions from the fixes, then new findings. Don't repost an obsolete finding.
- Same head with no new commits: re-read the affected paths and say the findings remain open.
- After three or more rounds, run one whole-PR pass against the **base** before saying "ready", with fresh
  sub-agents:
  - a behaviour differential over the public surface;
  - a mutation sweep over every changed source line;
  - a statement-by-statement doc audit;
  - an adversarial pass.

  Judge behaviour changes against the base, never an earlier head of the same PR (PR #62).

## 6. Publish promptly

- Immediately before posting, recheck the head SHA and that no new review or comment has landed. If the head
  moved, say which commit the review covers.
- Write the body as a file in the scratchpad. It contains:
  - the reviewed full SHA;
  - the verdict ("ready to merge", or "do not merge until P1 and P2 are fixed");
  - findings tagged `[P1]` / `[P2]` / `[P3]`, each with `file:line`, reproduction and impact;
  - what was verified, and the limits.

  Severity is by impact. Say separately whether a finding predates the PR.
  - **P1**: bypass, forgery, unbounded resource use.
  - **P2**: regression, false rejection, contract escape, compatibility break.
  - **P3**: narrow interop, hardening with no demonstrated exploit, wording.
- Post only if the Decisions say posting is authorized; otherwise hand the body to the owner.
- Never post an exploitable vulnerability that exists in already released code. Tell the owner only
  (`adversarial-review`, Disclosure).
- Post with `gh pr review N --comment --body-file <file>`. The state is always COMMENT. For inline findings,
  use `gh api repos/moisesja/dataproofs-dotnet/pulls/N/reviews --method POST --input <payload.json>` with
  `"event": "COMMENT"` and a `comments` array.
- If the GitHub connector returns 403 on writes, use the authenticated `gh` CLI. A sandboxed keychain failure
  looks like bad credentials, so retry outside the sandbox before calling auth blocked (lessons 2026-11-20).
- Don't hold the review for a slow sub-agent. Post what is reproduced, then add late results as a separate
  COMMENT review.
- Read the post back. Then fill **Results**:
  - verdict and findings;
  - tests and CI run;
  - which adversarial claims were confirmed or refuted;
  - limits;
  - the post's URL;
  - "no product source changed".
