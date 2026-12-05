# Plan — promote recurring lessons and plan patterns to project skills (2026-12-04)

Approved by the owner 2026-12-04 as written (all nine skills; Decisions 0–6 unamended).


## Context

**Owner's intent:** "see the lessons.md or the plan documents and if any pattern that appears multiple times can be
promoted to a skill, do it".

`tasks/lessons.md` (529 lines) and 65 plan docs in `tasks/` record the same procedures and the same mistakes again
and again. Reading lessons at session start has not stopped repeats: plan-approval was violated three times
(issues #10 and #17, PR #42), and lessons 2026-08-04 say outright that reading a lesson is not applying it. A skill
loads at the moment the task starts, as a checklist, which is how the owner already handles this in `net-did`
(`.claude/skills/`: adversarial-review, net-did-fix, net-did-verify, net-did-release, spec-conformance-audit,
orchestrating-release-fixes). This repo has no skills yet.

**What recurs**, measured by two read-only survey agents over all plans, todos, `RELEASING.md`, `ci.yml` and the
run-state/feedback memories:

| Pattern | Evidence |
|---|---|
| Issue-fix procedure (premise check, decisions, gate, tests, sweep, docs, PR) | same skeleton in 16/16 issue plans and 13 todos; 3 approval-gate lessons |
| Local "done" gate mirroring CI ac-1…ac-12 | 15 plans |
| Proving tests can fail (revert proof, mutants, guards, byte-exact fixtures) | revert proof in 15 files, mutants in 10, 8 lessons, pain point "tests that could not fail" in 6 plans |
| Adversarial pass protocol (brief without conclusions, two passes, reproduce findings) | 15/16 plans, 11/13 todos, 6+ lessons |
| False or overstated claims in CHANGELOG/PRD/docs/PR body | strongest pain point: ~13 plans, 7 lessons, 12 found at 2.1.0 release, 4 in the PR #62 final pass |
| Reviewing a PR (first review and re-review at a SHA) | 36 reviewer plan files with one fixed skeleton; lesson 2026-11-20 |
| Answering review rounds on my own PR, merge rule | 13 plans with rounds; PRs #51–#57, #60, #62; 3 feedback memories |
| Release (prep PR, date PR, tag, `nuget-release`) | 7 releases; lessons 2026-08-04 ×2; 3 release memories |
| Orchestrating several issues with one sub-agent each | 2 runs (v1 build-out; #50→#45) |

## Decisions (strike or amend any)

0. **Nine skills, in `.claude/skills/<name>/SKILL.md`**, naming as in `net-did` (repo procedures prefixed, disciplines
   not). Listed below. #9 has the weakest evidence (two runs); strike it if you would rather not have it.
1. **Track the skills in git**, as `net-did` does. `.gitignore` line 553 ignores all of `.claude/` today (its comment:
   "session state and agent worktrees"). Change that line to `.claude/*` plus `!.claude/skills/`. `worktrees/`,
   `settings.json` and `settings.local.json` stay ignored. *If struck:* the skills stay local to this checkout and are
   lost with it.
2. **Skills contain only what is already public** (lessons.md, tasks/ plans, RELEASING, CI). Nothing from the private
   release/advisory memories goes in: no advisory ids and no vulnerability mechanisms. The disclosure rule is stated
   generically.
3. **`tasks/lessons.md` stays the log**, untouched except for a short header naming the skills and one rule: "when a new
   lesson changes one of these procedures, update the skill in the same change." No AGENTS.md/CLAUDE.md edit.
4. **Skills point to the authorities rather than copy them**: `RELEASING.md` for release mechanics, `ci.yml` for gate
   commands (copied verbatim where a local run needs them), `CONTRIBUTING.md` for style. Each rule cites its source
   lesson date or plan in parentheses so it can be traced. Target ≤ ~6 KB per skill, written as directive checklists.
5. **No commit, branch or PR.** Files are left in the working tree for you to commit (CLAUDE.md: commit only when asked).
6. **No trigger-tuning eval runs** (skill-creator benchmarks); descriptions are written trigger-first by hand.

## The skills

1. **`dataproofs-fix`**: issue → merged-ready PR. It covers:
   - Read the issue, lessons and PRD. Reproduce on `origin/main` at a recorded SHA. Treat the issue's proposed fix as a
     hypothesis (#25).
   - Source check: quote the normative text read at its numbered target (PR #42). Read the counterparty's or
     dependency's source before describing its behaviour (#25, PR #42). Measure scope with a differential, not one case.
   - Spike toolchain behaviour in the scratchpad with production options (#27, #30).
   - Plan skeleton from the 16 plans: Owner's intent → Evidence → numbered Decisions, with Decision 0 = version
     ("strike if wrong") and alternatives that say why each lost → Out of scope with cost → Checklist → Verification →
     Adversarial → Review.
   - **Gate:** ExitPlanMode and an explicit yes before any branch, worktree, plan file or scratch edit, unless the owner
     set "PR review is the gate" for this run.
   - Worktree in the scratchpad from fresh `origin/main`, never the owner's checkout.
   - Tests first (→ test-proof). Fix at one shared enforcement point at every untrusted boundary, verification first
     (PR #37).
   - Same-class sweep of sibling sites. A new class of defect becomes a finding with a proposed home.
   - Separable commits: the fix, the sweep and dependency bumps are each their own commit.
   - Then → dataproofs-verify → adversarial-review → docs in the same PR (CHANGELOG accept-set note and why-minor,
     PRD, `PublicAPI.Unshipped.txt`, samples for ac-9, RELEASING worked example) → claim-audit.
   - PR with `Closes #N`. No tag, no publish. Compatibility is evidence weighed against RELEASING policy, not a veto
     (PR #26, PR #39). A lessons entry is written only after a correction.
2. **`dataproofs-verify`**: the local mirror of CI.
   - Build: `dotnet build … -c Release /warnaserror`.
   - Tests: full run with per-project counts, 0 failed and 0 skipped.
   - Gate tools: dependency-hygiene, api-surface-scan, samples-coverage, plus the run-every-sample loop.
   - Conditional legs: ac-1 BBS JS interop, ac-8 no-skip, the ac-12 aot-smoke legs plus the IL scan self-test.
   - Hygiene: `git diff origin/main...HEAD --check`, and CI 12/12 on the PR head via `gh pr checks`.
   - Commands are copied from `ci.yml`.
   - Honesty rules: a stalled build is not a pass; use `set -o pipefail` with `tee`; macOS has no `timeout`; sandbox
     pipe failures are re-run and disclosed; say what was not run.
3. **`test-proof`**: prove each test can fail for its stated reason.
   - Revert proof: copy the tests onto the base, checkpoint-commit before `git checkout <rev> -- <path>`, and record
     "N fail, M pass, the M are exactly the guards".
   - A mutant per defect, plus an over-rejecting mutant per guard family (#30).
   - Never type `\uXXXX` that a test depends on, and check the bytes on disk. xUnit theory data turns lone surrogates
     into U+FFFD (#30, #49).
   - Spec-conformant fixtures (#15). Boundary pairs and omitted-versus-populated fields (PR #35). Consumer-path
     compatibility tests (PR #39).
   - Replay the attack where it can happen (PR #42). False-positive controls for probes (PR #37). Negative controls
     for gate scans (#27).
4. **`adversarial-review`**: the protocol and this repo's red-team checklist.
   - The brief is issue + diff SHA + specs + attack list, never my conclusions.
   - Run in an isolated detached worktree, removed afterwards; never `git worktree prune`.
   - Reproduce every finding through the public API on head and base; anything unverified is labelled "reported".
   - Findings table: # | Finding | P1/P2/P3 (defined) | Introduced? | Disposition. Same-class findings are in scope.
   - Pass 2 reviews the fixes. Stop rule for a third pass. If the agent died, the pass is not clean.
   - Report verified work while it runs.
   - Disclosure: an undisclosed vulnerability goes to the owner only, never into `tasks/` (it reaches public main),
     PR or issue text, or commits.
   - Checklist:
     - every observable channel (#12);
     - exception types emitted (JsonElement, strict parse options; #25, #30);
     - N entry points = N checks (#28);
     - signed-versus-presented invariants at verification first (PR #37);
     - probes and processor-resolved aliases (PR #37);
     - exemptions need the same proof (PR #42);
     - hidden dependency reflection, and allowlists per finding (#27);
     - composition of validated parts (PR #35);
     - resource bounds;
     - over-rejection.
5. **`claim-audit`**: every sentence the change adds to the CHANGELOG, PRD, README, RELEASING, docs, XML docs, PR
   body, review replies or plan Review sections goes into a table: claim | kind | evidence | verdict.
   - Evidence required per kind:
     - behaviour: a test at each named entry point;
     - absolute: the tested scope plus an edge test;
     - platform claim: `gh api` output from this change;
     - citation: the numbered text read;
     - workaround: run it and compare bytes;
     - scope or impact: a measured differential;
     - process verbs ("reproduced"): only actions I did;
     - dependency mechanism: its source was read;
     - stale PR body: checked against the current head.
   - Fix by adding the test or narrowing the sentence. A published false doc gets a dated correction in place.
   - A fresh agent tries to falsify the claims, then I verify its findings myself.
6. **`pr-review`**: the reviewer role, first review and re-review.
   - Plan file skeleton: Owner intent line; Decisions (full base and head SHAs, review only, preserve workspace,
     isolated copy, one adversarial reviewer and no workflow, posting authorized?); 5-item checklist; Results.
   - Read every review and comment first.
   - Diff scope: base..head; previous head..head on a re-review; a stacked PR against its predecessor's head.
   - Tests must bite (→ test-proof). Commit and scope clarity. Claims (→ claim-audit).
   - Re-review: prior findings first, then regressions from the fixes.
   - After 3+ rounds, a whole-PR pass against the base before "ready".
   - Publish promptly once findings are reproduced:
     - recheck the head and any new comments first;
     - the body names the full SHA, gives the verdict and lists [P1]/[P2]/[P3] findings with file:line;
     - post with `gh pr review --comment --body-file`, falling back from the connector on a 403. A keychain failure in
       the sandbox is re-run outside it;
     - state is always COMMENT;
     - late sub-agent results go in a separate COMMENT.
   - Private findings go to the owner only.
7. **`review-response`**: the author role.
   - Settle about 3 minutes, then list **every** review, PR comment and inline comment (three `gh api` endpoints,
     `--paginate`).
   - Only the thorough reviewer's verdict counts, not the fast automated pass.
   - Per finding: check its accuracy on the reviewed SHA (dispute with evidence if wrong). Tests that fail on that SHA,
     the fix, mutants, a sweep. Compare against the base.
   - Fix in this PR by default. Stop and show the size when the scope multiplies.
   - verify, then adversarial pass over the repair, then claim-audit, then a point-by-point check of the diff.
   - Reply naming each id. Rewrite a stale PR body.
   - Plan round heading `PR #N review, round k (review <id> on <sha>, <ts>)` with "Not folded in (owner's call)".
   - Merge only if the owner authorized it this run, on the thorough ready verdict for the current head, with
     `gh pr merge --merge --match-head-commit`. Then main CI 12/12 and cleanup. Never rewrite pushed history.
8. **`dataproofs-release`**: `RELEASING.md` is the procedure; this skill adds what went wrong.
   - Phase A, prep PR without a tag:
     - SemVer audit by RELEASING rules (Unshipped add-only, emitted bytes, accept-set);
     - bump `DataProofsVersion`;
     - CHANGELOG section with "Why this is a minor and not a major";
     - RELEASING worked example and downstream row;
     - verify, then a claim-audit agent.
   - Phase B:
     - date PR on the tag day, absorbing PRs merged after prep;
     - merge on 12/12, then main 12/12;
     - annotated tag on the merge commit;
     - `publish.yml` parks at `nuget-release` and **only the owner approves**;
     - watch the run, then poll the NuGet flat container (it lags);
     - note it on the downstream issue;
     - a failed publish is fixed with a new tag, never a moved one.
   - Verify gates with RELEASING's `gh api` commands before calling anything "gated".
   - Owner approval points listed.
   - No private records in `tasks/`.
9. **`orchestrating-issue-fixes`** (optional, see Decision 0): owner-ordered issues.
   - One sub-agent per issue, with a shared brief that points at dataproofs-fix and review-response, each in its own
     worktree.
   - The parent decides readiness and sends the merge instruction; sub-agents never merge alone.
   - At most two PRs in flight if the owner allows overlap; merges in order. A successor merges main (not rebase)
     after its predecessor lands; no stacked PRs (CI runs only on main-based PRs).
   - A run-state memory with resume anchors (`gh pr list`, issue states, `git worktree list`).
   - Uses the Agent tool, not Workflow (AGENTS.md §2a stays opt-in).

**Not promoted** (one occurrence, or already covered by a skill above): the spec-conformance audit (no recurring audit
runs here), compatibility policy (folded into fix/pr-review), and a catch-all "engineering lessons" skill (rules are
placed in the skill where they apply instead).

## Files

- New: `.claude/skills/{dataproofs-fix,dataproofs-verify,test-proof,adversarial-review,claim-audit,pr-review,review-response,dataproofs-release,orchestrating-issue-fixes}/SKILL.md`
- Edit: `.gitignore` (Decision 1), `tasks/lessons.md` header (Decision 3)
- Record: `tasks/plan20261204-lessons-to-skills.md` (this plan, a checklist and a Review section), written after approval

## Checklist (after approval)

- [x] Write the plan record in `tasks/`
- [x] Re-read the exact sources each skill cites (`ci.yml` ac-9/ac-12 steps, RELEASING.md release steps and `gh api` commands, `Directory.Build.props` version property)
- [x] Write the 9 SKILL.md files
- [x] `.gitignore` and lessons.md header
- [x] Verification (below), fix findings, record the Review section

## Verification

1. **Structure:** a script checks that each SKILL.md has frontmatter that parses, that `name` equals its folder,
   that each description is at most 1024 characters, and that every skill named inside another skill exists.
2. **Facts in the skills** (claim-audit applied to my own text):
   - every path exists (`test -e`);
   - every gate command matches `ci.yml` or `RELEASING.md` verbatim (grep);
   - `DataProofsVersion` exists in `Directory.Build.props`;
   - the review-listing endpoints work, via a read-only `gh api …/pulls/62/reviews --jq length`.
3. **Leak check:** grep the skills for advisory ids, `GHSA`, and the private-fix terms from memory. The expected result
   is no hits.
4. **Git:** `git check-ignore -v` shows that the skills are no longer ignored, and that `settings*.json` and
   `.claude/worktrees/` still are.
   `git status` shows exactly the intended files.
5. **Independent review:** one fresh sub-agent gets the skills and the sources (lessons.md, plans, RELEASING, ci.yml,
   AGENTS.md), not my reasoning. It looks for:
   - false or unsupported statements;
   - contradictions with AGENTS.md or RELEASING;
   - recurring rules that were dropped;
   - private details;
   - steps a fresh session would misapply.

   I reproduce each finding before fixing it. There is a second pass only if the fixes are substantive.
6. **Discovery:** confirm the skills appear in the skill list (hot-reloaded in this session, or in the next one), and
   say which.

## Out of scope, reported only

- `RELEASING.md:18` ("all five") and the `publish.yml:3` header comment say five package IDs, but six are packed and
  published (`src/` has six, Legacy included).
- `CONTRIBUTING.md` says "five publishable packages" while `src/` has six (Legacy).

Either can be pulled into this change on request.

## Review

**Outcome.** Nine skills in `.claude/skills/` (3.5–7.4 KB each). `.gitignore` now tracks only `.claude/skills/`,
and `settings*.json` and `worktrees/` stay ignored. `tasks/lessons.md` has the header from Decision 3. No commit,
branch or PR (Decision 5).

**Verification, as run:**

1. **Structure.** `check_skills.rb` parses each frontmatter with a YAML parser and checks:
   - that `name` equals the folder;
   - that the description is at most 1024 characters and not truncated by YAML;
   - that every cross-referenced skill exists.

   Result: 9/9 OK. A negative control (a ` #` in the description, a wrong name, a dangling reference) failed on
   all three, as expected.
2. **Facts.**
   - Every path exists.
   - Every gate command matches `ci.yml` verbatim.
   - `DataProofsVersion` and `JweParser.DecryptFailureMessage` exist.
   - `gh pr merge --match-head-commit`, `gh pr review --body-file` and `gh run watch` exist.
   - The three review-listing endpoints return data for PR #62.
   - The live ruleset returns 12 required checks.
   - Every cited plan line checked says what the skill attributes to it.
   - Two subagent-sourced claims were re-checked against git history. The 2.0.0 date slip holds
     (60df625 → bb6deca). "1.4.0 through 2.1.0" did not hold and was removed.
3. **Leaks.** No advisory ids, private-fix terms or personal data in the skills.
4. **Git.** `git check-ignore -v` behaves as planned; `git status` shows exactly the 9 skills, `.gitignore`,
   `lessons.md` and this file.
5. **Independent review.** A fresh agent got the sources, not my reasoning.
   - **Pass 1:** 28 findings, every one reproduced before fixing and every one addressed. The four harmful ones
     were:
     - a fix could tag and publish if Decision 0 named a version;
     - a vulnerability in released code would have been fixed in a public PR;
     - release Phase B had no stop on a missing gate and no owner go-ahead for the tag push;
     - the review-log rule would have flagged every issue PR.

     The false facts were: "1.4.0 through 2.1.0", "PR #42 shelved", ac-10 smoking all six packages, Core
     key-store tests skipping, skips failing conformance jobs, and the README's ac-12 block standing in for CI.
   - **Pass 2:** 25 of 28 closed. The fixes introduced three regressions, all fixed:
     - **R1:** the 1.4.0 exception-contract rule was stated too broadly;
     - **R2:** "every thorough review is ready" was satisfiable with no review of the head;
     - **R3:** a new false history sentence.

     Four low findings were also fixed: `[BbsTheory]`, the conservative-rule qualifier, conditional carry-by-merge,
     and the authorization condition on posting.
   - **No pass 3:** the pass-2 fixes are small and each was checked against its source line.
6. **Discovery.** Not confirmed in this session; the skill list is loaded at session start. Confirm in the next
   session.

**Decisions that moved:**

- **Decision 4.** The ~6 KB target was exceeded by `dataproofs-fix` (7.4 KB) and `pr-review` (6.3 KB). The
  rules the review asked for were added rather than trimmed.
- **Decision 2.** Three process facts in the skills have no public source, only the session record. None is
  sensitive; strike them if unwanted:
  - "never a moved tag";
  - the fast-review markers ("Automated review" / "Generated by Claude Code");
  - "Owner decisions (ask, never assume)" as a list.

**Out of scope, reported only:**

- `RELEASING.md:18` and `publish.yml:3` say five package IDs; six ship.
- `CONTRIBUTING.md` says five publishable packages.
- ac-10 packs six packages but smoke-installs five; Legacy has no `tasks/smoke/` app.
- The local block in `tasks/aot-smoke/README.md` runs 2 of CI's 4 cross-verifies and none of its `jq -e` runtime
  checks.

**Lessons.** No owner correction in this session. The review caught two patterns already in `lessons.md`, so no
new entry:

- subagent summaries written down as fact (claim audit, lessons 2026-10-30);
- fixes that regressed their own class (pass 2 over the repair, lessons 2026-08-05).
