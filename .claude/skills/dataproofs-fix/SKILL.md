---
name: dataproofs-fix
description: The dataproofs-dotnet issue-fix procedure, from a GitHub issue or bug report to an open PR. Evidence on main, a spec source check, toolchain spikes, a plan whose Decision 0 is the version, the approval gate, a worktree, tests first, one shared enforcement point, a same-class sweep, separable commits, then verify, adversarial pass, docs and claim audit. Use when asked to fix, address, implement or close an issue in this repo (fix issue NN, address this bug, resolve the report) or to make any non-trivial behaviour change. For review comments on an already open PR, use review-response instead.
---

# dataproofs-dotnet issue fix

Every issue plan in `tasks/` since #27 follows this shape. Rules that were learned the hard way cite the lesson
date or the issue/PR whose plan records them.

## 1. Evidence before deciding (read-only)

- `gh issue view N --comments`; read `tasks/lessons.md` and the PRD section the issue touches.
- Reproduce on `origin/main` (`git fetch origin` first) and record the SHA. A scratch console in the scratchpad,
  wired to the real project, works well (#30).
- The issue's proposed fix is a hypothesis. Quote the normative text that decides it: section and step number,
  read at the target, steps counted (#25, lessons 2026-10-30).
- Read the issue's "Recommended fix" as a checklist. For every clause, either implement it or show from the spec
  why not. A fix for the title alone has been incomplete before (lessons 2026-06-22).
- Interop report: read the counterparty's source at the cited version and trace the failing path. The
  reporter's attribution of the error is a claim to verify (#25).
- A dependency's bug: read its source before describing the mechanism or sizing the fix; otherwise label the
  mechanism a hypothesis (PR #42).
- Scope: one failing case is a symptom. Before writing "only when…" or "unaffected", measure it with a
  differential over generated inputs (PR #42).
- Toolchain or library behaviour the design rests on (source generator, analyzer, serializer, trimming): spike
  it in the scratchpad first, with the exact options the production call site passes (`JsonDocumentOptions`,
  `AllowDuplicateProperties = false`, the source-gen context). Inspect generated code and deserialize with
  members absent (#27, #30).

## 2. The plan, then the gate

Plan skeleton (the plans for #30 and #33 are good models; #61 for process and verification):

1. `# Plan — issue #N: <the outcome>`; branch; base `origin/main` at SHA.
2. **Owner's intent**: quote the owner, or the issue's "Done when".
3. **Evidence**: verdict (valid, reproduced), source check with quotes, cause.
4. **Decisions**, numbered. **Decision 0 is the version / release line**, written "strike if wrong": the owner
   has corrected this assumption before (#27). Every alternative gets a line saying why it lost; an "A or B"
   with no third option considered is usually incomplete (PR #39).
5. **Out of scope / follow-ups**, each with its cost. Deferral is the owner's decision (lessons 2026-10-30).
6. Checklist, Verification, Adversarial review, Review (one sub-heading per PR review round).

**Gate.** Non-trivial work needs an explicit yes before anything is written. Non-trivial means any of:

- 3 or more steps;
- several files;
- a public API change;
- a version, release or publish named in the request;
- reversing an earlier decision, especially a security one.

When two instructions seem to conflict, the more conservative one wins, unless the owner has said otherwise in
this session (lessons 2026-06-16). Present the plan with
EnterPlanMode / ExitPlanMode; that is AGENTS.md's "Plan First / Verify Plan". The `tasks/` copy is written only
after the yes, because a branch, a worktree, the `tasks/plan*.md` file and a scratch-worktree edit each count as
implementing (lessons 2026-06-16, 2026-08-04, 2026-10-30). The only exception is an owner statement, for this run,
that the PR review is the gate.

## 3. Implement

- After the yes, copy the plan to `tasks/plan{YYYYMMDD}-issue-N-<slug>.md` and work in a worktree from fresh
  `origin/main`, never in the owner's checkout (it may hold uncommitted files that are not mine):
  `git worktree add <scratchpad>/wt-issue-N -b fix/issue-N-<slug> origin/main` (`feat/` for features).
- **Tests first**, and prove they bite: the `test-proof` skill.
- Fix at one enforcement point shared by every entry point that handles untrusted input: verification first,
  then creation and derivation, on the direct suite API and on the pipeline (PR #37).
- **Sweep the class**: grep the sibling sites with the same shape (every decode→parse, every
  `GetValue<string>()`, every budget charge). Same-class findings are in scope (#28, #30, #33). A new class of
  defect is a finding with a proposed home; when the scope has clearly multiplied, stop and show the owner its
  size. An exploitable vulnerability in already released code is never swept into this public branch. Stop and
  tell the owner only (`adversarial-review`, Disclosure).
- If the fix shows the parser is lenient beyond the spec, surface that as a separate conformance decision. Don't
  bake it into a test, and don't silently fix it here (lessons 2026-07-27).
- When evidence overturns an approved decision, apply the plan's tie-breaker and say plainly in the report that
  the decision moved (lessons 2026-10-30).
- Separable commits, each green: the fix; the same-class sweep; any dependency or build-unblock bump on its
  own, so each has its own rollback decision (#15, #28, #33).
- Compatibility: state a binary, source or wire break precisely, then let `RELEASING.md`'s policy decide. It
  is evidence, not a veto (PR #26). Prefer the shape that makes a regression disappear over documenting it;
  the public constructor set is API that `ActivatorUtilities` enumerates (PR #39).

## 4. Prove and document

1. `dataproofs-verify`: the full local gate.
2. `adversarial-review`: two passes; fix what is confirmed.
3. Docs, in the same PR:
   - `CHANGELOG.md` `[Unreleased]` (Fixed / Changed / Added / Security). For any accept-set narrowing, the
     upgrade consequence and whether this library's own earlier output is now refused. A migration note for any
     binary-only break (RELEASING.md versioning policy).
   - `dataproofs-prd.md` FR / AC text: the PRD is normative.
   - `PublicAPI.Unshipped.txt` for every public change, and a sample that uses each new public member (ac-9).
   - A `RELEASING.md` worked example when the version classification sets a new rule.
   - A published doc found false gets a dated correction in place, not a silent rewrite (#20).
4. `claim-audit` over every sentence added above and over the PR body.

## 5. PR and after

- Push and open the PR with `Closes #N`, listing the owner's open decisions in the body.
- **Never tag or publish from a fix**, whatever the plan names: a release goes through `dataproofs-release` and
  the owner. Bump the version only if Decision 0 says to.
- Review rounds: the `review-response` skill.
- Fill the plan's Review section: files, test counts, revert proof, mutants, adversarial dispositions, PR URL.
- Add a `tasks/lessons.md` entry after an owner correction, or when verification caught a mistake worth a rule.
  Keep it short. If the lesson changes a procedure, update the matching skill in the same change.
