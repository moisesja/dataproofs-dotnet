---
name: adversarial-review
description: The mandatory adversarial pass (AGENTS.md section 2) for dataproofs-dotnet. An independent sub-agent attacks the completed diff with a brief that excludes my conclusions, every finding is reproduced on head and base before it is acted on, a second pass reviews the fixes, and the repo's red-team checklist is covered (side channels, exception contracts, every entry point, signed-versus-presented invariants, probes, exemptions, AOT, composition, resource bounds, over-rejection, tests and doc claims). Use after implementing any change under src, after fixing review findings, and in a whole-PR pass.
---

# Adversarial review

Run it on the **completed** diff, and again on the repair. Skip it only when no code changed (a comment-only
`src` change), and record that in the plan (#40).

## Brief the attacker

- A fresh sub-agent gets the issue, the commit SHA and diff, the governing spec sections and the attack list
  below. **Never my conclusions or my findings**: an agent handed a hypothesis tends to return it confirmed
  (#36, #44, #61).
- It works in an isolated detached worktree, `git worktree add --detach <scratchpad>/adv-<short-sha> <sha>`,
  with its own package cache if dependencies changed (#50). Remove it with `git worktree remove`; never run
  `git worktree prune` (PR #62).
- One agent with several lenses is the default. A multi-agent Workflow runs only when the owner asks
  (AGENTS.md §2a).
- Tell it to try to **refute** the change's claims, and to build and run probes through the public API.

## Handle the findings

- Reproduce every finding yourself before acting on it or citing it, on head **and** on base: that tells a
  regression from a pre-existing defect (#28, #33). Anything not re-run is written as "reported", and an
  unconfirmed security claim stays out of public text.
- Record a table in the plan: `# | Finding | Severity | Introduced? | Disposition`. Severity is by impact;
  whether the defect predates the change goes in `Introduced?`, and "pre-existing" is not a reason to defer
  (lessons 2026-10-30).
  - **P1**: verification or policy bypass, forgery, unbounded resource use.
  - **P2**: regression, false rejection, exception-contract escape, compatibility break.
  - **P3**: narrow interop, hardening with no demonstrated exploit, wording.
- Fix every confirmed finding in this change, same-class ones included (#30, #33). A different class becomes a
  finding with a proposed home and a cost, and the owner decides on deferral (lessons 2026-10-30).
- **Pass 2 reviews the fixes.** A fix is new code and has reintroduced its own bug class before (#25, #36,
  #61). No pass 3 when the pass-2 fixes are small and each is backed by a mutant or probe that fails without it
  (#27, #30).
- If the agent died (usage limit, API error), the pass did not happen: re-run it (#27, #36). Don't push or open
  the PR before it finishes unless the owner asks (#33, #36), but report already-verified work while it runs
  (lessons 2026-10-31).

## Disclosure

An undisclosed vulnerability goes to the owner only. It never goes into `tasks/` (which is committed to public
`main`), the plan's findings table, PR or issue text, commit messages or the CHANGELOG.

If the finding is exploitable in **already released** code (not introduced by this change), **stop**. Tell the
owner only. Don't fix it in this public branch: the diff and its regression tests would disclose the attack. The
owner decides the disclosure and fix route, e.g. a private fork and an advisory.

## Attack list for this repo

- **Every observable channel** of an information-disclosure fix: time, exception type, message, inner
  exception, status, log lines, response shape. Uniform failure means one type, one fixed message and no inner
  cause (`JweParser.DecryptFailureMessage`) (lessons 2026-06-22).
- **Exception contract**: enumerate what each API can throw, not just the reported type. `JsonElement` throws
  `InvalidOperationException` on a non-object root or invalid UTF-8 member names. `JsonDocument.Parse` with
  `AllowDuplicateProperties = false` transcodes member names inside the parse. A check moved ahead of a parse
  inherits none of the parse's error handling (#25, #30).
- **Every entry point**: N named entry points are N claims. The paths that skip a check for speed are the ones
  to attack. Grep the sibling decode→parse sites. Find the line that rejects: a rejection that is a side effect
  of an unrelated check is not a control (#28).
- **Signed versus presented data**: an invariant that keeps them equal belongs at verification first, then
  creation and derivation, on the direct API and the pipeline. Re-run earlier attacks after any mid-fix design
  change (PR #37).
- **Probes and rewrites**: touch only the suspected constructs, with a surrogate that is valid everywhere the
  original is. Let the JSON-LD processor resolve aliases, scope and coercion. Use fresh random names per call.
  A probe's failure is a fallback, not the finding (PR #37).
- **Exemptions** need the same proof as the check: a keyword is not the key (`@value` under an `@id`
  container) (PR #42).
- **AOT and trimming**: hidden reflection in an unannotated dependency surfaces as *that dependency's* IL
  warning (#27).
  - A reachable one means stop using that API and ban it in `BannedSymbols.txt`, with the reason.
  - Only a warning shown to be unreachable goes on `tasks/aot-smoke/known-il-warnings.txt`, one entry per
    finding, with the reason (CONTRIBUTING.md).
- **Composition**: validated ingredients can compose into an invalid final shape (one level deeper, a reserved
  name emitted twice) (PR #35).
- **Resource bounds**: every size-dependent cost is charged before the work, including key length and
  per-path copies; look for quadratic blow-ups (#47). A fix that changes a limit changes what that limit
  protected: re-check it (lessons 2026-10-30).
- **Over-rejection**: valid inputs, and documents signed by earlier releases, still verify. Run false-positive
  controls (PR #37).
- **Tests** by mutation (`test-proof`), and **every doc claim** (`claim-audit`).
