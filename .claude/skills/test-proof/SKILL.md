---
name: test-proof
description: Prove that dataproofs-dotnet tests can fail for the reason they state. Revert proof on the base, mutants for every defect and every guard family, byte-exact fixtures checked on disk, spec-conformant fixtures, boundary pairs, consumer-path and attack-replay tests, and negative controls for gates. Use whenever writing regression, security, conformance or guard tests, when judging whether a PR's tests bite, and before writing covered, tested or refused in any doc.
---

# Tests that can fail

A green suite after a fix means nothing if no test covers the input class (lessons 2026-08-05). This repo's
record: escape guards that tested nothing, and a mutant that passed 1193 of 1194 Jose tests (#30); lone
surrogates that reached the code as U+FFFD, so a test passed for the wrong reason (#49); dozens of cases that
could not fail for their stated reason (#61). Every fix and every review round proves its tests this way.

## 1. Revert proof (every fix)

- Commit a checkpoint before any `git checkout <rev> -- <path>` (#61).
- Put the new tests on the base (copy them onto `origin/main`, or stash `src/` only), build, run the filter,
  then restore.
- Record "**N fail, M pass; the M are exactly the guards**", with the base SHA. Every defect test must fail and
  every guard must pass. If the base build needs `/warnaserror` off (a doc `cref` names a type the base lacks),
  say so (#45).
- After restoring, confirm the tree matches the checkpoint (`git status`, `git diff --stat` empty).

## 2. Mutants

- Re-create each defect in turn; at least one test must fail for each. Record a table: mutant → failing tests
  (#44, #46).
- For each guard family ("valid input still passes"), run an **over-rejecting** mutant: reject every surrogate
  escape, compare `OrdinalIgnoreCase`, replace a count with a constant. If no guard fails, the guards prove
  nothing (#30, #33, #61).
- For a new option or check, ablate it: switch it off and count the failures (#40).
- A new check that rejects input earlier can mask the tests of a mechanism behind it: they still refuse, now for
  the new check's reason. Disable each such mechanism twice, with the new check on and with it off. A test
  that fails only with the check off is masked. Change its fixture so it reaches the mechanism again, and
  give it a positive control that fails if anything refuses earlier (PR #85).

## 3. The test fails for its stated reason

- Assert the specific error code, exception type or message, not just "throws". A test that cannot tell a
  refused key from a wrong signature proves neither (#46).
- Check a constructed protocol fixture against the normative spec before asserting it is *valid*: "the parser
  accepts it" is not "it is conformant". Use the minimal conformant shape (lessons 2026-07-27).
- Replay the attack where it can actually happen: relabeling after signing on RDFC, not a root context under
  JCS where it cannot (lessons 2026-10-30).

## 4. Byte-exact input

- Never type a `\uXXXX` escape, BOM or control character that a test depends on: the Write and Edit tools
  decode valid escapes before they reach disk. Build it at run time from its code unit:
  `@"\u" + codeUnit.ToString("X4")` (lessons 2026-10-27).
- Build lone surrogates inside the test body; theory data delivered them as U+FFFD (#49).
- After writing such a file, check the bytes on disk: `grep -o '\\u[0-9A-Fa-f]\{4\}' <file>`, or `od -c`.

## 5. Shapes that are commonly missed

- Boundaries: the last accepted and the first rejected value, including after a transformation that adds a
  level (a depth-64 configuration is depth 65 once nested under `proof`) (lessons 2026-10-27, PR #35).
- Fields both omitted and populated; reserved names taken from serialization metadata, not current values
  (PR #35).
- Every named entry point gets its own test on the exact input class: `Parse`, `ParseCompact` and
  `VerifyCredential` are three claims (#28).
- Compatibility through the consumer's path: run `ActivatorUtilities` / `ServiceCollection` as a host does, or
  compile a consumer against the published package. `GetConstructor(...) != null` catches nothing (PR #39).
- False-positive controls for a probe or rewrite check: the rewritten keywords in every legal position
  (literals in both forms, `@reverse`, lists, `@included`, root, `@graph`, aliases including chains, scoped and
  unused ones) (PR #37).
- Gate scans: a negative control for each input class the gate must reject (unknown warning, empty log, the
  compiler did not run). Allowlist entries are per finding, never per category, each with the reason it is
  unreachable; a reachable one gets banned instead (#27, CONTRIBUTING.md).
- Serialization: deserialize with a member absent. Serialize byte identity says nothing about defaults (#27).
- Allocation or timing bounds: the minimum of several runs against an absolute bound, not a ratio over a tiny
  baseline (#47 allocation bound).

## Record

In the plan's Verification section or review round: the base SHA, fail / pass counts, the guard list, the
mutant table, and any test that could not be made to fail, with the reason.
