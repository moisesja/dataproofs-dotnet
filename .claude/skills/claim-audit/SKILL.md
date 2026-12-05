---
name: claim-audit
description: Audit every statement a dataproofs-dotnet change adds or edits (CHANGELOG, PRD, README, RELEASING, docs, XML docs, behaviour comments, PR body, review replies, plan Review sections) and require evidence for each, such as a test per entry point, gh api output, the numbered spec text, a workaround actually run, or a measured differential. Otherwise narrow the sentence. Use before opening or updating a PR, before a release, in a whole-PR review pass, and whenever writing never, always, every, refused, unaffected, gated or reproduced.
---

# Claim audit

The most repeated defect in this repo is a false or overstated sentence, not a code bug. Examples: eight false
or overstated doc claims in #27, four false statements in the PR #62 final pass, twelve inaccuracies in the
2.1.0 release notes, and a publish gate described in four places that did not exist (#20). Code review does not
catch these; this audit does.

## 1. Collect

List every sentence the change adds or edits in `CHANGELOG.md`, `dataproofs-prd.md`, `README.md`,
`RELEASING.md`, `docs/`, `samples/README.md`, XML doc comments, code comments that assert behaviour, the PR body,
review replies and the plan's Review section.

## 2. Classify and demand evidence

| Kind | Evidence required |
|---|---|
| Behaviour ("X is refused / accepted / verifies") | A test on the exact input class at **each** boundary or entry point the sentence names. N entry points are N claims (#28, PR #37). |
| Absolute ("never", "always", "every", "all", "only") | The tested scope written into the sentence, and a test pinning its edge (lessons 2026-10-31). |
| Platform or config ("gated", "required", "protected") | `gh api` output from this change (the commands are in `RELEASING.md`), or an open TODO. Text inherited from a sibling repo is a template, not a fact (#20). |
| Citation (RFC section, algorithm step) | The numbered text read at the target, with the steps counted. Compare with any number a reviewer gave (PR #42). |
| Workaround or upgrade instruction | Run it and compare the bytes (PR #42). |
| Interop ("matches the reference", "interoperates with X") | A cross-implementation run in both directions: the reference verifies our output, and we verify theirs. A structural comparison is not enough (lessons 2026-10-30). |
| Scope or impact ("only when", "unaffected", a percentage) | A measured differential over generated inputs. Label estimates as estimates (PR #42). |
| Security impact ("denial of service, not forgery") | A real attempt to disprove it, e.g. with a non-injective key resolver (#25). |
| A dependency's mechanism | Its source, read. Otherwise call it a hypothesis (PR #42). |
| Process verbs ("reproduced", "confirmed", "hand-run", counts) | Only actions I performed. A sub-agent's result is "reported" (PR #42). |
| "Documented" offered as the fix | Not a fix. Ask what shape makes the finding disappear (PR #39). |
| PR body | It matches the current head, not an earlier one (#33). |

## 3. Resolve

- No evidence: add the test or measurement, or narrow the sentence to what was shown. A sentence does not stay
  because it was in the approved plan.
- A false sentence already published (a released CHANGELOG section, merged docs) gets a **dated correction in
  place**, not a silent rewrite (#20, #28).
- Re-run the audit after every fix round; fixes add sentences too.

## 4. Independent falsifier

For a PR's final pass and for every release, give a fresh sub-agent the diff and the documents (not my evidence
table) and ask it to falsify every sentence. Re-check each of its findings myself before changing anything (the
2.1.0 release-notes check; PR #62's final pass).

## Output

A table in the plan: `claim | file:line | kind | evidence | verdict` (holds, narrowed, removed or test added).
