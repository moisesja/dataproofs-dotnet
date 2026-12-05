---
name: dataproofs-release
description: Prepare and ship a dataproofs-dotnet release. A SemVer audit under RELEASING.md's policy and worked examples, the DataProofsVersion bump, a CHANGELOG section that explains why it is a minor or a major, a prep PR, a dating PR on tag day, an annotated tag pushed on the owner's go-ahead, and the nuget-release approval that only the owner gives. Use when asked to release, cut or prepare a version, bump the version, tag, or publish to NuGet.
---

# Release

`RELEASING.md` is the authority for the gates and the versioning policy. This skill is the sequence used for
2.1.0, with prep PR #59 and dating PR #63, plus the checks that failed before. Publishing is irreversible.

## Owner decisions (ask, never assume)

- The version number.
- The plan. "Prepare but do not release" is a common answer.
- Any new policy sentence.
- Merging each release PR.
- **Pushing the tag.**
- Approving `nuget-release`. **Only the owner does this; never approve it for them.**
- Publishing an advisory.
- Opening follow-up issues.
- Touching the owner's local `main`.

## Phase A: prep PR (no tag)

1. Make a worktree from fresh `origin/main`, on branch `chore/release-X.Y.Z`.
2. Audit SemVer over `vPREV..origin/main`. An independent agent does the audit; I check its result. Classify by
   `RELEASING.md`'s Versioning policy **and its worked examples**, which refine the bare rules and must be read
   every time. Collect:
   - every `PublicAPI.*.txt` change (any source break is a major, even with no known consumer);
   - every change to emitted bytes, and whether the old bytes were conformant. Ask who reads that output and
     whether they were succeeding (1.3.0);
   - every newly refused input, and whether it was invalid under the governing RFC. A stricter profile does not
     count (1.4.0). For a re-pinned draft, the governing spec is the one the previous release pinned (2.1.0).
     An accept-set narrowing that *also* changes the exception contract on a path reachable with
     unauthenticated input is a minor even when the patch conditions hold (1.4.0). Hardening that only turns an
     untyped fault into a documented exception stays a patch;
   - binary-only breaks, which need a migration note.
3. Commits:
   - `DataProofsVersion` in `Directory.Build.props`.
   - `CHANGELOG.md`: `## [Unreleased]` becomes `## [X.Y.Z] - YYYY-MM-DD`, with:
     - a lead paragraph;
     - `### Why this is a minor and not a major` (or the major's reason);
     - the accept-set and migration notes.
   - A `RELEASING.md` worked example if the classification sets a new rule, and the Downstream consumers row.
4. Run `dataproofs-verify`.
5. Pack (no install) with `dotnet pack DataProofsDotnet.sln -c Release -o <scratch feed>`: expect six packages
   at X.Y.Z. If anything restored those packages, remove them from the global NuGet cache afterwards (2.1.0
   prep, NU1605 check).
6. Run `claim-audit`, with a fresh falsifier over every release-note sentence. At 2.1.0 it found 12
   inaccuracies.
7. Open the PR, and flag new policy sentences in the body for the owner to keep or strike. Merge per
   `review-response` step 5.

## Phase B: date, tag, publish

1. Open a dating PR, `chore/release-X.Y.Z-date`.
   - The CHANGELOG date must equal the tag day. It has slipped before: 2.0.0's notes, written 11-01, were
     re-dated for the 11-02 merge.
   - Entries from PRs merged after the prep PR go into the section (2.1.0 absorbed #62's). Run `claim-audit` on
     every absorbed or new sentence.
2. Merge it on the owner's go-ahead, with all checks green. Then confirm main CI is green on the merge commit.
3. Check the gate. Run `RELEASING.md`'s `gh api repos/moisesja/dataproofs-dotnet/environments/nuget-release …`
   command. **If `protection_rules` is empty or the required reviewer is missing, stop: do not tag.** Tell the
   owner, because without the gate a tag publishes immediately. v1.2.0 shipped that way (#20).
4. On the owner's go-ahead, create an annotated tag on the merge commit, as for v2.1.0:
   `git tag -a vX.Y.Z <merge-sha> -m "vX.Y.Z — <summary>"`, then `git push origin vX.Y.Z`.
   `RELEASING.md`'s example uses a lightweight tag; either kind triggers `publish.yml`.
5. `publish.yml` parks at `nuget-release`. Tell the owner, and wait for their approval.
6. Watch the run with `gh run watch`. Expect six `.nupkg` and six `.snupkg` pushed, none skipped.
7. Confirm on NuGet that `https://api.nuget.org/v3-flatcontainer/dataproofsdotnet.core/index.json` lists X.Y.Z,
   and likewise for each package. Indexing lags by minutes, so poll; don't conclude early.
8. Note the released version on each downstream issue the CHANGELOG names (`RELEASING.md`, Downstream
   consumers).
9. Remove the release worktree and branches.

## Guardrails

- A failed publish is fixed with a **new** tag (the next patch), never a moved tag. A published version cannot
  be replaced.
- Private material never goes in `tasks/`, the CHANGELOG or PR text, because `tasks/` is committed to public
  `main`. Private material means unpublished advisories and private review notes.
- In shell steps, use `set -o pipefail` with `tee`. macOS has no `timeout`.
