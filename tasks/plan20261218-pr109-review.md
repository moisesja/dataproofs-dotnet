# PR #109 review at ea7f82a

**Owner intent** Review the new PR for correctness, scope, commit quality, test coverage and critical path impact. Post a specific comment or a brief approval on GitHub.

## Decisions

- [PR #109](https://github.com/moisesja/dataproofs-dotnet/pull/109) is the only open PR. Review the diff from merge base `5119a511e152aedfa2d03e12912765426773446f` to `ea7f82ab3630c3161dd29d2f05875deec6783adb`. Also check integration with the newer main.
- Use isolated archives under `/private/tmp/dataproofs-pr109-ea7f82a.n38U97GO`. Preserve the owner's changes. Review only, with no edits to product files in the checkout.
- Use one independent reviewer to challenge the behavior and coverage claims. Compare the new cases on head and base, check the cited selection rules and existing verification expectations, and confirm evidence before posting. The owner authorized a COMMENT review.

## Checklist

- [x] Identify the PR, read the description, history, discussion and lessons. No linked issue.
- [x] Read all changes, affected callers, requirements and tests.
- [x] Run tests, compare base and head, and verify any findings independently.
- [x] Recheck the head, discussion and CI. Publish and verify the review.
- [x] Record the outcome and limits.

## Review

**Do not merge yet.** [Posted one P2 finding](https://github.com/moisesja/dataproofs-dotnet/pull/109#pullrequestreview-6416200686) and verified the exact body, COMMENTED state and full head SHA. The PR remained open with no prior reviews or comments at publication.

In `JsonPointer.cs:343–359` and `:189–192` the compact path treats both `@id` and `id` as identifiers. A scoped context can give `id` an ordinary predicate while `@id` names the node. With a forwarding canonicalizer and mandatory `/detail/name`, selection loses the statement `<urn:x> <urn:literal> "_:s" .`. A base issued on `5119a51` verifies there. The same input fails base verification on head and derivation throws a header mismatch. With the name selected only by the holder, base verification succeeds but the reveal loses the statement. This contradicts CHANGELOG lines 403–404. The [W3C selection algorithm](https://www.w3.org/TR/vc-data-integrity-1.1/#createinitialselection) concerns node identifiers. The [JSON-LD graph rule](https://www.w3.org/TR/json-ld11-api/#dom-jsonldprocessor-expand) explains the separate precaution for untyped roots.

Confirmed the independent reviewer's report using the baseline BBS public API, comparing the saved base, canonical N-Quads and fresh round trips. Replayed the regression with an IRI, with a blank `@id`, and in a credentials/v2 VC. The direct built-in path was stable in the minimal reproducer. In a temporary copy, giving `@id` precedence for removal when both spellings exist on the compact path restored all three old bases and derivations, kept the literal and still omitted a genuine unshared identifier. This diagnostic change was never applied to the checkout or PR.

The 17 commits cover a single selection change, tests, documentation and integration with main. Of 872 additions, 452 are in tests and 251 in the PR plan. No public API or dependency change. The new count traverses the selected JSON and stores distinct strings when blank identifiers are tracked. No performance benchmark was run. A three-way comparison with `e9840a1` showed no conflict markers. No RDFC source changed on main since the PR base.

All 6,439 Release tests passed on the unmodified head, including 2,449 RDFC tests, with zero skips. With the changed test classes on the base, 56 of 307 cases failed as expected and 251 passed. [All 12 GitHub checks](https://github.com/moisesja/dataproofs-dotnet/actions/runs/50351686022) passed. Whitespace checks were clean. Local tests used archived sources with NuGet auditing and Source Link disabled. External Digital Bazaar comparisons, packaging and AOT were not rerun locally. No product source changed in the owner's checkout.
