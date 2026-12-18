# PR #108 full re-review at 7e56da2

**Owner intent** Reassess the entire PR from scratch after conflict resolution, then post a specific review or approval comment.

## Decisions

- Compare current main `5119a511e152aedfa2d03e12912765426773446f` to `7e56da27d9b2c1f2995ccce55e99156eaf368f3f`. Check the merge against both parents and review all changes, including the response since `7728a7d9634430f7745c0ea55dd0382052b0d280`.
- Use fresh archives in `/private/tmp/dataproofs-pr108-full.qWgwPejF` and one independent reviewer with no prior review context. Leave the owner's edits and product files unchanged.
- Check all five verification changes, release impact, scope, docs and tests. Use the current base for behavioral comparisons. Replay both prior findings and challenge the new tests in temporary copies. Recheck GitHub before publishing a COMMENT review under the original authorization.

## Checklist

- [x] Read title, description, history, review thread, author response and lessons. No linked issue.
- [x] Verify merge resolution, full diff, callers, contracts, docs and release policy.
- [x] Test current head, compare with main and verify independent review results.
- [x] Recheck head, conversation and CI. Post and verify the GitHub review.
- [x] Record evidence, scope and limits.

## Review

**No runtime blocker.** Both [prior findings](https://github.com/moisesja/dataproofs-dotnet/pull/108#pullrequestreview-6415299206) are resolved. [Posted two P3 documentation corrections](https://github.com/moisesja/dataproofs-dotnet/pull/108#pullrequestreview-6415660969) and verified the body, commit and COMMENTED state on GitHub.

The current base is the merge base. Replaying merge `7b7d0ee` showed one manual conflict in CHANGELOG, with the #107 entry and all three fixes from #108 retained. No source conflict or unrelated edit remained. The 26 commits separate the five behaviors, tests, documentation and main merge. Of 2,234 additions in 20 files, 1,411 are under tests and 549 are the implementation plan. The changes add constant work to existing checks, with no new public signatures, dependencies or signing output. The change log covers compatibility for protected algorithms and the date limits. Whitespace checks passed.

| Claim | Location | Kind | Evidence | Verdict |
| --- | --- | --- | --- | --- |
| Protected alg, typ and verifier order | CoseSign1.VerifyCore, Cwt.Verify, VcCose.Verify | Behavior | Read all three paths and ran signed controls. Verified the unmodified upstream fixture still participates in the signature input comparison. | Holds |
| Only VC requires protected content type, generic verification checks alg before typ | CoseSign1Message.cs, FR-19 | Prior review | Replayed the same signed inputs on main and head, including the missing algorithm case. Checked the updated XML, PRD and tests. | Resolved |
| Fractional dates truncate toward zero | CwtNumericDateRangeTests.cs | Prior review | With Math.Round in an isolated copy, exactly six ±1/512-second cases failed across exp, nbf and iat. The other 472 passed. | Resolved |
| The exact header pair is a standard requirement | dataproofs-prd.md 396, CoseVerificationErrorCode.cs 55–56 | Documentation | [W3C §3.3.1](https://www.w3.org/TR/vc-jose-cose/#securing-json-ld-verifiable-credentials-with-cose) recommends both values and allows an omitted or more specific label 3. Signed examples confirmed stricter existing library behavior on both revisions. | P3. Attribute it to VcCose.Verify. |
| CoAP ID 61 citation | CoseHeaderBucketTests.cs 692 | Documentation | [RFC 8392 §9.3.1](https://www.rfc-editor.org/rfc/rfc8392.html#section-9.3.1) registers the ID. | P3. Correct the section number. |
| Payload mismatch and time range results | CoseSign1.cs, CwtClaimsCodec.cs, Cwt.cs, JwtHandler.cs | Behavior | Base comparison and empty payload controls with external data. 2,688 JWT combinations with concurrent exp, nbf and iat matched 128-bit arithmetic, including offsets and extreme skews. | Holds |

Confirmed both independent review observations. All 6,893 local Release tests passed with zero skips and [12 hosted checks](https://github.com/moisesja/dataproofs-dotnet/actions/runs/50354226950) passed on the exact head. Using the PR tests on main gave 111 failures and 367 passes in COSE and 180 failures and 132 passes in the JWT edge class. All failures fell in changed cases. Ten supplemental checks passed on each revision. Source Link metadata was unavailable in archives. Local NuGet auditing was off, and packaging and native AOT relied on CI. Removed the temporary source and build copies. No product source changed in the owner's workspace.
