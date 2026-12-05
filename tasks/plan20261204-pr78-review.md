# PR #78 review

**Owner intent:** first review of PR #78 (Upgrade NetCrypto to 1.9.1, closes #77): read the title, body and diff, check for missing tests, unclear commits, scope and critical-path risk, and post the result. Brutally honest and specific.

## Decisions

- Base `c4e1ff6fbef1c72f1cb3bab505cc7bcb80584c24` (`main`), head `e07e6fb2dfcf11e1e67b2732a7342a297bc76ea1` (`fix/issue-77-netcrypto-1.9.1`), one commit.
- Review only. No production edits. The owner's checkout is left as it is; this record is the only file written there.
- Isolated copies: detached worktrees of head and base in the session scratchpad (`pr-78-e07e6fb`, `base-c4e1ff6`).
- One adversarial reviewer, not a workflow. It gets the diff and the PR's claims, not my findings.
- Posting is authorized by the owner's request. The post is a COMMENT review.
- Details of any undisclosed vulnerability in released code go to the owner only, not here and not in the post.

## Checklist

- [x] 1. Identify the PR. Read the title, body, commit, every review and comment, issue #77 and the related issues.
- [x] 2. Read the complete diff, the code it affects, the PRD and the tests.
- [x] 3. Run the tests, reproduce on head and base, and have the adversarial reviewer challenge the change.
- [x] 4. Recheck the head and CI, then post.
- [x] 5. Record the outcome.

## Results

**Verdict posted:** do not merge until P2-1, P2-2 and P2-3 are fixed. The pin change itself is correct and urgent.
Review: https://github.com/moisesja/dataproofs-dotnet/pull/78#pullrequestreview-6199656622 (COMMENT, on `e07e6fb`).

**Findings** (each probed on head and base, macOS arm64):

- P2-1: no test fails if the pin returns to 1.7.1. The diff adds no test; the suite is green on both pins. Plan Decision 2 ("a new test would be a duplicate") is wrong.
- P2-2: regression. With 4,097 BBS messages, `CreateBaseProofAsync` and `DeriveProof` succeed and `VerifyProof` returns `Verified=False` at head (`Verified=True` at base); 4,096 verifies on both. No guard at issuance or derivation, a generic failure message, and no way to configure the cap (#75 open). The CHANGELOG blames only "earlier versions".
- P2-3: the CHANGELOG Security entry does not say what was fixed, which versions are affected, or what a consumer on 2.1.0 does.
- P3-1: PRD FR-12 dropped the work-budget and worker-isolation warning. Measured: a 174,507-character `proofValue` just under the cap still costs about 2.0 s to reject at head; just over the cap 2 ms; near 1 MiB 3 ms at head and 10.8 s at base.
- P3-2: two shipped exception messages and four comments still say the BBS provider cannot handle the empty shapes; at head the provider handles both.
- P3-3: the BLS JWK sentence holds for `FromJsonWebKey` only. `FromRaw` and `FromMultikey` still accept the identity and garbage at head (#76). The new `ArgumentException` names `jwk`, not `publicKeyJwk`. Untested.
- P3-4: one commit with an empty body; the plan's "static defensive review" is not the adversarial pass and missed P2-2.

**Tests and CI:** full suite at head, local Release: 4,826 passed, 0 failed, 0 skipped. CI on the head SHA: 12 of 12 checks pass. Restore resolves 1.9.1 at head and 1.7.1 at base. The two nuspecs have identical dependency groups.

**Adversarial reviewer:** finished after the first post. Every claim cited was re-run on both SHAs, then posted as a second COMMENT review: https://github.com/moisesja/dataproofs-dotnet/pull/78#pullrequestreview-6199714591

- Confirmed, new: P2-4, `FromJsonWebKey` throws `TypeInitializationException` for a valid BLS JWK at head when blst cannot load (accepted at base; simulated by deleting the native library).
- Confirmed, new: P3-5, reordered `selectiveIndexes` verify at base and fail at head; not in the CHANGELOG, no test.
- Confirmed, new: P3-6, a 272-byte proof with 4,093 revealed statements costs 2.0 s to reject on both SHAs, so a `proofValue` size limit does not bound the work; `Bbs2023ProofValue.cs:81-83` still says "about 22,000".
- Confirmed, new: P3-7, a mandatory-only presentation verifies on both SHAs, so the PRD sentence holds for creation and derivation only.
- Confirmed, new: P3-8, "BLS verification" is listed as a fix but no path under `src/` calls BLS signature verification.
- Confirmed: the key-store overload refuses 4,097 messages at issuance on both SHAs (`ArgumentException`), so the two overloads disagree (added to P2-2).
- Confirmed, pre-existing: `FromJsonWebKey` throws `CryptographicException` for an off-curve P-256 JWK on both SHAs, against its documented `ArgumentException`.
- Confirmed: wire compatibility (same base `proofValue` hash on both SHAs, reveals cross-verify).
- Reported, not re-run: degenerate key material gives the same results on both SHAs; the full suite passes with the same 4,826 tests on base.
- Refuted: none.

**Limits:** macOS arm64 only. The JavaScript interoperability check, package smoke and local AOT gate were not re-run. The non-BBS suites' behaviour under NetCrypto 1.9.1's private-key length rule was not probed.

No product source changed. Probe files were added to the two scratch worktrees' test project and removed again.
