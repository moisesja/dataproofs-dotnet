# Plan for issue #75 — Configure the BBS verification message limit

## Owner intent

Let a verifier choose the BBS proof-message limit without reflection and preserve the suite's single public constructor. Document how to configure the limit and verify the behavior on a valid presentation.

## Evidence

Start from PR #78 at e07e6fb2dfcf11e1e67b2732a7342a297bc76ea1, on branch feat/issue-75-bbs-proof-message-limit. The dependency pin already resolves NetCrypto 1.9.1. Its DefaultBbsCryptoProvider has an init-only MaxProofMessageCount of 4,096 by default. VerifyProof compares the number of disclosed indices plus the number of undisclosed scalars implied by the proof length to that limit. An over-limit proof returns false before message encoding and native proof verification (NetCrypto v1.9.1, DefaultBbsCryptoProvider.cs lines 473–489). The suite already funnels direct and registry verification through its provider. The constructor that accepts a provider is internal.

## Decisions

0. Target milestone 2.2.0. The version and release are handled separately.
1. Add a static CreateWithProofMessageLimit factory taking the limit and an optional canonicalizer. It keeps the current public constructor and ciphersuite while creating a separately configured provider. A public provider constructor changes reflection activation, a public provider factory exposes broader cryptographic substitution, and a constructor options parameter changes the existing binary signature.
2. Let zero follow the provider's supported range. Validate negative input using the public parameter name. Use the registry's existing Register method for pipeline registration and show this in the small-credential sample.
3. Use the W3C reveal vector and the issued message count documented in its base transform. Test acceptance at the exact limit and structured rejection one message below it, directly and in the pipeline. Use source inspection to establish the boundary of the provider's cost guard. Keep JSON/RDF processing, admission, and concurrency limits as separate controls.

## Checklist

- [x] Confirm predecessor, issue scope, and provider change.
- [x] Add direct and pipeline boundary tests and verify that disabling the configured limit defeats the rejection test.
- [x] Add the factory, public API entry, sample, and documentation.
- [x] Run build, tests, interop, AOT, and applicable tooling. Perform independent defensive review and audit claims.
- [ ] Open the issue PR and wait for external review.

## Review

- Release build reported 0 warnings and 0 errors. The full solution passed 4,829 tests with 0 failures and 0 skips. Per-project passes were API Surface 7, COSE 129, Core 735, DI 11, JOSE 2,071, Legacy 603, and RDFC 1,273.
- Deleting the factory from the predecessor causes the new tests to fail compilation. With the default provider limit substituted, exactly the 13-message case fails and two focused cases pass. With a one-message reduction substituted, exactly the 14-message case fails and two focused cases pass.
- The canonicalizer and configured limit both flow through the public factory in the direct and registry-based tests. The existing RDFC activation tests cover the exact public constructor and dependency injection paths.
- The pinned JavaScript verifier accepted both .NET disclosures and rejected the modified disclosure. The .NET tests verify the W3C reveal vector.
- Dependency hygiene, the public API scan, and all 16 samples passed. The sample report records 633 API members, with 631 covered by samples, 2 allowlisted and 0 uncovered.
- Four-leg macOS arm64 AOT smoke passed the runtime assertions, deterministic parity comparison, cross-verification and IL scan with its self-test. The IL scan found the expected canary and known warnings.
- Two independent static defensive passes found no blocking issues. The second pass confirmed removal of a redundant constructor test and the generated coverage report.
- Local package install smoke was outside the changed surface. The target-main CI job tracks package smoke for the PR.

### Follow-up to PR #78 review 6199837871

The release condition on dependency head `62b50065cd8af59955e2ef4b261abc59c9cc8410` asks this PR to distinguish a message-budget refusal from ordinary verification failure. The merged dependency PR documents the default cap and native verification scope. The issue branch merges `main` and keeps the factory and its diagnostic in the #75 entry.

With the new assertions but without the diagnostic, the 14-message W3C reveal fails the 13-limit case because it reports the generic message. Exact-limit acceptance and an ordinary wrong-key refusal both pass. The default provider retains its existing bound. The suite identifies this result only after the provider has returned false, preserving the native availability exception and earlier validation order. The undisclosed count comes from the constants already used to validate the parsed proof length. Both refusal diagnostics use `PROOF_VERIFICATION_ERROR`.

The integrated release build reported zero warnings and errors. All 4,835 tests passed with zero skips (API Surface 8, COSE 129, Core 739, DI 11, JOSE 2,071, Legacy 603, RDFC 1,274). The three diagnostic cases passed. Changing the diagnostic comparison to include equality failed only the wrong-key case. The code and API checks, all samples, pinned JavaScript interop, and four-leg macOS arm64 AOT and IL scan passed. Independent static review found no blocker and prompted wording that scopes the diagnostic to the BBS verification stage.

[PR #79](https://github.com/moisesja/dataproofs-dotnet/pull/79) now targets `main`.

### PR #79 review 6200473704 on 8bc09cb (2026-12-04 23:28 ET)

[Review findings](https://github.com/moisesja/dataproofs-dotnet/pull/79#pullrequestreview-6200473704)

| Finding | Evidence and disposition |
| --- | --- |
| P3-1 | README and XML define the count from non-mandatory N-Quads of the issued credential. The diagnostic includes the actual count and configured limit in invariant format. |
| P3-2 | README shows the configured registration after `CreateWithRdfcSuites` and documents the registry and DI ordering rule. The focused W3C test uses that order. Adding a later default registration in a scratch test makes both low-budget pipeline cases fail. |
| P3-3 | README and XML scope the budget to native derived-proof verification and describe zero and `int.MaxValue`. The focused W3C test covers both extremes. A suite with a zero budget issues and derives from the small valid W3C inputs. A default verifier accepts that presentation and the configured verifier reports the zero budget. |
| P3-4 | The published review reports timing measurements for the reduced native work. Our independent source check locates the NetCrypto v1.9.1 guard before message encoding and the native call. The committed fixture tests check outcomes and diagnostics. |
| P3-5 | The published review reports measurements and verification at the default boundary on the reviewed head. Local tests cover the default suite and `int.MaxValue` with the small W3C proof. |
| P3-6 | Independent static defense review of the follow-up found no blockers. Targeted local controls use the small valid W3C inputs and check the diagnostic numbers and public registration order. The follow-up commit body identifies the issue and review. |

The new tests on `8bc09cb` fail the three diagnostic assertions and pass three controls. In a scratch copy of the repair, swapping the diagnostic numbers fails those same three assertions. Registering the default suite after the configured suite fails two low-budget cases and passes the exact-limit and maximum-limit cases. All scratch inputs are small, valid proofs or a wrong-key verification control.

The Release build passed with zero warnings and errors. All 4,838 tests passed with zero skips (API Surface 8, COSE 129, Core 739, DI 11, JOSE 2,071, Legacy 603, RDFC 1,277). Dependency and API checks, coverage with zero uncovered members, all 16 samples, JavaScript BBS interoperability, and four-leg macOS arm64 AOT with the IL scan passed.

### PR #79 re-review 6200617663 on 2673d04 (2026-12-04 23:50 ET)

[Re-review findings](https://github.com/moisesja/dataproofs-dotnet/pull/79#pullrequestreview-6200617663)

| Finding | Evidence and disposition |
| --- | --- |
| P3-5 | A single internal getter reads the selected provider's actual budget. The verification diagnostic uses that getter. Configuration tests assert 5,000 and `int.MaxValue` directly. Both fail when the provider assignment clamps to 4,096, while the other seven focused cases pass. The published re-review separately reports runtime verification at the default boundary. |
| P3-7 | Count-neutral text states the actual count and limit in invariant decimal. A locally issued and derived one-message proof verifies with the default suite and reports count 1 under a zero budget. The existing W3C tests assert the same wording with count 14. With the old wording, those three assertions fail and the two acceptance controls pass. |

Independent static review found no blockers. The Release build reported zero warnings and errors. All 4,840 tests passed with zero skips (API Surface 8, COSE 129, Core 739, DI 11, JOSE 2,071, Legacy 603, RDFC 1,279). Dependency and API checks, all 16 samples, JavaScript BBS interoperability, and four-leg macOS arm64 AOT with the IL scan passed.

### PR #79 adversarial re-review 6200663344 on 92d28a8 (2026-12-05 00:00 ET)

[Re-review findings](https://github.com/moisesja/dataproofs-dotnet/pull/79#pullrequestreview-6200663344)

| Finding | Evidence and disposition |
| --- | --- |
| P3-4 | Verification checks the configured budget before entering the provider's proof-verification operation. The normal W3C fixture records zero calls below its message count and one per entry point at equality. Moving the check after the call preserves the refusal and fails the provider assertion with two calls instead of zero. The unavailable-provider control verifies the provider's original exception path. |
| P3-8 | README and XML scope the budget to each derived proof. README also covers a separate proof-count limit for applications that accept proof sets. |
| P3-9 | README and FR-12 identify the count as computed from the submitted proof before authenticity is established. |
| P3-10 | The default suite's actual setting feeds the same preflight as explicit limits. A numeric test covers accepted count 4,096 and the distinct refusal at 4,097. Suppressing the diagnostic at the default fails that case and passes the other three focused cases. |

The reviewer reports separate timing measurements on the preceding head. The local controls used small valid proofs and direct numeric calls to the budget check. Static review found no blockers and confirmed the ordering of structural validation, proof-option binding, and unavailable-provider errors.

The Release build reported zero warnings and errors. All 4,844 tests passed with zero skips (API Surface 8, COSE 129, Core 739, DI 11, JOSE 2,071, Legacy 603, RDFC 1,283). Dependency and API checks, all 16 samples, JavaScript BBS interoperability and four-leg macOS arm64 AOT with the IL scan passed.

### PR #79 whole-PR review 6203430580 on 1ba9e11 (2026-12-05 08:47 ET)

[Review findings](https://github.com/moisesja/dataproofs-dotnet/pull/79#pullrequestreview-6203430580)

| Finding | Evidence and disposition |
| --- | --- |
| P3-11 | The legitimate 14-message W3C proof is returned with equivalent parsed fields in both the direct and pipeline over-budget results. A scratch omission of the proof argument fails the limit-0 and limit-13 cases with the two acceptance controls passing. In a second scratch run, skipping the first assertion exposes the same failures independently in the pipeline assertion. |
| P3-12 | `PublicKeyMaterial` has a private constructor. The raw factory calls NetCrypto v1.9.1's `IsValidKeyLength`, the JWK path calls its BLS G2 validator, and the Multikey path uses NetCid v1.6.0's `Multikey.TryDecode`, which checks the multicodec width. All three require 96 bytes for G2. The suite checks the G2 key type before verifying. Removed the redundant width condition. |
| P3-13 | README, XML, PRD, changelog and PR description qualify the preflight by provider availability. The existing unavailable-provider control still passes. Registration guidance specifies that the configured suite is registered last. The docs retain the 1 MiB `proofValue` character limit and separate application and canonicalization limits when the message-count budget is disabled. |

Issue #92 remains separately scoped per the [owner's comment](https://github.com/moisesja/dataproofs-dotnet/pull/79#issuecomment-7432411533).

Independent static verification found no blockers. The Release build reported zero warnings and errors. All 4,844 tests passed with zero skips (API Surface 8, COSE 129, Core 739, DI 11, JOSE 2,071, Legacy 603, RDFC 1,283). Dependency and API checks, all 16 samples, JavaScript BBS interoperability, and four-leg macOS arm64 Native AOT and IL checks passed.
