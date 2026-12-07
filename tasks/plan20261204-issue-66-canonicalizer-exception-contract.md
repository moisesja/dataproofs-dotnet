# Issue #66 exception contract for Data Integrity caller code

Branch `fix/issue-66-canonicalizer-exceptions` starts at stacked PR #85 head
`182d4a59322397cb17e109bba31f2cc34a8edb5e`. The owner approved the milestone plan.

## Owner intent and evidence

Preserve cancellation and the original exception from a caller's canonicalizer during issuance and
holder derivation. Keep the existing `IRdfCanonicalizer` validation contract and failed verification
results for invalid proof data. FR-2 currently names cancellation propagation in the JCS, RDFC and
legacy suites. BBS has an unfiltered final `VerifyProof` catch. Legacy issuance has JCS preparation
catches around both transformations. BBS derivation's `CryptographicException` catch encloses the
canonicalizer as well as the BBS provider. The pinned dotNetRDF `RemoteContextProvider` wraps a
loader's cancellation in `JsonLdProcessorException`, so the built-in canonicalizer must recover
it at the same layer as an existing typed loader failure.

## Decisions

0. The work targets milestone 2.2.0 (strike if wrong). This PR does not change the version or release.
1. Propagate cancellation from all suite verification paths. Recover a caller loader's original
   cancellation through either built-in JSON-LD operation. Keep expansion, the context snapshot,
   and typed RDFC validation results unchanged.
2. Restrict legacy JCS preparation translation to JCS. Keep its RDFC validation translation
   aligned with the modern RDFC suite, which already leaves exceptions outside its documented
   validation contract alone.
3. Restrict the BBS derivation translation to its provider calls. Keep invalid base signatures on
   the existing `ProofGenerationException` boundary, with native capability faults unchanged.

## Verification

- [x] Run the new tests on the exact stack base and check the expected failures and controls.
- [x] Test BBS cancellation through direct verification and the pipeline for both a custom
  canonicalizer and a custom loader. Exercise the built-in skolemization entry with that loader.
- [x] Assert exception identity for both legacy suites and BBS base creation and derivation, and
  verify the existing JCS depth and provider-specific exception contracts.
- [x] Run applicable repository verification gates and independent defensive review.
- [ ] Open the stacked issue PR for external review.

## Review

- On the exact predecessor with the tests added, Release built with zero warnings and errors.
  Eleven tests failed for the expected exception-boundary change, and three controls passed.
  The four BBS verification rows detect the broad catch. The two direct context operation rows
  detect the swallowed loader cancellation. Four legacy issuance rows detect the cross-variant
  preparation catch. The BBS derivation row detects the provider catch enclosing canonicalization.
- The three predecessor controls cover typed legacy RDF validation, both BBS issuance overloads,
  and the BBS provider's failure during derivation. The final suite includes existing malformed
  input, JCS depth, and successful proof controls.
- The independent defensive review found two documentation and test precision gaps. The public
  BBS verification docs now name cancellation and native capability exceptions, and the loader
  regression asserts the specific loader frame. Both secondary JSON-LD audit expansions now let
  wrapped cancellation reach the same recovery as the initial expansion. The second pass found
  no remaining blocker.
- The final Release build completed with zero warnings and errors. All 4,896 tests passed with
  zero skips (ApiSurface 7, Core 745, COSE 129, DependencyInjection 11, JOSE 2,071, Legacy 609,
  RDFC 1,324). Both key-store filters passed (Core 4, BBS 132).
- Dependency hygiene, public API scan, sample coverage and all 16 samples passed. The pinned
  JavaScript verifier accepted four disclosures. All four macOS arm64 AOT parity legs passed
  with 29 deterministic matches, 34 checks per cross-verification, and a clean IL allowlist scan.
  Full package-install smoke is a hosted check and will run when this stacked PR targets main.

### PR #86 review, round 1 (review 6213860464 on db45d2d, 2026-12-06T23:24:12Z)

The round has one review, with no PR or inline comments. The owner asked on 2026-12-06 to address it,
approved this plan, and asked to fold in the `VerifyProof` data-loss item below (step 3a).

#### Findings, checked against db45d2d

1. **BBS skolemized-input catch (valid).** `DeskolemizedNQuads` (`Bbs2023Cryptosuite.cs:1057-1066`) catches
   every `ProofGenerationException` from canonicalizing the skolemized document and throws
   `SkolemizationWouldChange()` in its place. A caller canonicalizer's own `ProofGenerationException` on
   that input is replaced, during `DeriveProof` and both `CreateBaseProofAsync` overloads. The catch is
   older than this PR, but it falsifies this PR's claim that caller exceptions keep their identity during
   BBS derivation.
2. **Nested loader cancellation (valid, a regression from this PR).** `RecoverJsonLdException`
   (`RdfcDocumentCanonicalizer.cs:276-287`) returns any `OperationCanceledException` in the inner chain.
   Because the chain continues below the exception the loader threw, a loader `TimeoutException` with an
   inner cancellation escapes as that cancellation. Suite verification then propagates it, because the
   RDFC, legacy and BBS verify catches exclude cancellation. On the base the same failure surfaced as
   `RdfCanonicalizationException("JSON-LD expansion failed.")`.
3. **Provider test gap (valid).** `FaultingVerifyBbs` throws in `Verify`, so no test covers `DeriveProof`
   throwing inside the scoped catch.

#### Planned fix

- [x] 0. Merge `main` into the branch, by merge and not rebase. The PR's base is `182d4a5`, the old #85
  head. The only conflict was in `CHANGELOG.md`: kept the #66 entry and main's rewritten #65 entry
  (33974c2).
- [x] 1. In `DeskolemizedNQuads`, canonicalize the skolemized element through `CanonicalizeJsonLd` and
  catch only `RdfCanonicalizationException`, which includes `JsonLdDataLossException`. That is the typed
  validation contract. Every other exception propagates, including a caller's `ProofGenerationException`.
  The mapping for in-contract failures stays as it is.
  Tests: a canonicalizer delegates to the built-in one and throws only on the skolemized document (the
  one with `urn:bnid:` ids). For a thrown `ProofGenerationException`, assert identity through
  `DeriveProof` and through both `CreateBaseProofAsync` overloads. The control row throws
  `RdfCanonicalizationException` and must still produce the data-loss `ProofGenerationException`.
- [x] 2. (Redesigned after adversarial pass 1; see the record.) Mark the `IDocumentLoader.Load` boundary in `JsonLdContextCache.Load`. Wrap a cancellation the
  loader throws itself in an internal marker exception. `RecoverJsonLdException` keeps recovering
  `RdfCanonicalizationException` as the base does, and recovers cancellation only from the marker,
  rethrowing the original instance with its stack. A cancellation nested inside another loader exception
  becomes `RdfCanonicalizationException` again, as on the base.
  Tests: a loader pair through `CanonicalizeJsonLd` and `SkolemizeJsonLd`. The direct cancellation is the
  same instance with the loader frame. The `TimeoutException` with an inner cancellation becomes
  `RdfCanonicalizationException` with that timeout in its chain. Consumer path: RDFC-suite and BBS
  verification with the nested loader return a failed result instead of throwing.
- [x] 3. Add a provider row where `Verify` returns true and `DeriveProof` throws `CryptographicException`.
  Assert `ProofGenerationException.InnerException` is that instance. Mutant: move `DeriveProof` out of
  the try.
- [x] 3a. (Owner, 2026-12-06: include it.) `Bbs2023Cryptosuite.VerifyProof` reports
  `DATA_LOSS_DETECTION_ERROR` for any `ProofGenerationException` whose cause is a
  `JsonLdDataLossException`, including one a caller's canonicalizer throws itself. Verify now catches
  the canonicalizer's own `JsonLdDataLossException`, as `RdfcCryptosuite` does: its two canonicalization
  calls (reveal document, proof configuration) leave that type untranslated, and other RDF failures keep
  their current translation and message. A caller's `ProofGenerationException` becomes the unexpected
  failure (`PROOF_VERIFICATION_ERROR`). Tests: at each call site, a caller `ProofGenerationException`
  with a data-loss cause gives `PROOF_VERIFICATION_ERROR`; the control, a typed
  `JsonLdDataLossException`, still gives `DATA_LOSS_DETECTION_ERROR`.
- [x] 4. Narrow the loader-cancellation sentences in the CHANGELOG, FR-2, the `IRdfCanonicalizer` XML doc
  and the `RdfcDocumentCanonicalizer` class doc to a cancellation the loader throws itself.
- [x] 5. Run the tests on db45d2d (expected failures for steps 1 and 2, and controls), mutants,
  `dataproofs-verify`, `adversarial-review` over the repair, and `claim-audit`. Push, reply to
  6213860464, refresh the PR body (it still says "Stacked on #85"), record this round, and arm a watcher.

#### Record

**Reproduction.** The new tests ran on 33974c2, which is the reviewed db45d2d with main merged in; the
touched code is the same as at db45d2d. 13 rows failed for the stated reasons: six skolemized-input rows
(the caller's instance was replaced), two direct-operation and three consumer-path rows for the nested
cancellation (`OperationCanceledException` escaped), and two step-3a rows (`DATA_LOSS_DETECTION_ERROR`).
The controls passed: the typed-validation rows, the typed data-loss rows, the provider rows and the
existing cancellation rows. The provider `DeriveProof` row passes on db45d2d; it is coverage, proved by
mutant M3.

**Commits.** 3a3990a (finding 1), 80121c0 (finding 2), f12edc7 (finding 3), f094f1d (step 3a), ae4e35d
(notes), then, after adversarial pass 1: 3dc6389 (A2), 1a608d5 (A1 and A3, owner's choice on the timeout),
aa87207 (notes), 70383c5 (identity test), then, after adversarial pass 2, cce3ff7 (wording and boundary tests).

**Mutants**, each run against the new tests:

| Mutant | Rows failing |
|---|---|
| M1 skolemized catch broadened to `Exception` | 6 |
| M3 `DeriveProof` outside the provider catch | 1 |
| M3a-1/-2 reveal or proof configuration translated in verify | 1 each |
| M3a-3 verify classifies by the `ProofGenerationException` cause again | 4 |
| M3a-4/-5 either helper's RDFC catch also takes data loss | 1 each |
| MR1 the boundary returns the loader's exception whatever its type | 18 |
| MR2 no timeout carve-out | 6 |
| MR3 the loader's exception not recorded | 11 |
| MR4 the walk does not stop at the loader's exception | 4 |
| MR5 the reveal document's data-loss scope removed | 1 |
| MR6 the loss audit's probe catch swallows cancellation | **0, survives** |
| MR7 the boundary wraps a loader's own `RdfCanonicalizationException` | 4 |
| MR8 the canonicalizer's own failure above the loader is not recovered | 1 |
| MR9 the timeout is looked for one level deeper | 2 |

MR6 survives because no test reaches the loader from the audit's probe expansions: the first expansion
loads and caches every context. That they are unreachable is the pass-1 agent's reading of dotNetRDF
3.5.1 (reported, not verified here). The filter stays as a guard.

**Adversarial pass 1** (fresh agent on 33974c2..ae4e35d, compared with main a7c91a6). I reproduced
A1 and A3-A5 on head and on main with my own probe. A2 is pinned by a test that fails on ae4e35d.

| # | Finding | Severity | Introduced? | Disposition |
|---|---|---|---|---|
| A1 | A caller loader's HttpClient timeout (`TaskCanceledException` caused by `TimeoutException`), thrown by the loader itself, escaped verification as caller cancellation; main returned failed results | P2 | Yes (this PR) | Fixed in 1a608d5. Owner chose (AskUserQuestion, 2026-12-06): a cancellation caused by a `TimeoutException` is a failure to load |
| A2 | The step-3a catch spanned the whole `VerifyProof` body, so the same type from other caller code was reported as data loss | P3 | Yes (f094f1d) | Fixed in 3dc6389: scoped to the two canonicalization calls |
| A3 | Recovery read inside a loader's own exception, so a loader exception caused by `JsonLdDataLossException` was reported as data loss | P3 | No (main) | Fixed in 1a608d5: recovery stops at the exception the loader threw |
| A4 | `SkolemizationWouldChange()` drops the canonicalizer's typed failure from the chain | P3 | No (main) | Not folded in: needs a new public `JsonLdDataLossException(string, Exception)` constructor |
| A5 | bbs-2023 verification reports a canonicalization failure as `PROOF_VERIFICATION_ERROR` ("failed unexpectedly"), the RDFC suites as `PROOF_TRANSFORMATION_ERROR` | P3 | No (main) | Not folded in: a different class (problem-code mapping) |
| A6 | Test gaps: MR6 survives; loader cancellation was untested through creation | P3 | n/a | Creation rows added (RDFC `CreateProofAsync`, bbs-2023 base and derive); MR6 recorded above |

**Claim audit** (sentences this round adds or edits):

| Claim | File | Kind | Evidence | Verdict |
|---|---|---|---|---|
| The canonicalizer preserves a cancellation the loader throws itself | CHANGELOG, FR-2, `IRdfCanonicalizer`, `IDocumentLoader`, `RdfcDocumentCanonicalizer` docs | Behaviour, per entry point | `CallerCancellationPropagatesThroughJsonLdOperations` (both operations, same instance, loader frame); bbs-2023 verify direct and pipeline; `CreationAndDerivation_PropagateALoadersOwnCancellation`; `RdfcCreation_PropagatesALoadersOwnCancellation` | Holds |
| ... except one caused by a `TimeoutException`, as `HttpClient` reports its timeout | same | Behaviour + dependency mechanism | `ALoadersOwnFailure_...` ("HttpClient's timeout"), RDFC and bbs-2023 verify rows; `AnHttpClientTimeoutInACallersLoader_IsACanonicalizationFailure` uses a real `HttpClient` | Holds |
| Only the type of the loader's exception is read; any other exception is a canonicalization failure whatever its causes, so a cause of data loss is no longer data loss | CHANGELOG, FR-2, `IDocumentLoader` | Absolute + "no longer" | Four shapes × two operations, RDFC and bbs-2023 verify; main probe gave `DATA_LOSS_DETECTION_ERROR` for the data-loss shape | Holds |
| A loader's `RdfCanonicalizationException` surfaces as itself | `IDocumentLoader` | Behaviour | `ALoadersOwnCanonicalizationFailure_SurfacesAsItself` (MR7) | Test added |
| Legacy RDFC issuance and bbs-2023 base proof creation and derivation propagate a caller canonicalizer's out-of-contract exceptions | CHANGELOG, FR-2 | Behaviour, per entry point | `Issue35ReviewTests` (both legacy suites, direct and pipeline); `BothBaseProofOverloads_PropagateCallerCanonicalizerFaults`; `ACanonicalizerFaultOnTheSkolemizedDocument_KeepsItsContract` (three entry points); `DeriveProof_Distinguishes...` | Holds |
| bbs-2023 verification reports data loss only for the canonicalizer's `JsonLdDataLossException`, as the RDFC suites do | CHANGELOG, FR-2, code comment | Absolute + comparison | Scoped catch (3dc6389); `VerifyProof_ReportsDataLossOnlyFromTheCanonicalizationCalls`; RdfcCryptosuite and LegacyCryptosuiteBase read: both classify by `JsonLdDataLossException` from their canonicalization calls | Holds (narrowed by the code fix, not the text) |
| A caller's `ProofGenerationException` with a data-loss cause is now `PROOF_VERIFICATION_ERROR` | CHANGELOG | Behaviour + "now" | `VerifyProof_ReportsDataLossOnlyForTheCanonicalizersTypedFailure` (typed: false, both calls); fails on 33974c2 | Holds |
| dotNetRDF wraps what the loader throws | `JsonLdContextCache` comment | Dependency mechanism | Probe: `JsonLdProcessor.Expand` with a throwing loader gives `JsonLdProcessorException("Failed to load remote context ...")` > the loader's exception | Holds |

**Adversarial pass 2** (fresh agent on ae4e35d..aa87207, compared with main a7c91a6): no P1 or P2. Each item
was checked against the code or a test that I ran; B5's suite rows are the agent's report.

| # | Finding | Severity | Introduced? | Disposition |
|---|---|---|---|---|
| B1 | "Caused by a `TimeoutException`" was broader than the code, which reads only the cancellation's own `InnerException`; "reads only the type" contradicted that check | P3 | Yes (aa87207 text) | Wording names `InnerException`; boundary pinned by `ACancellationWrappingHttpClientsTimeout_Propagates` (MR9) |
| B2 | `IRdfCanonicalizer` called every other loader exception a failure to load, but a loader's own `JsonLdDataLossException` surfaces as itself | P3 | Yes (1a608d5 text) | Wording fixed; `ALoadersOwnCanonicalizationFailure_SurfacesAsItself` shows it |
| B3 | A loader that times out through its own cancellation token now makes verification throw (main returned a failed result) | P3 | Yes, by the owner's rule | Upgrade guidance in the CHANGELOG and on `IDocumentLoader.Load` |
| B4 | Untested branches: the loader's own `RdfCanonicalizationException` (M7), the canonicalizer's own failure above the loader (M9), the audit filters (M6) | P3 | n/a | 70383c5 (MR7); `AContextThatIsNotJson_KeepsItsOwnFailure` (MR8); MR6 recorded above |
| B5 | Nested-timeout boundary untested; no legacy, ecdsa-rdfc-2019 or `VerifyAsync` rows with a faulting loader; a false test comment | P3 | n/a | Boundary row added; comment fixed. Suite rows not added: the rule sits in the canonicalizer that every suite shares, and the agent reported those suites correct |
| B6 | A CHANGELOG line broke the wrap; the plan file was uncommitted | P3 | n/a | Rewrapped; plan committed with this record |

**Verification at cce3ff7** (local, macOS arm64):
- Release build with `--no-incremental /warnaserror`: 0 warnings, 0 errors.
- 5,060 tests passed, 0 failed, 0 skipped: ApiSurface 8, DI 11, COSE 129, JOSE 2,071, Core 789,
  Legacy 617, RDFC 1,435.
- ac-6 dependency hygiene, ac-7 API surface and ac-9 sample coverage exit 0; all 16 samples exit 0.
- Branch and tree whitespace checks are clean.
- ac-8 filters: Core `KeyStoreSigning` 4 passed; RDFC `Bbs2023KeyStoreTests` 147 passed, 0 skipped.
- ac-1: the pinned JavaScript stack verifies four disclosures and rejects tampering.
- Not run: the ac-12 AOT legs. No serialization, dependency or reflection was added, and the RDFC project
  builds with `IsAotCompatible` and warnings as errors. Also not run: the hosted ac-10 package install.

#### Not folded in (owner's call)

- **A4.** The "skolemization would change it" error loses its cause. The fix is to pass the caught
  exception through, which needs a public constructor on `JsonLdDataLossException` and a PublicAPI entry.
  This is a diagnostics change with no effect on behaviour; it fits a follow-up issue.
- **A5.** bbs-2023 and RDFC suite verification map the same canonicalization failure to different codes.
  Aligning bbs-2023 changes released result codes. Proposed home: a follow-up issue. Pass 2 reported a
  third mapping in the same class (not reproduced here): legacy RDFC verification reports a canonicalization
  fault as "The signature did not verify."
- **dotNetRDF in the inner chain.** A wrapped loader failure carries dotNetRDF's `JsonLdProcessorException`
  in its inner chain (seen on main in my probe), against the `RdfcDocumentCanonicalizer` remark that nothing
  of dotNetRDF crosses the boundary. Same on main; proposed home: the A5 follow-up or its own issue.
