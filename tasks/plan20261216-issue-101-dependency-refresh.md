# Plan — issue #101: dependencies on their newest stable releases, CVE-2026-128145 cleared, NetCrypto 2.0.0

Branch `fix/issue-101-dependency-refresh`, base `origin/main` at `785b5dd` (first evidence taken at `5791d69`;
`785b5dd` adds only three `tasks/` plan files). Milestone 2.2.0, first in the queue (#101 → #100 → #73 → #74).

## Owner's intent

- Issue #101 "Done when": `dotnet list package --vulnerable --include-transitive` reports nothing and restore passes
  the audit; tests, samples and the AOT smoke use the NetCrypto 2.0.0 key-store API; the CHANGELOG states the new
  floors and how to migrate from NetCrypto's removed key-store members; docs and XML comments naming `IKeyStore`
  are updated.
- Milestone plan (owner-approved 2026-12-16, `tasks/plan20261216-milestone-2.2.0.md`): the newest stable release of
  every package, NetCrypto 2.0.0 included; FluentAssertions stays 7.0.0 (license) and xunit stays on v2; TFM stays
  net10.0; "update netcid too". For this PR the review is the gate.

## Evidence (origin/main)

- `dotnet restore DataProofsDotnet.sln` (SDK 10.0.404): exit 1, 49 `NU1903` errors — 31 for
  `Microsoft.Bcl.Cryptography` 10.0.2, 18 for `System.Formats.Cbor` 10.0.15, all
  [GHSA-jhxf-6qff-p2jg](https://github.com/advisories/GHSA-jhxf-6qff-p2jg).
- `dotnet list package --vulnerable --include-transitive` (restore with warnings not as errors): 31 projects
  vulnerable (Bcl.Cryptography 10.0.2 in 31 closures, Cbor 10.0.15 in 18), 3 tool projects clean.
- The advisory (`gh api /advisories/GHSA-jhxf-6qff-p2jg`, CVE-2026-128145, high, published 2026-12-10, "Validating
  crafted JSON or CBOR input can consume excessive CPU") lists `System.Formats.Cbor`, `System.Text.Json` and
  `Microsoft.Bcl.Cryptography` `>= 10.0.0, <= 10.0.15` and `= 11.0.0`, and `Microsoft.NETCore.App.Runtime.<rid>`
  `<= 10.0.15` and `= 11.0.0`; patched 10.0.16 / 11.0.1.
- `System.Text.Json` is in no closure (`dotnet list package --include-transitive`): the library uses the shared
  framework's copy, so its half of the advisory is fixed by the runtime only.
- Runtime packs: `.NET` release metadata: 10.0.16 released 2026-12-08 with SDKs 10.0.405 and 10.0.116; 10.0.15 with
  SDKs 10.0.404 and 10.0.115. A local native-AOT publish of `tasks/aot-smoke` with SDK 10.0.404 used
  `Microsoft.NETCore.App.Runtime.osx-arm64` 10.0.15 and the binary reports `.NET 10.0.15`; NuGet audit raised no
  `NU19xx`. So the audit does not guard the runtime packs; only the SDK choice does. Hosted CI already used SDK
  10.0.405 (ac-12 log of 2026-12-09: `setup-dotnet` with `rollForward: latestFeature` installs the latest 10.0).
- Baseline tests on `5791d69` (SDK 10.0.404, `NuGetAudit=false`): 5,340 passed, 0 failed, 0 skipped
  (ApiSurface 8, DI 11, Cose 221, Jose 2,095, Core 806, Legacy 617, Rdfc 1,582).
- Newest stable versions, nuget.org flat container queried 2026-12-16: NetCrypto 2.0.0, NetCid 1.7.0,
  Microsoft.IdentityModel.Tokens 8.25.0, dotNetRdf.Core 3.5.2, AngleSharp 1.11.1, System.Formats.Cbor 11.0.1,
  Microsoft.Extensions.{Logging.Abstractions, DependencyInjection.Abstractions, DependencyInjection} 11.0.1,
  Microsoft.SourceLink.GitHub 11.0.101, Microsoft.CodeAnalysis.{PublicApiAnalyzers, BannedApiAnalyzers} 5.6.0,
  Microsoft.NET.Test.Sdk 18.13.0, xunit 2.9.3 (newest v2), xunit.runner.visualstudio 4.0.2, NSubstitute 6.2.0,
  coverlet.collector 10.1.1, jose-jwt 5.3.0, SdJwt.Net 1.0.10. FluentAssertions held at 7.0.0 (owner).
- NetCrypto 2.0.0 (CHANGELOG at OpaqAI/crypto-dotnet, `## [2.0.0] - 2026-12-15`) removes `IKeyStore`,
  `InMemoryKeyStore`, `KeyStoreSigner`, the alias-only members of `CapableInMemoryKeyStore`; makes
  `StoredKeyInfo.InstanceId` non-nullable; adds three `ICapableKeyStore` members. It depends on NetCid 1.6.0, so the
  direct 1.7.0 pin lifts it.
- A read-only research sub-agent mapped every NetCrypto 2.0.0 / NetCid 1.7.0 change to src call sites (summary in
  Decisions 6–8). NetCid 1.7.0's JCS changes do not reach us: every `JcsCanonicalizer.Canonicalize` call in src takes a
  `JsonElement`, and the `JsonNode` overloads are banned.

## Decisions

0. **Version: 2.2.0, a minor; `DataProofsVersion` is not touched (release prep does it).** Strike if wrong. No public
   member is removed or changed: the `PublicAPI.Unshipped.txt` diff only adds the compiler-synthesized record members
   that PublicApiAnalyzers 5.x tracks and 3.3.4 did not (Decision 3), and each exists in the released 2.1.0
   assemblies. The NetCrypto major reaches consumers who use NetCrypto's key stores directly (migration note); the
   owner chose 2.2.0 over 3.0.0 for that in the milestone plan (Decision 0 there).
1. **Every pin to the newest stable release** (list above). Each works on net10.0 / SDK 10: no exception was needed.
   xunit.runner.visualstudio 4.0.2 runs the xunit v2 tests (test counts equal baseline + the tests added here).
2. **AngleSharp floor-lift stays**, bumped to 1.11.1: dotNetRdf.Core 3.5.2's nuspec still asks for AngleSharp
   `>= 1.4.0` (< the 1.5.0 the lift exists for).
3. **PublicApiAnalyzers 5.6.0 lists record-synthesized members.** 103 RS0016 lines (Core 48, Jose 48, Rdfc 7:
   `<Clone>$`, `Equals(T?)`, `Equals(object?)`, `GetHashCode`, `ToString`, `==`/`!=`, positional `Deconstruct`,
   implicit parameterless constructors) are added to `PublicAPI.Unshipped.txt`, where all of this repo's API lives
   (`PublicAPI.Shipped.txt` holds only `#nullable enable`). Lines are inserted in place, no existing line moves.
   Proof that none is new API: a MetadataLoadContext checker over the DLLs in the nuget.org 2.1.0 nupkgs (sha256 in
   the Verification section) finds all 103 (Core 48/48, Jose 48/48, Rdfc 7/7); its negative control (wrong parameter
   type, wrong `Deconstruct` name, wrong arity, absent member) reports 4/4 missing. The checked set equals the diff's
   added lines exactly. Alternative that lost: hold PublicApiAnalyzers at 3.3.4 (against the owner's rule; 5.6.0 works).
4. **BannedApiAnalyzers 5.6.0: `//` comments.** The analyzer's documented comment syntax is `//`. `#` lines were
   never comments; 5.6.0 groups duplicate entries after dropping the first character, so the three bare `#` lines
   became duplicates of `''` (RS0031). All 44 comment lines now start with `//`; no entry line contains `//`.
5. **NetCrypto 2.0.0 migration of tests, samples and smoke apps** with NetCrypto's migration table: request-based
   `GenerateAsync`/`ImportAsync` (`TransferableKeyMaterial`), `CreateSignerAsync(alias, instanceId, algorithm)`,
   `info.InstanceId` without `!.Value`. `Core.Tests`' `RecordingKeyStore` becomes an `ICapableKeyStore` wrapper whose
   `CreateSignerAsync` returns a `KeyInstanceSigner` bound to the wrapper (so the AC-8 test still records the
   signer's `SignAsync`). The AC-8 and COSE key-store tests now also run the `-p1363` algorithm ids next to the
   `-der` ones. `tasks/smoke/{Core,Jose,Cose}` (ac-10) used `InMemoryKeyStore` too and are migrated; the ac-10 DI
   prerequisite moves to 11.0.1, "pinned to the abstractions' version" as its comment says.
6. **`PublicKeyMaterial.FromJsonWebKey` keeps its #94 contract.** NetCrypto 2.0.0 refuses a wrong-length
   Ed25519/X25519 `x` itself, naming `jwk`; `OkpJwkImportTests` (6 cases) failed on the bump. The fix catches that
   `ArgumentException` for OKP Ed25519/X25519 only and rethrows it naming `publicKeyJwk`. Alternatives that lost:
   wrapping every `ArgumentException` (changes the released BLS `ParamName "jwk"` that
   `FromJsonWebKey_RejectsWrongLengthOrIdentityBlsKey` pins); decoding `x` ourselves first (duplicates NetCrypto).
7. **Inherited behaviour changes are documented and pinned, not reverted.** Each has a test that fails on NetCrypto
   1.9.1 (Verification): EC JWK coordinates must be full width (RFC 7518 §6.2.1.2–3 "MUST be the full size of a
   coordinate for the curve"); signing through `KeyPairSigner` with an already-cancelled token throws
   `OperationCanceledException`; a secp256k1 key in SEC1 hybrid encoding no longer verifies through the raw-key
   APIs; `JwkConversion.ToPublicJwk` refuses wrong-length keys; `FromRaw` names `keyType` for a value outside the
   enum. Re-padding short coordinates to keep accepting them would be lenient beyond the RFC; this library's own JWK
   output already wrote full-width coordinates (checked on NetCrypto 1.9.1 for keys whose `x` or `y` starts with 0x00).
   BBS `DeriveProof`'s strictly-ascending rule does not reach us: `CreateDisclosureData` builds the indexes in one
   ascending loop; a new test derives with the pointers reversed plus a duplicate, and a mutant that reverses the
   indexes fails it with NetCrypto's `ArgumentException`.
8. **SDK pin: `global.json` 10.0.405, `rollForward: latestFeature`.** Alternatives: leave 10.0.100 (a 10.0.404 SDK
   builds, tests and AOT-publishes on the vulnerable 10.0.15 runtime with no warning, measured); pin 10.0.116
   (`latestFeature` would still accept 10.0.404); an MSBuild check of `BundledNETCoreAppPackageVersion` (precise across
   bands but new machinery). Cost: a 10.0.1xx-band SDK (10.0.116) is refused although it carries 10.0.16. CI is
   unaffected (setup-dotnet installs the latest 10.0 SDK). Negative control: SDK 10.0.404 now fails with "A
   compatible .NET SDK was not found. Requested SDK version: 10.0.405".
9. **Security floors as tests** (lesson 2026-12-04): `DependencySecurityTests` requires NetCrypto ≥ 2.0.0.0 and the
   loaded `System.Formats.Cbor` informational version ≥ 11.0.1; both fail on main's 1.9.1 / 10.0.15 (messages in
   Verification). `Microsoft.Bcl.Cryptography` is never loaded on net10.0 (NetCrypto's changelog), so the audit is its
   check: restore fails on main (49 × NU1903) and passes here.
10. **NetCid `JsonNode` bans stay**, with a corrected reason. The file said to lift them when NetCid removed the
   reflection (1.7.0 did). Since 1.7.0 a `JsonValue` wrapping a CLR object canonicalizes through its own
   `JsonTypeInfo`, so a `JsonNode`'s bytes can depend on how it was built; a `JsonElement`'s depend on its text only.
11. **Docs:** XML docs naming `IKeyStore` (8 places), README (links to OpaqAI, key-store wording, runtime/SDK
   guidance), samples/README, PRD §1.4/§2.2/FR-2/FR-14/AC-8/NFR-7 with dated notes, `tasks/smoke/README.md`,
   `Directory.Packages.props` comments, CHANGELOG (Security + Changed + migration note). `moisesja/crypto-dotnet`
   issue links return 404 signed out (checked `issues/2`), so the one in `docs/dependencies` moves to OpaqAI;
   release links redirect (200) and stay as written in released CHANGELOG sections.

## Out of scope / follow-ups (proposed to the parent)

- `Microsoft.Extensions.Logging.Abstractions` is pinned centrally but no project references it (resolved transitively
  at 8.0.0 through Microsoft.IdentityModel.Tokens). Remove the dead pin or reference it per FR-23. Cost: one line.
- `tasks/smoke/*/*.csproj` (the checked-in form) still name `NetCrypto 1.0.0-preview.1` and package version 0.1.0;
  CI does not read them. Cost: three lines.
- `PublicKeyMaterial.FromJsonWebKey` names `publicKeyJwk` for unreadable Ed25519/X25519 keys but `jwk` for
  invalid BLS keys (pinned since #76) and, now, for an unsupported `kty`/`crv`. Unifying on `publicKeyJwk`
  would change a released `ParamName`. Cost: a few lines and two test edits; owner's call.

## Checklist

- [x] Evidence on main; advisory, release metadata, nuget versions, NetCrypto/NetCid changelogs
- [x] Bump every pin; analyzer, SourceLink, test-runner spikes
- [x] PublicAPI record lines + 2.1.0 reflection proof; BannedSymbols comment syntax
- [x] Migrate tests, samples, smoke apps, aot-smoke to NetCrypto 2.0.0
- [x] FromJsonWebKey OKP ParamName contract (#94)
- [x] Behaviour tests, revert proof on 1.9.1 / 10.0.15, BBS ordering mutant
- [x] global.json 10.0.405 with negative control
- [x] Docs, PRD, README, CHANGELOG (6d19629)
- [x] dataproofs-verify on SDK 10.0.405 (incl. ac-1 JS interop, ac-8, ac-10, ac-12)
- [x] claim-audit (table below); FromJsonWebKey exception shapes pinned and documented
- [x] adversarial-review (two passes, each finding reproduced on head and on NetCrypto 1.9.1)
- [x] PR #102 opened, hosted CI green (run 50061908644 on `989c26a`, 12/12)
- [x] Review round 1 (review 6392216063) answered

## Verification

All on SDK 10.0.405 / runtime 10.0.16 (installed in the scratchpad; the machine's SDK is 10.0.404), at the
branch head unless stated.

- Build `/warnaserror` (also `--no-incremental`): 0 warnings, 0 errors.
- Tests at the final head `f287bc6`: 5,391 passed, 0 failed, 0 skipped (ApiSurface 9, DI 11, Cose 224,
  Jose 2,122, Core 825, Legacy 617, Rdfc 1,583); baseline 5,340 + 51 added. The full gate (build, tests, ac-6,
  ac-7, ac-9 and all 16 samples, ac-8 both filters, ac-1 JS interop, whitespace) passed at `6d19629`, `0dfbb3d`
  and `f287bc6`; ac-10 and ac-12 at `6d19629` and `0dfbb3d` (the delta to `f287bc6` is XML docs, docs and
  tests).
- ac-6 dependency-hygiene CLEAN; ac-7 api-surface-scan CLEAN (902 declaration lines); ac-9 samples-coverage OK
  (653 members, 650 covered, 3 allowlisted) and all 16 samples exit 0; ac-8: Core `KeyStoreSigning` 6/6,
  Rdfc `Bbs2023KeyStoreTests` 147 passed, 0 skipped; ac-1: 4 .NET BBS disclosures verify in the pinned
  JavaScript stack; whitespace check clean.
- ac-10 (local mirror, unique version `0.0.0-smoke.101.*`, own package cache): six packages packed, all five
  smoke apps print OK with warnings as errors. Nuspec floors: Core NetCrypto 2.0.0, NetCid 1.7.0,
  IdentityModel 8.25.0; Cose and Rdfc System.Formats.Cbor 11.0.1; Rdfc dotNetRdf.Core 3.5.2, AngleSharp
  1.11.1; Legacy NetCrypto 2.0.0, NetCid 1.7.0; DI DI.Abstractions 11.0.1. SourceLink 11.0.101 stamps the
  repository commit.
- ac-12 (local mirror, osx-arm64): every step passes; all four legs and the native binary report
  `.NET 10.0.16`; IL warnings are the canary and the 10 known Newtonsoft.Json ones. The same run on SDK
  10.0.404 before the pin passed too, but every leg reported `.NET 10.0.15` and no NU19xx was raised.
- Audit: `dotnet list package --vulnerable --include-transitive`: before (main) 31 of 34 projects
  vulnerable (Bcl.Cryptography 10.0.2 ×31, Cbor 10.0.15 ×18); after, 34 of 34 report none. Restore: before
  exit 1 with 49 × NU1903; after exit 0.
- Resolved NetCid: 1.7.0 in all 31 closures that contain it (every src, test, sample and the aot-smoke and
  samples-coverage tools); NetCrypto 2.0.0 and Bcl.Cryptography 10.0.16 in the same 31; Cbor 11.0.1 wherever
  it appears. No closure contains System.Text.Json.
- Record-line proof (Decision 3): `scratchpad/i101/v210/checker` over the nuget.org 2.1.0 DLLs, nupkg sha256
  core `ea6a3fff…ddbc`, jose `b59786fc…3272`, rdfc `a066b3e9…7a747`: 48/48, 48/48, 7/7 found; negative
  control 4/4 missing.
- Analyzer negative controls (5.6.0): a new public type → RS0016; a removed record line → RS0016; a
  `SHA256.HashData` call → RS0030 (T: entry); a `JcsCanonicalizer.Canonicalize(JsonNode)` call → RS0030
  (M: entry); `CryptographicOperations.FixedTimeEquals` stays allowed.
- Revert proof on main's NetCrypto 1.9.1 / Cbor 10.0.15 (archive of 785b5dd + the new test files,
  `NuGetAudit=false`): every behaviour test fails for its stated reason (e.g. "Expected result.Verified to be
  False, but found True" for the hybrid key; "Loaded 1.9.1.0" / "Loaded 10.0.15+…" for the floors); the
  positive controls and the overlong-coordinate test pass on both.
- Mutants: reversing the BBS revealed indexes fails `Derive_PassesAscendingIndexes_WhateverThePointerOrder`
  with NetCrypto's "Revealed indices must be strictly ascending"; disabling the OKP rewrap in
  `PublicKeyMaterial.FromJsonWebKey` fails 11 tests (5 new, 6 in `OkpJwkImportTests`).
- 2.1.0 workaround (CHANGELOG): a clean project with the published Cose and Rdfc 2.1.0 plus
  `System.Formats.Cbor` 10.0.16 and `Microsoft.Bcl.Cryptography` 10.0.16 (and again with NetCrypto 1.9.1):
  restore clean, no vulnerable package, COSE_Sign1 and bbs-2023 round trips succeed, Cbor 10.0.16 loaded.
  Without the Bcl override: NU1903. With the Cbor 10.0.16 override on the packed 2.2.0 candidate: NU1605;
  without it: restore passes.
- Separable commits: `1b0c706` alone builds (0 warnings, archive copy with SourceLink and SCM queries off)
  and passes 5,343 tests, 0 failed, 0 skipped.
- Only `PublicKeyMaterial.cs` changes code under `src/` (12 lines); the other nine src files change only
  `///` XML doc lines.

## Claim audit

| Claim | Where | Kind | Evidence | Verdict |
|---|---|---|---|---|
| Floors per package | CHANGELOG Changed | behaviour | packed nuspecs | holds |
| Every 11.0.1 package ships net10.0 | CHANGELOG, props | absolute | lib folders of Cbor, DI, DI.Abstractions, Logging.Abstractions | holds |
| NU1605 for a lower direct reference | CHANGELOG ×2 | behaviour | restore of the packed candidate with Cbor 10.0.16 | narrowed to the tested package |
| Public API does not change; 103 lines exist in 2.1.0 | CHANGELOG, plan | absolute | reflection checker + negative control; diff has 0 removed lines | holds |
| Migration: what stops compiling | CHANGELOG | behaviour | our own tests/samples/smoke failed exactly so | narrowed (InstanceId wording) |
| -der/-p1363 both accepted | CHANGELOG | absolute | KeyStoreSigning, COSE, JWS tests | narrowed to ecdsa-jcs-2019, JWS, COSE_Sign1 |
| EC width refusal; Jose converts JWKs only via ExtractPublicKey | CHANGELOG, XML docs | behaviour + structural | tests at FromJsonWebKey, ExtractPublicKey, ToMultikey, JWS; grep of Jose (thumbprint and SD-JWT issuance read members without converting) | narrowed ("converts to key bytes") |
| Own JWK output full width | CHANGELOG | scope | NetCrypto 1.9.1 probe on two leading-zero keys + NetCrypto changelog | narrowed to 1.9.1 and the checked keys |
| Cancellation, hybrid key, ToPublicJwk, FromRaw, unsupported curve, OKP rewrap | CHANGELOG | behaviour | one test each, failing on 1.9.1 | holds |
| BBS ascending indexes | CHANGELOG | behaviour | reverse+duplicate test + mutant | holds |
| e = 0 inherited | CHANGELOG | dependency mechanism | NetCrypto #52 entry; Bbs2023Cryptosuite calls `_bbs.Verify` before derive and in base verification | holds, attributed |
| Runtime/SDK guidance | README, CHANGELOG | config | advisory listing; release metadata; ac-12 on 10.0.404 vs 10.0.405 | "by default" added |
| No package provides System.Text.Json | README, CHANGELOG | absolute | `dotnet list package --include-transitive` | holds |
| 2.1.0 workaround | CHANGELOG | workaround | run, with negative controls | holds |
| SDK 10.0.404 refused | plan, CHANGELOG | config | "A compatible .NET SDK was not found" | holds |
| KeyPairSigner returns DER for NIST | XML docs | dependency behaviour | probe: P-256 72 bytes, P-384 102 bytes, both start 0x30 | holds |
| Key-store signer sufficient for every JWS | JwsSigner XML doc | absolute | EdDSA, ES256 (der/p1363), ES384 (der/p1363), ES256K store-signed JWS tests | holds |
| Old crypto-dotnet issue URL 404 signed out | docs/dependencies | platform | curl: issues/2 → 404; repo and release URLs → 200 via redirect | holds |
| NetCid JsonNode ban reason | BannedSymbols, PRD NFR-7 | dependency behaviour | NetCid 1.7.0 changelog; src calls take JsonElement (RS0030 otherwise) | holds |
| Logging.Abstractions unreferenced | props | structural | git grep: only Directory.Packages.props | holds |
| Width refusal per Jose path (JWT, VC-JOSE, SD-JWT issuer/cnf, four JWE builders, `epk`, 1PU sender) | CHANGELOG, JweBuilder XML docs | behaviour | one test per path, each failing on 1.9.1 | added after the adversarial passes |
| `y` with an extra zero byte accepted by 1.9.1 | CHANGELOG, test summary | behaviour | `AYWithAnExtraLeadingZeroByte_IsRefused` fails on 1.9.1; the `x` case passes on both | added |
| `ToPublicJwk` change limited to Ed25519/X25519/BLS | CHANGELOG | scope | theory incl. BLS G1 47 / G2 95, fails on 1.9.1; EC wrong lengths refused by both (pass-1 probe, reported) | narrowed |
| PRD AC-8 dated correction | PRD | process | test and sample code read; grep: no JWE through a key store | holds |
| SDK bands | README, CHANGELOG | config | releases.json: 10.0.16 ↔ 10.0.405, 10.0.116 | narrowed per band |

## Adversarial review

### Pass 1 (independent sub-agent, 785b5dd..6d19629)

The first run stopped at a usage limit and was resumed to completion. It found no P1 or P2: restore clean, strict
ApiCompat base↔head identical in all six packages, the 103 record lines present in 2.1.0, every ban (46 probes)
still fires, JCS/RDFC output and 6,000 mutated COSE/CWT messages byte-identical between base and head, AOT clean,
clean-room installs of all six packages (an ASP.NET Core app included), the 2.1.0 workaround clears NU1903. It
reported (not re-run by me): cancellation also reaches all six suites' `CreateProofAsync`, `Cwt.SignAsync` and
`VcCose.EnvelopeCredentialAsync`; the hybrid secp256k1 change also reaches `Cwt.Verify` and `VcCose.Verify`; store
signers for every algorithm work through ecdsa-rdfc-2019, legacy, CWT, VC-COSE, VC-JOSE and SD-JWT; the instrument
mutants (extra `ListKeysAsync`, alias-only `GetInfoAsync`) are caught. Each finding below was reproduced by me on
head and on main's NetCrypto 1.9.1 (the base copy with the new tests) before acting.

| # | Finding | Severity | Introduced? | Disposition |
|---|---|---|---|---|
| 1 | The EC width refusal also reaches JWT, VC-JOSE, SD-JWT issuer and `cnf` keys, JWE recipients (`JweBuilder` throws an undocumented `ArgumentException`) and ECDH-1PU sender keys; the CHANGELOG named only four paths | P3 | by the dependency | Fixed in 0dfbb3d: a test per path (each fails on 1.9.1, passes on 2.0.0), the CHANGELOG lists each result, `JweBuilder` documents the exception |
| 2 | NetCrypto 1.9.1 accepted a `y` with an extra leading zero byte; the padded test padded `x`, which 1.9.1 refused too | P3 | by the dependency | Fixed in 0dfbb3d: `AYWithAnExtraLeadingZeroByte_IsRefused` (fails on 1.9.1), `x` kept as a control, CHANGELOG and class summary corrected |
| 3 | Migration note: `GetInfoAsync(alias, default)` silently rebinds; "stops compiling" overstated | P3 | no | Fixed in b871f03 (wording) and 0dfbb3d (rebinding sentence) |
| 4 | `Samples.Jwe` still named `IKeyStore` | P3 | no (missed in the sweep) | Fixed in 0dfbb3d |
| 5 | PRD AC-8 *Procedure* claims more than the tests do | P3 | pre-existing, paragraph edited here | Dated correction in place (0dfbb3d) |
| 6 | `ToPublicJwk` entry too general: EC wrong lengths were already refused; BLS wrong lengths are new | P3 | by the dependency | Fixed in 0dfbb3d: BLS G1/G2 cases (fail on 1.9.1), CHANGELOG narrowed |
| 7 | "SDK 10.0.405, 10.0.116 or later" reads as including 10.0.404 | P3 | yes | Fixed in 0dfbb3d: per-band wording in README and CHANGELOG |
| 8 | `FromJsonWebKey` `ParamName` changes undocumented | P3 | yes (rewrap) + dependency | Fixed in b871f03: documented and pinned by tests that fail on 1.9.1; unifying on `publicKeyJwk` is an owner decision |

Also reported, pre-existing and harmless: the `SHA3_256.Shake128` ban line names a type that does not exist.

### Pass 2 (independent sub-agent, 6d19629..0dfbb3d)

Also stopped once at a usage limit and was resumed to completion. No P1/P2. It compared 53 `FromJsonWebKey` input
classes head↔base and fuzzed 1.2M JWK inputs: only the documented exception types escape, no caller text reaches
a message, BLS behaviour (native library removed included) is unchanged. Six mutants of the rewrap catch were all
killed (catch removed 11 failures, catch-all 3, Ed25519-only 5, BLS also rewrapped 2, inner dropped 5, NetCrypto
message passed through 5). Full suite 5,387 passed at `0dfbb3d`; all 16 samples exit 0. Findings, each reproduced
by me on head and on NetCrypto 1.9.1:

| # | Finding | Severity | Introduced? | Disposition |
|---|---|---|---|---|
| 1 | A JWE whose `epk` has a trimmed coordinate: refused as malformed on head, decrypted on 1.9.1; not named or tested | P3 | by the dependency | Fixed: `AJwe_WhoseEpkIsTrimmed_IsRefusedAsMalformed` assembles the JWE by hand with the fixture key as `epk` (fails on 1.9.1: no exception); CHANGELOG names it |
| 2 | `JweBuilder` exception docs incomplete; the compact and both 1PU builders also refuse a trimmed recipient | P3 | by the dependency | Fixed: docs on all four ECDH builders ("for example" lists), the builder test is a theory over all four (4/4 fail on 1.9.1) |
| 3 | "Each of the seven changes has a test that fails on 1.9.1" — the seventh is our rewrap; test-class summaries overstated | P3 | yes | Fixed: CHANGELOG says six plus our response; Core, Jose and `EcJwkCoordinateWidthTests` summaries corrected |
| 4 | PRD correction: the KB-JWT is signed by a second store key | P3 | yes | Fixed |
| 5 | `ParamName` differs across `FromJsonWebKey` refusals | P3 | mostly pre-existing | Owner decision (below) |

No pass 3: the pass-2 fixes are wording plus two tests, each failing on NetCrypto 1.9.1 without the dependency fix.

## Owner decisions open

1. `FromJsonWebKey` `ParamName`: `publicKeyJwk` for Ed25519/X25519 faults, `jwk` for BLS (released, pinned) and
   now for unsupported `kty`/`crv` and EC width. Recommendation: leave as is in this PR; if wanted, a separate
   small change to name `publicKeyJwk` throughout (changes a released `ParamName` for BLS).
2. NetCid `JsonNode` bans: kept with a corrected reason. Recommendation: keep. Lifting costs nothing today
   (no caller) but allows a canonicalization input whose bytes depend on how a node was built.
3. SDK pin 10.0.405 refuses 10.0.116 (1xx band, patched). Recommendation: keep; the 1xx band is not used here.
4. Remove the unreferenced `Microsoft.Extensions.Logging.Abstractions` pin. Recommendation: yes, in a follow-up.

## Review

PR: https://github.com/moisesja/dataproofs-dotnet/pull/102

### PR #102 review, round 1 (review 6392216063 on 989c26a, 2026-12-17T13:30:42Z)

One thorough review, no other review or comment. Every finding is a guidance or test gap about behaviour
NetCrypto 2.0.0 already has at `989c26a`. So the new tests pass on `989c26a`'s code; the ones that compile on
NetCrypto 1.9.1 fail there.

| Finding | Reproduction (mine) | Fix |
|---|---|---|
| P2: store signers bound their input (`KeyStoreCapability.MaxInputBytes`), which the migration note omits | Head: `CapableInMemoryKeyStore` advertises 1,048,576 for all ten Sign capabilities; JWS with a 786,432-byte payload → `ArgumentException(data)` at 1,048,617 bytes, COSE with 1,048,576 → at 1,048,598; 1 KiB fine. Base (1.9.1 `KeyStoreSigner`): all nine originally listed APIs signed over-bound inputs | Migration note: how to read the bound, CapableInMemoryKeyStore's value as one example, what counts (JWS encoded input; COSE Sig_structure incl. external AAD), all 12 JOSE/COSE signing APIs; `JwsSigner`, `CoseSign1`, pipeline XML docs; PRD FR-2. Boundary pairs computed from the advertised bound for all 12 APIs plus external AAD. Data Integrity: Core JCS and Rdfc RDFC suites sign exactly 64/96 bytes (bound n signs a longer document, n − 1 refuses); the legacy RDFC variant 64. The KeyStoreSigning sample reads the bound and shows a refusal |
| P3: `ToPrivateJwk` refuses short halves | Head: Ed25519 private 31 → `ArgumentException(privateKey)`, public 31 → `(publicKey)`; base emitted 31-byte `d`/`x` | 24-row theory (8 key types × intact/private-short/public-short); on 1.9.1 the 8 private-short rows and the Ed25519/X25519/BLS public-short rows fail, as the CHANGELOG says; XML doc |
| P3: retry wording in three samples | Head: same id + request → `Replayed=True`, same instance; new id, same alias → `InvalidOperationException` | Comments: one id per mutation, reused only to retry it; `GetMutationOutcomeAsync` for an import with `OutcomeUnknown`; ids bound to named variables; same sentence in the migration note |
| `samples/README` KB-JWT wording; undisposed key pairs | read | fixed; `using var` at the six call sites |

The fixes were made by a fix sub-agent, then reviewed by me. An adversarial pass over that repair (`1a1bf66`)
found one P2 and four P3, which I checked and which were fixed before the push:
- P2: the legacy suites' default JCS variant signs the canonical document, not a hash pair (I confirmed this in
  `LegacyCryptosuiteBase`), so a store's bound limits its documents. Legacy tests now show a 4,096-byte bound
  refusing at 4,097 through `AddProofAsync` and `CreateProofAsync`. With CapableInMemoryKeyStore, NetCid's
  1 MiB JCS limit refuses first. The CHANGELOG, sample, pipeline doc and PRD FR-2 say so.
- P3: three APIs were missing from the list (`KeyBindingJwt.IssueAsync`, `SdJwtVcIssuer.IssueAsync`,
  `IssueWithTypeMetadataAsync`); 1.9.1 signed them over the bound.
- P3: external AAD counts against the bound.
- P3: the Core test only pinned "at most 64/96".
- P3: the samples did not keep their ids or show a refusal.

Not folded in (owner's call): NetCid ≥ 1.6.0 refuses to JCS-canonicalize more than 1,048,576 bytes
(`JcsFormatException`, reported by the JCS suites as `ProofGenerationException`). This is pre-existing and is
not documented in this repo. Proposed home: a docs follow-up.
