# Plan — issue #76: Validate raw and Multikey public-key imports

Branch `fix/issue-76-public-key-import`. This stacks on PR #79 at
`e3c7af729aafa6bc1717b5da6e4b2eb92ffcc8ba`, with origin/main initially
at `c4e1ff6fbef1c72f1cb3bab505cc7bcb80584c24`. The owner approved the
milestone plan on 2026-12-04.

## Intent and evidence

The issue asks raw and Multikey imports to reject invalid keys using NetCrypto and to
report the factory's argument name. On the predecessor, raw checks only length and
Multikey delegates wire shape to
[NetCid 1.6.0](https://github.com/moisesja/net-cid/blob/v1.6.0/NetCid/Multikey.cs).
Its decoder already checks length and the SEC1 prefix. The NetCrypto 1.9.1
[`DefaultKeyGenerator.FromPublicKey`](https://github.com/moisesja/crypto-dotnet/blob/v1.9.1/src/NetCrypto/DefaultKeyGenerator.cs)
validates its own copy for length, EC curve membership, and compressed BLS point decoding,
subgroup membership, and identity rejection. Its public-key reference returns a defensive
copy. [NIST SP 800-56A Rev. 3 §5.6.2.3.3](https://doi.org/10.6028/NIST.SP.800-56Ar3)
requires checking that a candidate ECC public key is on its curve in step 3. The import
check runs before callers can use the resulting key in key agreement.

[`JwkConverter.ExtractPublicKey`](https://github.com/moisesja/crypto-dotnet/blob/v1.9.1/src/NetCrypto/JwkConverter.cs)
checks EC coordinates and BLS points. It already reports a `CryptographicException`
for an off-curve EC JWK and an `ArgumentException` for invalid compressed BLS bytes.

## Decisions

0. Target the 2.2.0 milestone (strike if wrong). Keep release versioning and publishing
   with the separate release procedure.
1. Use a shared private import through `DefaultKeyGenerator.FromPublicKey` for raw
   and Multikey. Precheck key length to bound copies and keep the raw method's error
   message. Retain the owned validated bytes from NetCrypto. Duplicating EC/BLS point
   checks would drift from the dependency, and an EC-only helper would omit BLS.
2. Keep the existing JWK import and its exception behavior. Assert the same relevant
   acceptance boundaries in tests. Only raw and Multikey need their argument errors
   mapped to the local factory parameter.
3. Use the W3C published BLS G2 Multikey and the existing W3C P-256 fixture as
   positive controls. Use small invalid-key inputs confined to the factory tests.

## Checklist

- [x] Confirm issue, current predecessor, normative requirement, and provider behavior.
- [x] Add raw, Multikey and JWK coverage. Run the focused tests on the unmodified source.
- [x] Enforce the import boundary and update XML docs, FR-8 and changelog.
- [x] Prove the focused tests and a positive-control check. Run full local gates.
- [x] Independently review the diff and audit documentation claims.
- [x] Open the stacked PR and hand off review monitoring.

## Review

- The focused suite on predecessor `e3c7af7` reported 4 failures and 21 passes. Both raw and
  Multikey accepted the off-curve EC point and the BLS identity. The wrong-length Multikey
  was already refused through NetCid, and the JWK and valid fixture controls already passed.
- With the fix the focused suite reports 25 passes. A separate scratch control that refused
  P-256 and BLS G2 unconditionally failed both positive fixture rows.
- Release solution build with warnings as errors: zero warnings and errors. Full test counts
  (all pass, none skipped): API surface 7, DI 11, Cose 129, Jose 2,071, Core 747, Legacy 603,
  and Rdfc 1,273, for 4,841 in total. The initial sandbox VSTest run could not bind its local
  socket. The focused and full results come from the successful socket-enabled runs.
- AC-6 and AC-7 passed. AC-9 covered 631 of 633 public members with the two pre-existing
  exclusions allowlisted. All 16 samples ran successfully.
- Pinned JavaScript BBS interop verified both .NET disclosures and rejected the modified
  sample. Four macOS arm64 AOT legs ran with 54 checks per emit, 29 byte-identical
  deterministic values, 34 checks per cross-verification, and a clean IL scan after the
  scanner self-test. The linker reported a local module-cache debug-information note.
- This issue changes neither package dependencies nor packaging. AC-10 runs on the final
  main-targeted PR.
- Independent static pass: no implementation finding. Clarified previously exportable
  invalid Multikeys, length-only Ed25519/X25519 intake, and backend initialization failures.
  A second pass confirmed those dispositions and the documented import contracts.

### Compatibility follow-up from PR #78 review 6199714591

Finding P2-4 in the upstream dependency PR identified a native BLS initialization
failure at JWK import. The new raw and Multikey import paths in PR #80 reached the
same validator. A copied macOS arm64 runtime on PR #80 head `1ee0e053` imported
an existing W3C G2 fixture through both factories when blst was present. Omission of
the copied blst library alone made both factories emit a `TypeInitializationException`
with a `DllNotFoundException` root. The committed isolated Multikey test reproduced
the leaked exception on the reviewed branch.

The shared raw and Multikey import maps BLS native load/linkage faults to
`ArgumentException` using the current factory parameter. An unloaded library, missing
entry point, or invalid native image qualifies, including when wrapped by type
initialization. The original exception and its underlying cause remain available.
The repair leaves the JWK-specific mapping in PR #78.

The same clean-room probe on the repair retained successful 96-byte imports with blst
and reported `ArgumentException` with `keyBytes` or `publicKeyMultibase` and
`DllNotFoundException` as the root without it. The focused suite passed 26 tests
and the full Release suite passed 4,842, with zero skips or build warnings. Dependency
hygiene, API surface, sample coverage, all 16 samples, and the JavaScript
interoperability check passed. The independent static pass confirmed the fault filter
and parameter mapping. The linked-library failure paths beyond a missing library
were verified by source inspection.
Native AOT also passed all four macOS arm64 legs, deterministic parity, cross-verification,
and the IL allowlist scan. CI and external review remain the remote merge gates.

### Review plan for PR #80 comment 7431664137

- [x] Collect all review channels. The carry-over comment reviewed `a7eef2e`; there
  are no additional reviews or inline comments in that round.
- [x] Merge #79 head `8bc09cb` by ordinary merge, taking the merged #78 JWK
  behavior and preserving its loader regression.
- [x] Prove missing or unsupported native loading and the duplicate-resolver control
  through isolated loader tests. Include good G1/G2 keys, ordinary invalid key controls
  and a successful Ed25519 import in the isolated context.
- [x] Snapshot the four JWK fields NetCrypto reads and share one narrow failure
  predicate across all factories. Describe platform support and the original cause.
- [x] Recheck the requested mutations, compatibility, full gates and independent
  review.
- [x] Publish the verified head and reply to the review comment.

On merged baseline `6fd2089`, the 39 focused tests reported four failures and 35
passes. Three availability rows reached the escaping initialization error: unsupported
platform through raw import and duplicate resolver initialization through JWK and raw
import. The fourth was the direct classifier control, whose shared classifier was
absent at baseline. All 39 passed with the repair. The isolated test covers all four
loader/linkage types through each import, the host's duplicate resolver through each
import, and a valid Ed25519 JWK in the failing loader context. G1 and G2 fixture keys
import successfully with the native validator, and the BLS identity and off-curve EC
fixture tests retain the existing JWK errors. The four-field snapshot creates one
object consumed by both NetCrypto extraction and classification.

| Scratch control | Result |
| --- | --- |
| Make the JWK catch unconditional | 3 failures, 36 passes. The off-curve EC exception and wrong-length and identity BLS JWK parameters were altered. |
| Drop the JWK BLS guard and accept only wrapped faults | 1 failure, 38 passes. The direct entry-point failure was missed. The BLS guard alone cannot be distinguished by ordinary non-BLS JWK inputs in the pinned converter because they never reach native BLS loading. |

The dedicated duplicate-resolver classification is tied to a direct `InvalidOperationException`
from the pinned `Nethermind.Crypto.Bls` initializer. The classifier also checks that
other initializer names and other underlying failures retain their original classification.
Independent static review checked those conditions, the snapshot, the package’s five
native RIDs, and the preserved exception contract. The NetCrypto 1.9.0 release link now
supports the BLS validation and BBS message-limit statements.

Warnings-as-errors build reports zero warnings and errors. The solution suite passed
4,857 tests with zero skips (API surface 8, DI 11, Cose 129, Jose 2,071, Core 761,
Legacy 603, Rdfc 1,274). Dependency, public API, coverage and all 16 samples passed.
The two cross-stack BBS disclosures verified and the modified disclosure was rejected.
Four local macOS arm64 AOT legs passed, including parity, cross-verification and the
IL scan. The linker emitted a local debug module-cache note. Package smoke remains
in main-targeted CI. The reviewer’s pre-existing raw BBS issuance observation belongs
to the separate `CreateBaseProofAsync` call path.


### Integrate #79 from main

GitHub retargeted [PR #80](https://github.com/moisesja/dataproofs-dotnet/pull/80) to
`main` after #79 merged. This branch integrates
`f7ce329d7d9c9e06e3945ccdaeb647e7865c52ad` by ordinary merge. Its second parent is
the reviewed #79 head `118439e186cbaf738948b743ff65c7abaa27c4a2`. The integrated
tree has the same BBS suite, budget tests, and sample guidance as that base. The
PR diff still contains only the public-key factory changes, their tests, documentation,
and issue notes.

Independent static review confirmed the BBS implementation, budget tests, and budget
documentation match the integrated base. The core factory implementation and tests
match the preceding PR head `fe505788`. The Release build reported zero warnings and
errors. All 4,866 solution tests and all 39 focused factory tests passed with zero skips.
Dependency hygiene, public API surface, sample coverage, all 16 samples, JavaScript
BBS interop, and all four local macOS arm64 Native AOT legs passed. The linker's local
debug module-cache note remained informational. Main-targeted CI runs package smoke.

### PR #80 review 6203749618 on c5a1804

The owner approved a distinct Core host-fault exception and coverage of all six
validated curves. The public type derives from `DataProofsException` and preserves
the native loader error as its cause. All three factories retain their input-error
contracts. The resolver pipeline keeps its fail-closed Data Integrity problem with
the host-fault type name in its diagnostic. Test a valid W3C disclosure with both
native libraries available and with only the BLS point validator blocked, alongside
an ordinary invalid-key control. Expand canonical-length EC and BLS fixture coverage
through raw and Multikey and check the intended point rejection. Keep the JWK public
fields snapshot and record the scope of its evidence. The separately pre-existing JOSE
converter is outside the reviewed Core import boundary.

- On `c5a1804`, the new resolver test verified the unmodified W3C disclosure with
  the normal resolver and got the ordinary `ArgumentException` diagnostic for a
  malformed Multikey. Only the isolated missing-blst leg failed its assertion.
  The BBS provider remained available and verification reported the same
  `ArgumentException` diagnostic as the invalid key. The new Core exception makes
  these diagnostics distinct. Isolated raw, Multikey, and JWK tests confirm the exact
  exception type and original cause for loader, linkage, platform, and duplicate-resolver failures.
- Both raw and Multikey reject the four canonical-length off-curve SEC1 fixtures and
  the identity, off-curve, and non-subgroup fixtures for each BLS group. The assertions
  check the factory parameter and underlying reason. The BLS test inputs come from the
  independently classified NetCrypto 1.9.1 vectors. EC fixtures use x values
  whose curve equations give quadratic nonresidues. The valid fixture and generated-key
  controls retain their canonical bytes through all supported encodings.

| Scratch control | Factory test result |
| --- | --- |
| Validate only P-256 and BLS G2 | 12 failed and 32 passed. Rejections were lost for P-384, P-521, secp256k1, and G1 through both encodings. |
| Omit all curve and subgroup checks | 20 failed and 24 passed. |
| Refuse all six validated key types | 29 failed and 15 passed, including the positive canonical-key controls. |

- The JWK snapshot has one captured object for extraction and classification.
  NetCrypto 1.9.1's four reads were checked at the pinned source. Valid EC, BLS,
  and Ed25519 round-trips exercise the captured fields. The same-input snapshot
  assertion is static and the loader tests exercise the behavior boundaries.
  The BLS-only scope stays explicit. Non-BLS imports do not call the BLS validator
  under the pinned dependency, so widening just that scope does not alter the
  ordinary fixtures. Malformed JWK input preserves the converter's exception type
  and name. The raw and Multikey factory exception documentation applies to their
  own input contract.
- The changelog explains import cost, validated key reuse, and separate native BLS
  and BBS dependencies. The sample uses the new exception at the verifier import
  boundary. Independent review checked the narrowed sample claim and the full
  defensive diff. The combined sample first generates issuer keys. The isolated
  verifier-only test exercises actual missing-validator handling.
- The reviewer identified the existing JOSE Multikey-to-JWK converter at FR-15.
  `Closes #76` covers the Core `PublicKeyMaterial` factories that issue names.
  The separately pre-existing raw BBS issuance path also remains outside this fix.
- Local Release build has zero warnings and errors. All 57 focused Core tests and
  the W3C resolver regression pass. All 4,885 solution tests pass with zero skips
  (8 API surface, 11 DI, 129 Cose, 2,071 Jose, 779 Core, 603 Legacy, 1,284 Rdfc).
  Dependency hygiene, API surface, sample coverage, all 16 samples, JavaScript
  interop, and all four macOS arm64 AOT legs passed. The linker emitted its local
  debug module-cache note. Package smoke remains in main-targeted CI.

### PR #80 reviews 6203850234 and 6203988934 on cd488ae

Both reviews confirm the two prior blockers are fixed. Preserve ordinary key-input
errors and the distinct Core host-fault contract. Classify a wrapped
`InvalidOperationException` inside the already-selected BLS path without reading the
initializer name, which differs under Native AOT. Use a separate JIT and Native AOT
smoke invocation with an existing valid G1 fixture so the real duplicate-resolver
control can run before the ordinary parity operation loads the binding.

Scope the class length remark to raw and Multikey and retain the converter's BLS
JWK validation. Keep the pre-existing Ed25519 and X25519 JWK acceptance. Replace the
unreachable lifecycle sample catch with an explicit coverage allowlist rationale.
Add raw and Multikey G1 native availability controls, preserve the documented
snapshot boundary, and document the exception's library-created design, separate
BBS capability and resolver diagnostic follow-on in #71. The JOSE converter and
raw BBS issuance remain separate source boundaries.

Addendum 6204092060 added a valid X25519 acceptance row, the G1 availability gap,
and a request to prove the resolver diagnostic without depending on the BBS library.
A Core fact over the real resolver pipeline carries an injected typed BLS loader
failure and checks its failure code and diagnostic. The genuine W3C BBS test retains
the live positive and selective-loader controls. The public API entry is in ordinal
order. The coverage tool's existing text matching is outside this change. The new
type's allowlist rationale points to the native and resolver regressions instead of a
sample text reference.

The reviewed head passes the new duplicate-resolver smoke command under JIT for all
three factories. Its osx-arm64 Native AOT run fails at the first factory with
`TypeInitializationException`. The nameless-wrapper Core control also fails on that
head, with the other 61 focused Core checks green.

The fixed standalone mode passed all three factory calls in each of separate
CoreCLR and macOS arm64 Native AOT processes. Both named and nameless initializer
chains classify the wrapped `InvalidOperationException`. A direct
`InvalidOperationException` or a wrapped input `ArgumentException` remains outside
the classifier. Root faults are retained through the original exception chain.
The ordinary four-leg AOT parity run and its IL warning gate also passed.

| Scratch control | Result |
| --- | --- |
| Drop G1 native-fault handling through raw and Multikey | 2 Core tests fail. |
| Refuse all X25519 imports | The positive three-factory X25519 test fails. |
| Drop the resolver diagnostic's type name | The non-skippable Core test fails. |

The JWK properties are plain accessors on the pinned dependency, and extraction
has no pre-read callback. The four captured fields share one owned object for
extraction and classification. Valid round-trips for all supported key groups
exercise those fields. A deterministic assertion for replacing that object with
the caller input would require a production seam or dependency-specific loader
timing. The snapshot identity is established by static review. Non-BLS inputs
do not enter the native BLS validator in this version. The narrow factory guards
keep that scope explicit, and direct unrelated exception controls preserve the
classifier boundary.

All 4,891 solution tests passed with zero skips, including 63 focused Core checks
and the W3C resolver integration. The warnings-as-errors Release build, dependency
and API gates, 16 samples, and pinned JavaScript interop passed. The coverage report
has 631 members covered by samples and 3 justified allowlist entries. Independent
static review confirmed the classifier, gates, tests, and both ordinary capability
boundaries. Local Native AOT verification ran on macOS arm64 and emitted the
known module-cache debug note. GitHub runs the new smoke mode on Linux in AC-12.
