# Releasing

Releases are tag-driven and gated.

**The first release ships as a preview**, not `v1.0.0`. Tag it with a hyphenated prerelease
SemVer — e.g. `v0.1.0-preview.1` — which NuGet treats as a prerelease (consumers must opt in with
`--prerelease`). Cut a stable `v1.0.0` only once the line is ready (and the bbs-2023 conformant
binding has landed — see `docs/dependencies/netcrypto-bbs-header.md`).

1. Ensure `main` is green: all `ac-1` … `ac-12` jobs in `ci.yml` pass.
2. Update `CHANGELOG.md`: move `[Unreleased]` content under a new `## [x.y.z] - YYYY-MM-DD`
   (for the first release, `## [0.1.0-preview.1] - YYYY-MM-DD`).
3. Tag: `git tag v0.1.0-preview.1 && git push origin v0.1.0-preview.1` (or the next preview/stable).
4. The tag push queues `publish.yml`, which **stops immediately in the `nuget-release`
   environment awaiting approval**. The gate is on the whole job, so nothing runs before it —
   no checkout, no build, no OIDC login, no push. See [Approval gate](#approval-gate) below.
5. Approve it (or reject it) in the run page's *Review deployments* prompt. Only after approval
   does the job run: build → test → AC gates → **`ac-11` package-identity gate** (all five
   `DataProofsDotnet.*` IDs claimable-or-owned on nuget.org, ID prefix reserved, `PackageId`s
   exact) → pack → push to NuGet.org.

## Approval gate

The `nuget-release` environment carries a **required-reviewer** protection rule. Verified
configuration (2026-08-04, issue
[#20](https://github.com/moisesja/dataproofs-dotnet/issues/20)):

| Setting | Value | Why |
| --- | --- | --- |
| Required reviewer | `moisesja` (repo owner) | The only person who may release. |
| `can_admins_bypass` | `false` | Admins — including the owner — cannot push a deployment through without the review step. |
| `prevent_self_review` | `false` | Single-maintainer project: the person who pushes the tag must be able to approve it, or no release could ever ship. This is a known weakness of a one-person reviewer pool, not an oversight — it makes the gate a deliberate second action, not an independent second pair of eyes. |
| Deployment branch/tag policy | none | Any `v*` tag may reach the gate; the reviewer, not a ref filter, is the control. |

**Who approves, and when.** The repo owner approves, and only after confirming on the tagged
commit that: `main`'s `ac-1`…`ac-12` jobs are green, `CHANGELOG.md` has the matching version
section, and the tag's SemVer matches the [versioning policy](#versioning-policy) below. Reject
the deployment if any of those fail — a rejected deployment runs nothing and publishes nothing.

Re-verify the rule after any repository-settings change:

```
gh api repos/moisesja/dataproofs-dotnet/environments/nuget-release \
  --jq '{can_admins_bypass, rules: [.protection_rules[] | {type, prevent_self_review, reviewers: [.reviewers[]?.reviewer.login]}]}'
```

An empty `protection_rules` array means the gate is gone and every `v*` tag publishes
automatically — which is exactly the state that let v1.2.0 ship unreviewed (issue #20).

Publishing uses **NuGet Trusted Publishing (OIDC)** — no long-lived API key is stored. The
publish job requests a GitHub OIDC token (`id-token: write`), `NuGet/login@v1` exchanges it for a
short-lived (~1-hour) key against the nuget.org Trusted Publishing policy, and the push uses that
temporary key.

One-time owner actions (cannot be automated):

- Reserve the `DataProofsDotnet` ID prefix on nuget.org (AC-11 fails closed until done).
- ~~Optional: make the `ci.yml` jobs required status checks on `main`.~~ Done 2026-10-27: ruleset
  `main: required CI` (id 25966034) requires the 12 PR-time jobs, pinned to GitHub Actions, with a
  bypass for the repository admin role. Re-verify after any settings change with
  `gh api repos/moisesja/dataproofs-dotnet/rules/branches/main --jq '.[] | {type, checks: (.parameters.required_status_checks | length)}'`.
  An empty array means the gate is gone. A job renamed in `ci.yml` must be renamed in the ruleset too, or
  every merge stays blocked.
- ~~Create the `nuget-release` environment with required reviewers (no secret needed).~~ Done
  2026-08-04 — see [Approval gate](#approval-gate). The environment existed from 2026-06-13 but
  carried **no** protection rules until then.
- Create a **Trusted Publishing policy** on nuget.org (account → Trusted Publishing) for
  owner `moisesja`, repository `moisesja/dataproofs-dotnet`, workflow `publish.yml`, environment
  `nuget-release`.

The package version is derived from the tag (`v0.1.0-preview.1` → `0.1.0-preview.1`; `v1.0.0` →
`1.0.0`), overriding the dev-default `DataProofsVersion` in `Directory.Build.props` via
`-p:DataProofsVersion=`. The dev default is the version the latest release PR set, with the
CHANGELOG section: the version being prepared until its tag ships, and the last published version
after. It is not a prerelease, so a local pack carries a release's own version. CI's `ac-10`
clean-room install does not use it: it packs at a run-unique `0.0.0-smoke` version, so a smoke pack
can never be confused with, or replaced by, a published package (issue #50).

## Versioning policy

SemVer applies to the **public .NET API surface** — the contract `ac-7` pins, which is the
*source-level* surface recorded in each package's `PublicAPI.*.txt`.

**Binary compatibility is explicitly out of scope.** Assembly-level (CLR token) compatibility is
not a release constraint for this project: consumers are expected to recompile against a new
version rather than drop a new assembly beside an old build. This matters because some
source-compatible changes are binary-breaking — adding an optional parameter to an existing method
or constructor replaces its method token, so an already-compiled dependent throws
`MissingMethodException` until it is rebuilt. Such a change is **not** a "breaking change to the
public .NET API" for the major-bump rule below, because no source has to change. Any release
containing one MUST say so in the CHANGELOG as an explicit migration step, naming the affected
member and the required rebuild (worked example: 1.3.0's `JwsSigner` constructor).

On top of the API surface, this library emits standardized wire formats (JWS, JWE, COSE_Sign1,
SD-JWT), so changes to *emitted bytes* need their own rule:

- **Major** — a breaking change to the public .NET API, or a change to emitted output that was
  **already spec-conformant** (a conformant consumer could legitimately have depended on it).
- **Minor** — a correction that brings emitted output **into** conformance with the governing RFC,
  where the previous output was invalid, even though the bytes observably change. A conformant peer
  could not have relied on the old bytes: strict verifiers were rejecting them. The bump is minor
  rather than patch precisely to signal "the wire changed, read the CHANGELOG."
- **Patch** — bug fixes with no change to emitted output for inputs that previously succeeded
  (including hardening that turns an untyped fault into a documented exception).

The three rules above govern what this library **emits**. Changes to what it **accepts** — the
parsers' input contract — follow a parallel rule:

- **Accept-set narrowing** ships as **patch** when every newly-rejected input was invalid under the
  governing RFC, so no conformant peer could have produced it and strict implementations were
  already rejecting it. It ships as **minor or major** when it rejects input that was spec-valid,
  because a conformant peer could legitimately still be sending it.

The asymmetry with the emitted-output rules is deliberate. Emitting different bytes changes what
*every* consumer sees, so a conformance correction there earns a minor. Refusing bytes that were
never valid changes behavior only for peers that were already broken against the wider ecosystem —
so it does not, by itself, earn more than a patch. Any release that narrows the accept-set MUST
still name the concrete upgrade-window consequence in the CHANGELOG, including whether this
library's own earlier output is among what is now rejected.

Any minor release carrying a wire-format correction MUST describe the observable delta in the
CHANGELOG and state what a consumer has to do about it.

**Experimental features (issues #73 and #74).** A public member marked
`System.Diagnostics.CodeAnalysis.ExperimentalAttribute` is outside the API rules above, and so is the wire profile it
produces or accepts, including where a non-experimental member accepts it: such a member, and that profile, can change
or go away in a minor release. The CHANGELOG names every such change and what a consumer has to do. Today this covers
diagnostic `DPD0001`, the `bbs-2023` optional features:

- anonymous holder binding (issue #73): the `Bbs2023Cryptosuite` holder-binding members and the holder-binding proof
  values (headers `0xd95d04` and `0xd95d05`) that they emit and that `VerifyProof`,
  `VerifyProofWithPresentationHeader` and the pipeline accept, over Blind BBS draft-05;
- pseudonyms, with and without holder binding (issue #74): the `Bbs2023Cryptosuite` pseudonym members and the pseudonym
  proof values (headers `0xd95d06` to `0xd95d09`, in the layouts of the W3C Candidate Recommendation Draft of
  10 September 2026) that they emit and that `VerifyProof`, `VerifyProofWithPresentationHeader`,
  `VerifyProofWithPseudonymContext` and the pipeline accept, over BBS per-verifier linkability draft-05.

Each profile follows a W3C optional feature that the specification marks at risk, over an IRTF draft that drafts -06
and -07 already replaced; moving to a later draft, or to the layout the W3C vectors use if the specification changes to
it, changes the emitted bytes and refuses today's proofs, which these rules would otherwise make a major. The type and
members these features added outside the experimental API (`ProofVerificationResult.HolderBindingProven`,
`ProofVerificationOptions.RequireHolderBinding`, `Bbs2023Feature` and its four values, `Bbs2023ProofMetadata.Feature`,
`ProofVerificationResult.Pseudonym` and `PseudonymContext`, `ProofVerificationOptions.ExpectedPseudonymContext` and the
three reason constants) follow the ordinary rules.

**Worked example — 1.2.0 (issue #17).** `JwsBuilder` stopped emitting the unprotected
`"header": {"kid": …}` object, because carrying the same `kid` there *and* in the protected header
violates RFC 7515 §7.2 disjointness and made every signed envelope unverifiable to nimbus-jose-jwt.
The public API did not change, and the removed member was part of an invalid envelope, so this
shipped as **minor**, not major — while the CHANGELOG spelled out that verifiers reading only the
unprotected `kid` must fall back to the protected header (tracked downstream in
`moisesja/didcomm-dotnet#70`).

**Worked example — 1.2.1 (issue #19).** `JwsParser` started rejecting JWS whose protected and
unprotected header parameter-name sets overlap, per RFC 7515 §5.2 step 4 — the verify-side half of
the 1.2.0 fix. This shipped as **patch** under the accept-set rule: the public API is unchanged,
nothing about emitted output changed, and the newly-rejected shape was invalid, so nimbus-jose-jwt
and every other strict verifier already refused it.

The trade-off is on the record, because it is the uncomfortable case for this rule: the rejected
shape is precisely what **this library itself emitted up to 1.1.1**, so a 1.2.1 verifier cannot
verify envelopes from a peer still on ≤ 1.1.1, and consumers tracking a floating `1.2.*` range pick
that up without a deliberate opt-in. It stays a patch because the fix is not optional — no future
version can accept that shape and remain conformant — and because the resolution is to upgrade
senders to ≥ 1.2.0 rather than to pin verifiers back. A future accept-set narrowing that lacks
*both* of those properties should be treated as minor instead.

**Worked example — 1.3.0 (issue #25).** `JwsBuilder` gained `JwsKidPlacement` and, under its `Auto`
default, now emits the signer `kid` in the per-signature **unprotected** header for the DIDComm
signed media type instead of the protected one. This shipped as **minor**. The public-API half is
**source-additive**: an optional constructor parameter, two get-only properties, and a new enum, so
no existing call site changes. It is **not** binary-additive — the optional parameter replaces
`JwsSigner..ctor(ISigner, string)`'s method token, so already-compiled 1.2.x dependents must be
rebuilt. Under the out-of-scope rule above that is a migration step, recorded as such in the
CHANGELOG, not a major bump. The emitted-output half is the interesting one: unlike 1.2.0, the previous bytes
were *not* invalid — RFC 7515 §6 permits `kid` in either header — so the "correction into
conformance" clause does not apply. That the old bytes were rejected by both DIDComm reference
implementations is why the change is worth making, not why it is a minor.

This is the case that shows why "already spec-conformant → major" cannot be read mechanically. Both
placements are conformant, so the letter of the major rule could be argued. It stays minor because
the scope is one media type whose only real consumers are DIDComm implementations that were
rejecting the old output outright — there was no working conformant peer to break — and because the
.NET API contract that SemVer primarily governs here is untouched. A future emitted-output change
that lacks that narrow, demonstrably-broken-audience scope should be treated as major.

The rule these two examples together imply, stated for the next time: **an emitted-output change
earns a major only when a conformant peer could plausibly be depending on the old bytes today.**
Ask who is actually reading the output, and whether they were succeeding. "The old bytes were
technically legal" is not enough on its own.

**Worked example — 1.4.0 (issue #28).** Every decoder in `DataProofsDotnet.Jose` that base64url-decodes
bytes and parses them as JSON — the JWS and JWE protected headers, the JWT claims set, the SD-JWT
issuer and Key Binding JWTs and the Disclosures — started validating the decoded octets as UTF-8, as
RFC 7515 §5.2 step 3, RFC 7516 §5.2 step 3, RFC 7519 §7.2 step 10 and RFC 9901 §4.2.1 require. By
the letter of the accept-set rule this is a **patch**: no public API changed, no emitted bytes
changed, and every newly rejected input was invalid under its RFC. One kind of this library's own
output is among what is now rejected, and the CHANGELOG names it as the policy requires: a JWT
whose payload bytes the caller passed to `JwsBuilder` already non-UTF-8. Headers, and every payload
the library serializes itself, come from .NET strings and are unaffected. The owner elected
**minor**. The reasoning: the narrowing spans four decoders at once, and on two of them (the SD-JWT
issuer JWT and the Disclosures) the previous behaviour was not "accept" but a raw
`InvalidOperationException` escaping a never-throws API before any signature check. A consumer with
a catch-all around that crash sees different behaviour after upgrading, and the version number is
what makes them read the CHANGELOG. The rule this adds: **an accept-set narrowing that also changes
the exception contract on a path reachable with unauthenticated input is treated as minor, even
when the patch rule's conditions all hold.**

The same release also rejects JSON escapes for unpaired surrogates (`\uD800`) in every JOSE decoder
(issue #30). That narrowing never qualified for a patch: the escapes are valid RFC 8259 grammar,
forbidden by I-JSON (RFC 7493 §2.1) but by no JSON or JOSE RFC, so a conformant peer could in
principle send one. It is minor material under the accept-set rule as written. It rode in a release
that was already a minor, and the CHANGELOG names the one kind of this library's own output it
rejects: a JWT or SD-JWT issuer JWT whose payload bytes the caller passed to `JwsBuilder` already
carrying such an escape. The point worth keeping: **"invalid under the RFC" means the governing RFC, not a stricter
profile of it.** Rejecting what only a profile such as I-JSON forbids is a spec-valid narrowing.

The Data Integrity counterpart (issue #33) applies the same rule per suite. For the JCS suites, RFC
8785 itself forbids duplicate names and lone surrogates, and their canonicalizer already refused both,
so only the exception contract and the result shape changed. The RDFC and legacy suites had been signing
both, and RFC 8259 admits them, so that half is a spec-valid narrowing: minor material, inside a release
that was already a minor. It also rejects this library's own earlier output — documents those suites
secured from input with a nested duplicate — which the CHANGELOG names, as the policy requires.

**Worked example — 2.0.0 (GHSA-6fxh-mc39-94vc).** Most of this release would be a minor on its own: the
RDFC and `bbs-2023` corrections bring emitted bytes into conformance, and `KnownContexts` and
`LegacyVariantVerification` are additive. The major comes from the API rule: four RDFC constructors
traded their parameterless overload for one defaulted parameter, so a `where T : new()` constraint stops
compiling. No known consumer has one, and the owner chose the major over recording an exception. The
rule this adds: **a source-breaking change is a major even when no known consumer uses the broken
shape**, because the consumers this project can see are not all of them. The same release narrows the
accept-set for spec-valid proofs (those the CHANGELOG lists as newly refused), which is minor or major
material by itself, and which a version number alone cannot soften: read that list before upgrading.

**Worked example — 2.1.0 (issues #44 to #50).** The public API only adds (90 entries in
`DataProofsDotnet.Jose`, 1 in `DataProofsDotnet.Rdfc`), which makes it a minor at least, and no emitted byte changes. The accept-set rule decides
minor against major. Most of what 2.1.0 newly refuses was invalid under the governing RFC, such as an expired SD-JWT
(RFC 9901 §7.1 step 6), a repeated digest or a nested `_sd_alg`. Five narrowings are not:
- two under an RFC: a NumericDate before the year 0001 or after 9999, which RFC 7519 allows, and decoy digests
  inside a reserved claim, which RFC 9901 §4.2.5 allows;
- three under the SD-JWT VC draft that 2.0.0 pinned, -16, which this release replaces with -27. They are
  `typ: vc+sd-jwt`, which -16 asked Verifiers to accept for a transition; a selectively disclosable or free-form
  `aka_vcts`, a claim -16 did not register; and Disclosures inside a reserved claim's subclaims, which -16 left
  open.

The question the re-pin raised is which draft "governs" when the accept-set rule asks whether the refused input
was valid. The answer recorded here: **the draft the previous release pinned.** A consumer of 2.0.0 was promised
-16. Under -16 a peer could send the last two shapes, and a Verifier was asked to accept the first. Input that the
old pin allowed and the new pin forbids is therefore a spec-valid narrowing, minor or major material and never a
patch, even though the new pin calls it invalid.

The three draft shapes stay minor by the 1.3.0 test applied to accepting: **a spec-valid narrowing earns a major
only when a peer conforming to the spec the release pins could plausibly still be sending the refused input.** A
peer conforming to -27, and to -19 already, sends none of them. The two RFC shapes do not pass that test cleanly:
a conformant peer could send them, and this library's own 2.0.0 issuers could produce both. They ship in a minor
by this release's judgment that neither has a known use (an `exp` past the year 9999; decoys inside a claim that
must be wholly in the clear), and that refusing fails closed, since a verifier cannot tell those decoys from the withheld
Disclosures -27 forbids. A narrowing whose refused shape has a known conformant use is a major. The SD-JWT VC pin
moves once more, to the RFC (PRD §12.2), and that move is judged the same way.

`[Obsolete]` on a public constant, `SdJwtVcConstants.TransitionalMediaType`, came closest to forcing a major. The
member and its `PublicAPI` entry stay, and SemVer §7 makes a deprecation a minor. But this policy calls a change
non-breaking when "no source has to change", and a consumer that uses the constant and treats warnings as errors
must change its source, or suppress CS0618. The rule this adds: **marking a member `[Obsolete]` while keeping it
working is a minor**, even though it fails a warnings-as-errors build that uses the member. The CHANGELOG names
the member and what to use instead.

## Downstream consumers

Other repositories pin this package family and move in lockstep with it, so a release here is what
unblocks their work:

| Repository | Packages | Open dependency on a release |
| --- | --- | --- |
| [moisesja/zcap-dotnet](https://github.com/moisesja/zcap-dotnet) (`ZcapLd.Core`, `ZcapLd.AspNetCore`) | `Core`, `Rdfc`, `Legacy` | [#154](https://github.com/moisesja/zcap-dotnet/issues/154) (native AOT) waits for the release that closes [#27](https://github.com/moisesja/dataproofs-dotnet/issues/27) — v1.4.0 — and then bumps to it. The follow-up to [#159](https://github.com/moisesja/zcap-dotnet/issues/159) adopts `LegacyVariantVerification.ConstructedVariantOnly`, new in v2.0.0; a test there pins its absence and fails on the bump by design. |
| [moisesja/credentials-dotnet](https://github.com/moisesja/credentials-dotnet) | `Core`, `Rdfc`, `Jose`, `Cose` (it pins `Extensions.DependencyInjection` but no project references it) | v2.1.0 closes the upstream half of [#33](https://github.com/moisesja/credentials-dotnet/issues/33) (`x5c` issuer keys, issue [#46](https://github.com/moisesja/dataproofs-dotnet/issues/46)), [#37](https://github.com/moisesja/credentials-dotnet/issues/37) (Type Metadata processing, issue [#47](https://github.com/moisesja/dataproofs-dotnet/issues/47)), [#38](https://github.com/moisesja/credentials-dotnet/issues/38) (the re-pin to -27, issue [#49](https://github.com/moisesja/dataproofs-dotnet/issues/49)), [#50](https://github.com/moisesja/credentials-dotnet/issues/50) (`nbf`/`exp`, issue [#45](https://github.com/moisesja/dataproofs-dotnet/issues/45)), [#51](https://github.com/moisesja/credentials-dotnet/issues/51) (nested claims named like reserved ones, issue [#48](https://github.com/moisesja/dataproofs-dotnet/issues/48)), [#52](https://github.com/moisesja/credentials-dotnet/issues/52) and [#53](https://github.com/moisesja/credentials-dotnet/issues/53) (the `System.Formats.Cbor` advisory and its local pin, issue [#50](https://github.com/moisesja/dataproofs-dotnet/issues/50)), and the upstream half of [#43](https://github.com/moisesja/credentials-dotnet/issues/43) (`bbs-2023` base proofs with a key-store key, a `Bbs2023Cryptosuite.CreateBaseProofAsync` overload taking an `ICapableKeyStore`, issue [#44](https://github.com/moisesja/dataproofs-dotnet/issues/44)). [#35](https://github.com/moisesja/credentials-dotnet/issues/35) (W3C `vc+sd-jwt`) builds on the generic layer and waits for no release, but `SdJwtVcVerifier` no longer accepts `vc+sd-jwt` (issue #49). It treats warnings as errors, so the bump also meets the `[Obsolete]` on `SdJwtVcConstants.TransitionalMediaType` if it uses that constant, and the expiry check of issue #45 in any test that verifies a fixed credential. |

When a CHANGELOG entry names a downstream issue, tagging the release is the signal that issue waits
for: after the publish job succeeds, note the released version on the downstream issue. A release
that changes a public member's binary shape (such as 1.4.0's `init` → `set` setters) requires those
consumers to rebuild, which the CHANGELOG migration note states.
