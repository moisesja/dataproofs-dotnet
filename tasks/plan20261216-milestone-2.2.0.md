# Plan — milestone 2.2.0: dependency refresh, #100, #73, #74, then release prep

## Context

Owner's request (2026-12-16): "Run the /orchestrating-issue-fixes for all open github issues that have a
milestone of 2.2.0. Notice that due to post-quantum vulnerabilities, we need to update our dependencies to the
latest versions of all. Once everything is done and all PRs approved, prepare the release for version 2.2.0."

Open in milestone 2.2.0: **#100** (JCS suites verify a re-serialized proof model; null-valued proof members
can be added without the key; bug, priority high), **#73** (bbs-2023 anonymous holder binding, Blind BBS
draft-05), **#74** (bbs-2023 pseudonyms, Per-Verifier Linkability draft-05; depends on #73). No PRs are open.
main = `5791d69`, last CI green on 2026-12-09.

### What I found (evidence gathered before planning)

- **main no longer restores.** Advisory GHSA-jhxf-6qff-p2jg (CVE-2026-128145, .NET denial of service, High,
  published 2026-12-10) covers `System.Formats.Cbor` ≤ 10.0.15 (pinned 10.0.15) and `Microsoft.Bcl.Cryptography`
  ≤ 10.0.15 (we get 10.0.2 through NetCrypto 1.9.1). With warnings as errors, restore fails NU1903 in Cose, Rdfc,
  Legacy and DI. Every PR's CI is red until this is fixed, so the dependency PR must go first.
- **I found no post-quantum advisory against our dependencies.** The closest item is NetCrypto 2.0.0's PQ
  readiness audit (crypto-dotnet PR #92, a document). Release text will name CVE-2026-128145 and the version
  changes, not a post-quantum vulnerability, unless you point me at one.
- **NetCrypto 2.0.0 (2026-12-15) is a breaking major**, and #73/#74 need it: it ships the draft-05 Blind BBS and
  pseudonym primitives (crypto-dotnet #35/#36). It removes `IKeyStore`, `InMemoryKeyStore` and `KeyStoreSigner`,
  adds three members to `ICapableKeyStore`, and makes `StoredKeyInfo.InstanceId` non-nullable. The repo moved
  to OpaqAI/crypto-dotnet.
- **Spike (scratch copy of origin/main, NetCrypto 2.0.0 + Cbor 11.0.1):** all six `src/` packages build with no
  source change, and no PublicAPI analyzer error. The breaks are in tests (`RecordingKeyStore`,
  `RecordingCapableKeyStore`, `InMemoryKeyStore` uses), three samples (BbsSelectiveDisclosure, KeyStoreSigning,
  DependencyInjection) and `tasks/aot-smoke`. Consumer code that uses NetCrypto's key stores breaks the same
  way our BBS sample does, because NuGet forces NetCrypto ≥ 2.0.0 on DataProofs 2.2.0 users.
- Newer releases exist for nearly every pin: NetCid 1.6.0→1.7.0, IdentityModel.Tokens 8.19.1→8.25.0,
  dotNetRdf.Core 3.5.1→3.5.2, AngleSharp 1.6.0→1.11.1, Cbor 10.0.15→11.0.1, Microsoft.Extensions.* 10.0.8→11.0.1
  (all ship a net10.0 asset), SourceLink 10.0.403→11.0.101, Public/BannedApiAnalyzers 3.3.4→5.6.0, Test.Sdk
  18.6.0→18.13.0, xunit.runner.visualstudio 3.1.5→4.0.2, NSubstitute 5.3.0→6.2.0, coverlet 10.0.1→10.1.1,
  SdJwt.Net 1.0.8→1.0.10. Already newest: xunit 2.9.3, jose-jwt 5.3.0. FluentAssertions 8.x is the paid Xceed
  license, and the props file says "Do not bump".

## Decisions (strike any that are wrong)

0. **Version: 2.2.0, as you asked.** RELEASING.md applies SemVer to our own `PublicAPI.*.txt` surface, and the
   spike shows it does not change. The CHANGELOG gets an explicit migration section: NetCrypto 2.0.0 is now the
   floor, and code that uses NetCrypto's removed key-store members must follow NetCrypto's migration table
   (our own BBS sample is the worked example). The alternative is 3.0.0, on the reading that a forced dependency
   major breaks consumer source; it lost because no DataProofs signature changes and you chose 2.2.0 knowing
   #73/#74 need NetCrypto 2.0.0. No PR removes or changes a public member: deprecate, don't remove.
1. **Dependency scope = the newest stable release of every package, with two exceptions:** FluentAssertions
   stays 7.0.0 (license), and xunit stays on the v2 line (xunit.v3 is a different package and a test-framework
   migration). The TFM stays net10.0. global.json changes only if the AOT gate needs an SDK that carries the
   patched 10.0.16 runtime. If a newest version will not work on net10.0/SDK 10, the PR takes the newest that
   does and says why. Each security-driven bump gets a test or audit check that fails on the old version
   (lesson 2026-12-04).
2. **The dependency work gets its own tracking issue** in milestone 2.2.0, titled "Update dependencies:
   CVE-2026-128145 and NetCrypto 2.0.0", so the CHANGELOG can link it like the #50 Cbor bump.
3. **Plan gate per item:** for the dependency PR and #100, the PR review is the gate. Each sub-agent writes its
   plan into `tasks/` on its branch and proceeds. **#73 and #74 add new public API**, so their sub-agents stop
   after planning. I bring each plan's API sketch and decisions to you, and implementation starts on your yes.
4. **Queue and overlap:** deps → #100 → #73 → #74. The deps PR unblocks CI for everything, and the BBS work needs
   NetCrypto 2.0.0. #100 is small and fills the time while deps is in review. As soon as one PR opens, the next
   item starts, branched from the predecessor's head. PRs target `main` (CI runs only on PRs to main). While its
   predecessor is unmerged, a successor PR says "carries #X; review commits after <sha>". Merges go strictly in
   queue order. After a predecessor merges, the successor merges `main` in (by merge, not rebase) before it asks
   for review.
5. **Review loop and merge authority:** your external reviewer posts as `moisesja`. Only a thorough review counts:
   one that names the full head SHA and gives [P1]/[P2]/[P3] findings. The fast "Automated review" pass does not
   count. After each notification I wait for the paired review, then list every review, PR comment and inline
   comment. The item's sub-agent challenges each finding on the reviewed SHA. It delegates valid fixes to a fix
   sub-agent (tests first), answers each review by id, and reruns verify, the adversarial pass and the claim
   audit. After three or more rounds, it does one whole-PR pass against main before asking for a final review.
   **I merge** (merge commit, `--match-head-commit`) when a thorough ready verdict exists for the current head, CI
   is 12/12, and nothing is unanswered. Then I discard that sub-agent and remove its worktree.
6. **Release = prep only:** a `chore/release-2.2.0` PR (SemVer audit by an independent agent, `DataProofsVersion`
   2.2.0, `## [2.2.0]` CHANGELOG with "Why minor" and the migration notes, the RELEASING.md worked example and
   downstream row, pack check, claim audit). I merge it on a ready verdict. Then I stop: the dating PR, the tag
   push and the `nuget-release` approval each wait for your go-ahead. I never approve `nuget-release`.

## Mechanics

- **One orchestrating sub-agent per item** (Agent tool, general-purpose, background), each in its own worktree
  under the session scratchpad `/private/tmp/claude-501/s/486027912510/scratchpad/wt-<item>`. Never in your
  checkout, whose untracked `tasks/plan20261208-*.md` files are not ours and stay untouched.
- Each brief: invoke `dataproofs-fix` (evidence on origin/main, spec check, spikes, plan with Decision 0 = 2.2.0,
  tests first, one enforcement point, same-class sweep, separable commits). Then `dataproofs-verify`,
  `adversarial-review`, `test-proof` and `claim-audit`. Open the PR with `Closes #N`, list open owner decisions in
  the body, stop and report. Later rounds use `review-response`. Sub-agents never merge, never tag and never post
  private findings: an undisclosed vulnerability goes to me for you only (owner-only memory pattern).
- Item specifics:
  - **deps:** Directory.Packages.props; migrate tests, samples and aot-smoke to `ICapableKeyStore`/
    `CapableInMemoryKeyStore`; update docs that name `IKeyStore` (XML comments in Cose/Jose/Rdfc, README, PRD
    §2.2), the crypto-dotnet links, and the AngleSharp floor-lift comment (drop the pin if dotNetRdf 3.5.2 lifts
    it). Check NetCrypto 2.0.0's behaviour changes that reach us: strictly ascending BBS `revealedIndices`,
    cancellation, and JWK/EC point validation.
  - **#100:** `JcsCryptosuite.VerifyProof` canonicalizes the received proof JSON minus `proofValue`
    (eddsa-jcs-2022 §3.3.2 step 2), and the pipeline refuses `null` for modeled members as a malformed proof. Add
    the issue's test list, including the W3C vectors. Sweep Legacy/RDFC/BBS for the same re-serialization class.
  - **#73 / #74:** NetCrypto 2.0.0 Blind BBS and pseudonym APIs. Pin the draft-05 fixtures. Check against a second
    implementation, as `tasks/check-bbs-interop` does. Update the PRD (FR-12) and README for the at-risk features.
    #74 branches from #73.
- Watchers: a scratchpad `wait-review.sh <pr> <baseline>`, run in the background. It polls reviews, issue comments
  and inline comments, settles 180 s after the first new item and prints them all. CI watch: `gh pr checks`.
- Run state goes in a new memory file `milestone-2-2-0-run-state.md`, updated at every transition. The
  orchestration record goes in `tasks/plan20261216-milestone-2.2.0.md`, written after your yes.
- Cost: four long-running sub-agents, each spawning adversarial, claim-audit and fix sub-agents per round. #73
  and #74 are feature-sized and will dominate.

## Out of scope / follow-ups (yours to decide)

- Retargeting to net11.0, migrating to xunit.v3, FluentAssertions 8 (license).
- Anything a review turns up outside an item's scope becomes a finding with a proposed home, not folded in
  (feedback-pr-scope).

## Verification

- Per PR: the `dataproofs-verify` local gate (build-and-test plus ac-1–4, 6–10, 12), hosted CI 12/12, the
  adversarial pass reproduced on head and base, tests proven to bite (revert or mutant).
- deps: `dotnet list package --vulnerable --include-transitive` is clean. Restore succeeds with audit-as-error.
  A downgrade-sensitive check per security bump.
- #100: the issue's repro reports `Verified=False` for every injected null, both JCS suites; the control and the
  W3C vectors pass.
- #73/#74: the draft-05 fixtures pass base, derive and verify, the negative cases fail, and the interop check
  agrees.
- Release prep: pack gives six packages at 2.2.0; the claim audit is clean; the SemVer audit's classification is
  checked against RELEASING.md's worked examples.

## Progress (orchestration record)

- 2026-12-16: the owner approved this plan. Tracking issue #101 opened for the dependency work (milestone 2.2.0).
- Shared sub-agent brief: session scratchpad `issue-brief.md`; review watcher: scratchpad `wait-review.sh`.

### Queue

- [x] #101 deps: PR #102 merged 2026-12-17 as `b97422b`
- [x] #100 JCS received-proof verification: PR #103 merged 2026-12-18 as `281c76a`
- [x] #73 Blind BBS holder binding: PR #104 merged 2026-12-18 as `e85f3ff`
- [x] #74 BBS pseudonyms: PR #106 merged 2026-12-18 as `77da290`
- [ ] Release prep 2.2.0: prep PR merged (no tag; dating, tag and nuget-release wait for the owner)

## Review

### Paused 2026-12-16

The owner paused the run because they were out of credits and switching accounts. The #101 sub-agent was stopped
before it made any commit, push or PR. The local branch `fix/issue-101-dependency-refresh` is at `5791d69` and its
worktree is clean. Issue #101 stays open. Durable copies of the sub-agent brief and the review watcher are in
`~/.claude/plans/milestone-2.2.0/`. Resume by relaunching the #101 sub-agent; nothing later in the queue has started.

### Resumed 2026-12-16

The owner resumed the run. A fresh #101 sub-agent was relaunched in the existing clean worktree, with the same
instructions plus the NetCid 1.7.0 request.

### Stopped after #101, 2026-12-17

On 2026-12-17 the owner said to stop all work once #101 was fully PRed and merged, and not to continue with the next
item.

- **PR #102** (`fix/issue-101-dependency-refresh`) closed #101. The owner merged it on 2026-12-17 at 16:43Z as `b97422b`, with head `dfd44d7`.
- **Main CI** run 50104467580 on `b97422b` passed all 12 jobs. The previous main run (49915083331, on `785b5dd`) had failed restore with NU190x.
- **Review round 1** (6392216063): one P2, the store signer's input limit, which the migration note did not mention. Also P3s on `ToPrivateJwk`, the samples' retry guidance, the KB-JWT wording in `samples/README.md`, and `using` on six test call sites.
  - All were fixed in `1a1bf66` and `e0c3e68`. The reply is comment 7808860601.
  - Review 6395627462 then said "Ready to merge at `dfd44d7`".
- **Nonblocking follow-ups** from that review:
  1. `KeyStoreSigning/Program.cs:15–17` and `samples/README.md:15` overstate what `ISigner` supports.
  2. The legacy JCS exception note in `DataIntegrityProofPipeline.cs:14–17` needs a qualifier.
- **Other follow-ups** the #101 agent reported:
  - NetCid's 1 MiB JCS limit is undocumented.
  - The stale `tasks/smoke/*/*.csproj` versions.
  - The dead `SHA3_256.Shake128` ban line.
- **Owner decisions still open** (listed in the PR body):
  - the `FromJsonWebKey` `ParamName` split;
  - the NetCid `JsonNode` bans;
  - whether the 10.0.405 pin should refuse 10.0.116;
  - the unused `Microsoft.Extensions.Logging.Abstractions` pin.
- **Cleanup:** the #101 worktree and local branch are removed. The remote branch is left for the owner.
- **Not started:** #100, #73, #74 and the 2.2.0 release prep.

### Resumed 2026-12-17

The owner gave the go for the rest of the milestone and the release prep. The approved decisions stand: #73 and #74
stop at their plans for the owner's yes, and the release is a prep PR only. #100 started from `origin/main` (`379ab61`)
on `fix/issue-100-jcs-received-proof`.
- 2026-12-17: PR #103 opened for #100 (round 1 review in progress). #73 plan approved by the owner: #73 and #74 ship in
  2.2.0 on the draft-05 profiles, marked `[Experimental]` with a RELEASING.md rule for their wire format, and with a Grotto
  cross-check. No new NetCrypto release. #73 implementation and #74 planning started.
- 2026-12-18: PR #103 merged by the owner as `281c76a` after a ready verdict on `9259a84`; #100 closed. The owner approved
  both #103 decisions (refuse null members in every suite, include `@context`), the #74 plan (D3 CRD layout, D5 caller entropy,
  D6 context check, D9 keep `UNSUPPORTED_BBS_FEATURE`, D12, D13), and a separate 2.2.0 PR that makes the bbs-2023 proof-value
  reader accept only deterministic CBOR. Queue: #104 (#73) → CBOR strictness PR → #74 → release prep.
- 2026-12-18: PR #104 (#73) merged as `e85f3ff` after a ready verdict on `8fb7da3` (two review rounds). PR #105 (bbs-2023
  deterministic proof values, plus a COSE docs note) is in its second round on the owner's instruction; #74 is implemented
  locally and waits for #105's head before it opens its PR.
- 2026-12-18: PR #105 (bbs-2023 deterministic proof values, ordered indexes and exact label-map keys; COSE message-identity
  docs; bbs-2023 presentation-identity docs) merged by the owner as `749876e` at `7604e71`. Its two nonblocking documentation
  comments (review 6411765191) move to a follow-up docs PR. PR #106 (#74) now sits directly on main. A separate PR makes COSE
  verification take `alg` only from the protected header (RFC 9052 §3.1).
- 2026-12-18: PR #106 (#74) merged as `77da290` after a ready verdict on `3955fbd` (two review rounds). Open: #107 (docs
  follow-up to #105's review), #108 (COSE protected `alg`, unprotected `typ`, payload placement, CWT date range), and a bbs-2023
  selection fix (only non-blank node identifiers). Release prep follows.
- 2026-12-18: PR #107 (documentation: verification-result reuse, CWT identity, private-key inventory) merged by the owner as
  `5119a51`. #108 and #109 are merging main before their first reviews.
- 2026-12-18: PR #108 (COSE `alg` only from the protected header; no unprotected `typ`; payload placement, CWT NumericDate
  range and JWT clock-skew edges reported as results) merged by the owner as `e9840a1` after two review rounds. PR #109
  (bbs-2023 selection keeps only non-blank node identifiers) awaits its first review; release prep follows it.
