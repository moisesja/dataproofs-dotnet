# Plan for issue #38

[PR #83](https://github.com/moisesja/dataproofs-dotnet/pull/83) targets main on
branch `fix/issue-38-expanded-skolemization`. It initially stacked on PR #82 at
`ed18055b57025da9abcc08351fb04d12208d577a` and now includes the accepted merge of
#82 at `148e40c7e59eb292be126827738e746d0b2b1c5c`. The milestone plan is approved.

The owner wants BBS to issue, derive, and verify proofs with JSON literals,
container maps, and keyword aliases while preserving source JSON Pointers
and the published baseline proof bytes.

## Evidence

The predecessor assigns identifiers in compact JSON by shape alone. It
cannot distinguish a JSON literal or a container map from an RDF node.
VC Data Integrity 1.1 Working Draft 2 September 2026 §4.7.10 steps 2.1–2.4
and §4.7.11 steps 1–3 process context before assigning identifiers and
compact again afterwards. The production dotNetRDF compaction probe
confirmed that alias selection and singleton array compaction change the
JSON paths.

## Decisions

0. Target milestone 2.2.0 (strike if wrong). Release versioning and tags go
   through the separate release procedure.
1. Use the built-in canonicalizer's audited expansion and configured context
   loader. Derive an identifier overlay from compaction and retain the source
   JSON shape for selection. Directly selecting from normalized compaction
   would change which value a pointer addresses.
2. Retain the whole-dataset and reserved-namespace checks and test selection
   equivalence. Treat a JSON literal as an atomic disclosed statement. Use
   original source JSON for the emitted reveal.
3. Preserve the existing path when an externally implemented canonicalizer
   does not expose the built-in JSON-LD processor or context loader. Keep
   the dataset check for this API.
4. Do not add public types or change proof serialization.

## Checklist

- [x] Prove the acceptance cases against the predecessor.
- [x] Implement audited expansion, source-layout selection, and disclosure checks.
- [x] Verify lifecycle, input guards, W3C vectors, and interoperability.
- [x] Complete independent static review and audit documentation.
- [x] Open the stacked PR for external review. [PR #83](https://github.com/moisesja/dataproofs-dotnet/pull/83)

## Initial stacked head

- The six requested shapes failed on the predecessor. A singleton-array pointer
  already worked and stayed as a compatibility control. The final suite
  verifies mandatory and selective pointers, exact source values, a changed
  value failing verification, source aliases, and anonymous ID-map entries.
- Two static review passes caught compaction preferring a different source
  alias, the Indonesian language tag colliding with the lexical identifier
  name, and alias-value metadata selection. Tests pin the corrected behavior.
  The legacy compact projection is accepted only after the same full and
  selected dataset checks. The audited layout continues to guard literals.
- Release build passed with zero warnings and errors. All 4,877 solution tests
  passed with zero failures or skips. The key-store filters passed 4 Core and
  126 RDFC tests. Dependency, API and coverage checks and all 16 samples passed.
  The published W3C base bytes and both vector directions remain covered.
- The pinned JavaScript verifier checked four .NET disclosures and rejected
  changed data. All four local arm64 Native AOT/JIT legs passed and reproduced
  the reported deterministic values. The IL scan passed with known dependency
  warnings and both analyzer canaries. A concurrent file-based build first
  missed an assembly, and the sequential repeat passed. Separate consumer
  package installation is left to main-targeted CI because no package or version
  changes are in this issue.

### Main sync on 2026-12-05

- Merged main at `148e40c7e59eb292be126827738e746d0b2b1c5c` into the existing
  PR branch. Resolved CHANGELOG, FR-12, and suite-comment conflicts by retaining
  the accepted #81 timestamp and pointer behavior and #82 disclosure behavior.
  The independent static check confirmed both contracts and the unchanged W3C
  fixture tree. The changelog now identifies the exact match as the base proof.
- Release build passed with zero warnings and errors. All 4,961 solution tests
  passed with zero skips. Both key-store filters passed with 4 Core and 131 RDFC
  tests. Dependency and API checks, sample coverage, and all 16 samples passed.
- The pinned JavaScript verifier accepted four .NET disclosures and rejected
  their changed versions. Local arm64 JIT and Native AOT passed all four legs,
  compared 29 deterministic values, and passed all four cross-verification runs.
  Both BLS resolver probes passed. The linker warning check accepted the known
  diagnostics and both canaries.


### PR #83 review 6206584656 on c8dc5dd

- The expanded value metadata now determines whether an aliased value belongs to
  a qualified source wrapper. Normal conformance tests exercise wrapper
  provenance under root, property-scoped, and type-scoped contexts, whole-value
  disclosure, ordinary values, type coercion and language maps. The existing
  context snapshot is shared with the defensive metadata classification pass.
- The per-selection canonical comparison remains a defensive consistency check.
  The wrapped-canonicalizer test pins the checked compact path. The docs describe
  unsupported mixed layouts, original graph semantics, the holder upgrade for
  newly supported shapes, and the additional issuance and derivation work.
- The pinned JavaScript stack, published 2.1.0, exact main, and the reviewed head
  were checked with a fixed ordinary language-map credential. In the selective
  case all 16 issuer-to-holder combinations derive and all four verifiers accept
  each result. The reviewed head discloses only the chosen translation. In the
  mandatory-entry case the reviewed head binds the selected translation alone.
  The other three issuers bind both entries. All 16 issuer-to-holder combinations
  work when the whole map is mandatory and the reveal includes both entries.


### PR #83 follow-up review 6206721359 on c8dc5dd

- Keep whole-literal selection for the built-in canonicalizer. The changelog
  explains the newly refused descendant pointer lists and the difference
  between changing a selective pointer and reissuing a stored mandatory one.
- The source-layout metadata for identity aliases needs separate work. A
  literal's annotation identifies its original value. The pinned JSON-LD
  processor creates fresh expanded identifier tokens for both a node identity
  and a type-coerced IRI reference, so that annotation technique does not
  resolve identity roles. No identity-selection policy is changed here.
- The owner approved keeping the requested translation exact. Existing bases
  whose old mandatory selection included other translations require reissuance.
  The updated base and older or pinned JavaScript holder are incompatible for
  this mandatory-child shape. The holder error names a header mismatch without
  assuming the document was altered. Selecting a whole map worked across all 16
  issuer-to-holder combinations and all 64 verification results on the four
  tested stacks when disclosure of every translation was intended.
- The resolved source metadata now distinguishes a real identity alias from an
  ordinary scoped IRI-valued field. Type markers are appended on a temporary
  copy so the original types remain active. The selector carries only proven
  direct identity/type members and the skolem IDs it assigns. Nested-only
  metadata and an unresolved alias used as both an identity and type can be
  refused. The independent wrapper still uses the checked compact projection.

### Local review checkpoint

Release build passed with zero warnings and errors. The solution passed all
4,973 tests with zero skips. Dependency, API, coverage and all 16 sample checks
passed. The key-store filters passed 4 Core and 131 RDFC tests. The pinned
JavaScript verifier accepted all four current interoperability disclosures.
All four local arm64 AOT/JIT legs, BLS resolver probes, and the IL warning
allowlist passed. The checkpoint is kept local pending the owner decision on
the mandatory language-map compatibility difference.


### Final review response checks

The ordinary language-map recheck produced the same deterministic mandatory-child,
selective-child, and whole-map bases as the reviewed head. The current child
reveals contained one requested language and the whole-map reveal contained both.
Published 2.1.0, accepted main, pinned JavaScript, and the current verifier
accepted all three correctly derived current presentations.

The added metadata work is bounded to at most one wrapper pass and one keyword
pass per transform. Ordinary keyword aliases can trigger the second pass.
The reviewer’s large-input timings were indicative on a shared machine. The
implementation notes describe work performed and do not claim a measured
throughput improvement.

The final Release build had zero warnings or errors, and all 4,978 tests passed
with zero skips. Dependency, API, sample coverage, all 16 samples, and key-store
filters passed. The pinned JavaScript verifier accepted all four ordinary
interop disclosures. Local arm64 AOT/JIT parity, both managed and native BLS
resolver probes, and the known IL diagnostics gate passed. An independent static
pass checked the repaired role matching and its documented limits.

### PR #83 review on 02778616 (review 6208036462, 2026-12-06)

The reviewer accepted the earlier P1 and P2 dispositions. This round covers the
keyword probe's nesting and diagnostics, defensive coverage, and release wording.
The approved exact-pointer policy and release scope still apply.

- [x] Check the pinned processor's handling of direct and nested source members.
- [x] Use a scratch marker that can share an expanded owner without colliding.
      Require the marker annotation and the keyword on that same expanded node.
- [x] Cover ordinary scoped `type`, named nodes with nested type metadata, and
      marker isolation. Check safe diagnostic paths and report guard coverage.
- [x] Document the pinned dependency and the usual VC context's expansion cost.
- [x] Run local gates and prepare the PR description and review reply.

dotNetRDF 3.5.1 expands an `@nest` group's members into the parent result.
Putting a single-valued `@index` marker in both sources causes a collision.
A temporary RDF property can group source-specific marker values on one expanded
node. The marker is a provenance token, and neither its property nor its value
enters normal RDF conversion. The keyword probe stays at one expansion.

The new regression failed on the reviewed head with a duplicate scratch
`@index`. It now projects a named aliased node with types in two `@nest` entries,
selects one caption with its type, and verifies. The projection, canonical RDF,
and reveal are clear of the scratch data. An ordinary scoped IRI-valued `type`
is disclosed only by an explicit pointer. Five synthetic metadata outcomes
exercise the warning and incomplete-provenance exits, including missing,
unannotated, unregistered, and duplicate owner tags. An independent static
review checked the new owner matching. Earlier wrapper checks remain defensive.

The reviewer measured a 1,000-entry credential twice per operation on a shared
machine. Issuance took 5.7–6.6 s on the base and 8.4–8.6 s on the reviewed head.
Derivation took about 8.1 s on the base and 10.8–11.0 s on the reviewed head.
Those timings describe that fixture and the reviewed head. The current design
still runs at most one wrapper and one keyword metadata expansion, and a
typical credential with the v1 or v2 VC context runs the keyword pass for
root `type`. That pass depends on behavior checked against dotNetRDF 3.5.1.

The Release build had zero warnings or errors. All 4,985 tests passed, including
1,372 RDFC tests and the W3C baseline bytes, with zero skips. Dependency, API,
sample coverage, all 16 samples, and key-store filters (4 Core and 131 RDFC)
passed. The pinned JavaScript check accepted all four disclosures. All four
arm64 AOT/JIT legs, both BLS resolver checks and the IL allowlist passed. The
mandatory-child, selective-child, and whole-map bases kept their deterministic
bytes. The corresponding presentations verified on the current, accepted main,
published 2.1.0 and pinned JavaScript stacks.
