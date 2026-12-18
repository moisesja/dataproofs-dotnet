# BBS lifecycle and untrusted-input admission

Run `dotnet run --project samples/DataProofsDotnet.Samples.BbsSelectiveDisclosure` from the repository root. The sample verifies its lifecycle and admission checks; native BBS must be installed to exercise them.

The issuer's BLS12-381 G2 key stays in a NetCrypto `ICapableKeyStore`: the `Bbs2023Cryptosuite.CreateBaseProofAsync` overload that takes the store reads the key's public key from it and has it sign, so no private-key bytes reach the issuer's code (issue #44). After the lifecycle, a separate block, not part of the issuer flow, shows that the overload for a key already held as bytes, such as a test fixture, gives the same `proofValue` for the same key and inputs.

Before deriving a disclosure, call `VerifyBaseProofAsync` with a trusted verification-method
resolver, or `VerifyBaseProof` with an already trusted issuer key. The sample checks the
issuer's proof using both paths and reads its mandatory pointers with `TryGetProofMetadata`.
Neither call checks that the credential's `issuer` controls the verification method: the resolver,
or the trusted key, decides which methods are trusted. So the sample pins the credential's issuer
to the method it trusts for that issuer, which a holder whose resolver serves several issuers needs to do.
Ordinary presentation verification requires a derived proof.

When a base proof covers mandatory statements, a holder can pass an empty selective pointer list
to `DeriveProof` to reveal just those statements. An issuer can make every statement mandatory by
passing `[""]` as the mandatory pointer list. The cross-stack check uses the sample's public
artifact export to verify both cases.

The holder can derive from a proof set containing independent proofs. The sample selects the
base proof with `DeriveProofById` from a singleton proof array. Supply an exact ID when several BBS
base proofs are present. The reveal carries a single derived proof. BBS derivation does not
reconstruct a proof chain that depends on preceding proof graphs. The holder verification calls
take one proof object, so a holder that receives a set verifies a copy whose `proof` is the chosen
entry and derives from that copy.

Every derived proof keeps the base proof's `id`, so the sample's two presentations carry the same
`id` and a verifier can link them, although they reveal different claims. An issuer can avoid this
`id`-based linkage by issuing the base proof without an `id`. Other proof options, such as
`created`, and mandatory statements can link presentations too (BBS §6.2.4). In this sample both
presentations also share `created` and reveal the mandatory `credentialSubject.id`.

Pass the verifier's expected bytes to `Bbs2023Cryptosuite.VerifyProofWithPresentationHeader`
or set `ProofVerificationOptions.ExpectedPresentationHeader` when using the pipeline.
A successful BBS derived result exposes its authenticated `PresentationHeader`.
Leave the expectation null, or a null array, to read without matching it, or pass an
empty array to require a zero-length header. A configured pipeline expectation applies
to every proof in the document, including a proof without a presentation header.
The application owns header freshness and one-time use.

The holder-binding section shows anonymous holder binding, an experimental API (diagnostic `DPD0001`, suppressed in the sample
with `#pragma warning disable DPD0001`) on the Blind BBS draft-05 profile. The holder creates a secret and a
per-issuance commitment with NetCrypto; the issuer signs over the commitment with the key in the store; the holder
checks the credential with `VerifyHolderBindingBaseProofAsync` and `VerifyHolderBindingBaseProof`, because NetCrypto
2.0.0 gives the issuer no way to verify a blind signature, and presents with `DeriveHolderBindingProof`; the verifier sets
`RequireHolderBinding` with a presentation header, and a baseline presentation then fails with
`HOLDER_BINDING_REQUIRED`. Another holder's state cannot derive. See the README section
"Bind a BBS credential to its holder" for the profile and its limitations.

The pseudonym section is experimental as well (`DPD0001`), on the BBS per-verifier linkability draft-05 profile as
NetCrypto 2.0.0 implements it. The W3C feature is at risk and later drafts changed the proof format, so the API and
its wire profile can change in a minor release. The holder creates a nym secret and a per-issuance commitment with
NetCrypto. The issuer draws fresh entropy for the issuance with `CreatePseudonymIssuerEntropy` and signs over the
commitment with the key in the store (`CreatePseudonymBaseProofAsync`); the base proof carries the entropy to the
holder. The holder checks the credential with `VerifyPseudonymBaseProofAsync` and `VerifyPseudonymBaseProof`, and
derives with `DerivePseudonymProof` for a context. The verifier chooses the context, here its origin as UTF-8 bytes,
and sends it with a fresh presentation header; the verifier sets `ExpectedPseudonymContext` and
`ExpectedPresentationHeader`, or passes the context to `VerifyProofWithPseudonymContext` and compares the result's
`PresentationHeader` with the challenge, which that method does not check. Through the pipeline, the sample reads a
pseudonym only from a document that verified with exactly one proof: a document that fails can still list the
results of its proofs that verified, with their pseudonyms, and a document that verifies can carry several proofs, each
with its own pseudonym. The result's `Pseudonym`
identifies the holder at that verifier only together with its `PseudonymContext`, which the expectation compares, so
never read the pseudonym without requiring the context. A pseudonym does not prove freshness, which is why the header
is required too. The sample's two presentations to verifier A carry the same pseudonym and the one to verifier B
another; A's presentation fails for B with `PSEUDONYM_CONTEXT_MISMATCH`, as does a presentation without a pseudonym.
A second credential, whose
commitment also covers a holder-binding secret (`CreateHolderBindingPseudonymBaseProofAsync`), adds holder binding:
the verifier also sets `RequireHolderBinding` and reads `HolderBindingProven`. That credential was issued with fresh
entropy, so the holder has another pseudonym at verifier A. The raw-key overloads of both issuance methods give the
same `proofValue` as the store for the same key and inputs. See the README section "Pseudonymous BBS presentations"
for the profile and its limitations.

Both optional-feature sections, holder binding and pseudonyms, issue from the sample credential with its
`credentialSubject.id` removed before signing, with no proof `id`, and with only `/issuer` mandatory; the sample checks
that none of their presentations carries a credential, subject or proof `id`. Leaving the subject `id` out of the
mandatory pointers is not enough. Selection keeps every identifier that is not a blank node identifier on the path to a
disclosed claim (VC Data Integrity 1.1 §4.7.14, createInitialSelection: "All non-blank node identifiers in the path of
any JSON Pointer MUST be included in the selection, this includes any root document identifier"), so disclosing `gpa`
alone would disclose the subject's `id`, `did:example:abcdefgh`, with it. That `id`, a credential `id` or a proof `id`
would link the holder's presentations across verifiers whatever the holder binding or the pseudonym (BBS
§6.2.3–6.2.4). The proofs keep `created`, set to midnight UTC so that it is coarse (BBS §6.2.4). The derived proofs
still disclose how many statements the issuer signed and
which of them are revealed (BBS §6.2.1–6.2.2); see "What a pseudonym does not hide" in the repository README.

`VerificationAdmission.cs` demonstrates a deliberately small credential service profile:

| Boundary | Example policy |
| --- | --- |
| Decompressed request body | 32 KiB; host must enforce before buffering, helper checks again before parsing |
| JSON depth | 16 |
| Total JSON values | 2,048 |
| Items in any array | 128 |
| Proofs | One BBS proof object |
| `proofValue` | 16 KiB characters, considerably below the library's 1 MiB format ceiling |
| BBS proof messages | 64 revealed and undisclosed messages combined |
| Concurrent verifications | Two per process, with no in-process waiting queue |
| Context content | Bundled, pinned offline V2 and examples contexts only |

These numbers are example admission limits, not measured latency promises. Benchmark the accepted profile with the deployed native library and hardware before choosing production limits. The `proofValue` limit bounds the number of encoded hidden-message scalars. The BBS provider's message limit counts revealed and hidden messages together before the native call. JSON shape limits address expansion work that happens before the RDF canonicalizer applies its work budget. Apply limits to decompressed data; a `Content-Length` check alone does not suffice. Limit ingress rate and concurrent requests across replicas as well as within each process. Return a rejection or busy response without starting verification when admission fails.

Native BBS verification is synchronous and cannot be cancelled by timing out an awaiting HTTP request. For a hard execution deadline, run verification in bounded worker processes that can be terminated and replaced. Merely abandoning a task leaves the work running. The helper bounds admission and concurrency; it does not promise a hard execution-time bound.

`TryVerify` returns false for admission rejection and true when a verification result is available. An admitted document is accepted only when `result.Verified` is true. This is a work-admission example: the caller must separately establish issuer/key authorization and its presentation/replay policy.

`KnownContexts` checks URI values, not retrieved content. The default offline loader provides the pinned content in this example. If replacing it, use approved immutable context copies or verify approved content hashes, including imported/scoped contexts. A mutable URL allowlist or first-fetch cache is insufficient.

BBS issuance and derivation require document contexts only at the root. Nested `@context` members, even inside literal data, are conservatively refused. With the built-in canonicalizer, pointers address the issuer's original layout. Select an entire JSON literal or qualified value object to disclose it, including its metadata and any null values inside a JSON literal. Use the enclosing literal in place of a selective pointer into its contents. A base proof that already carries a mandatory pointer into a literal must be reissued with the enclosing pointer. For a language map, a pointer to an entry discloses that translation. If all translations must be mandatory and the issuer needs interoperability with older or pinned JavaScript holders, use a mandatory pointer to the whole map. An issuer must reissue older bases whose mandatory child pointer also bound an unselected translation. Some mixed layouts still fail the dataset checks. A holder needs this release to derive from a credential that uses newly supported layouts. Derived proofs preserve the base proof context. Upgrading from older BBS/RDFC wire behavior can require reissuance by the original issuer; a verifier cannot repair a third party's signature.
