using System.Text.Json;
using System.Text.Json.Nodes;
using DataProofsDotnet.DataIntegrity;
using DataProofsDotnet.Rdfc.DataIntegrity;
using DataProofsDotnet.Rdfc.Internal;
using DataProofsDotnet.Rdfc.Tests.TestSupport;
using FluentAssertions;
using NetCid;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Rdfc.Tests;

/// <summary>
/// bbs-2023 conformance against the W3C <c>vc-di-bbs</c> test vectors and the reference
/// implementation's algorithms (PR #42). Before this, the suite signed every N-Quad as a BBS
/// message, used absolute indexes, exposed skolem IRIs in the reveal document and keyed the derived
/// label map by skolem labels: its proofs verified only here. Now the W3C derived-proof vector
/// verifies, the deterministic intermediates (BBS header, label map, indexes, reveal document) equal
/// the vectors', and a reveal made here verifies on the reference verifier (checked out of band with
/// <c>@digitalbazaar/bbs-2023-cryptosuite</c>; see the PR).
/// </summary>
public sealed class Bbs2023ConformanceTests
{
    private const string Vectors = "TestVectors";

    private static JsonElement Vector(string name) => Fx.Json("w3c", "vc-di-bbs", Vectors, name);

    private static (byte[] Sk, byte[] HmacKey) KeyMaterial()
    {
        var keyMaterial = Vector("BBSKeyMaterial.json");
        return (
            Convert.FromHexString(keyMaterial.GetProperty("privateKeyHex").GetString()!),
            Convert.FromHexString(keyMaterial.GetProperty("hmacKeyString").GetString()!));
    }

    /// <summary>The vector's proof options (addProofConfig.json without its @context, which the suite adds).</summary>
    private static DataIntegrityProof VectorOptions()
    {
        var config = Vector("addProofConfig.json");
        return new DataIntegrityProof
        {
            Type = config.GetProperty("type").GetString()!,
            Cryptosuite = config.GetProperty("cryptosuite").GetString()!,
            Created = config.GetProperty("created").GetString()!,
            VerificationMethod = config.GetProperty("verificationMethod").GetString()!,
            ProofPurpose = config.GetProperty("proofPurpose").GetString()!,
        };
    }

    private static string[] Pointers(string name) => JsonSerializer.Deserialize<string[]>(Fx.Text("w3c", "vc-di-bbs", Vectors, name))!;

    private static PublicKeyMaterial VectorPublicKey(string verificationMethod)
    {
        var start = "did:key:".Length;
        return PublicKeyMaterial.FromMultikey(verificationMethod[start..verificationMethod.IndexOf('#')]);
    }

    private static (DataIntegrityProof Proof, JsonElement Unsecured) Split(JsonElement secured)
        => (secured.GetProperty("proof").Deserialize<DataIntegrityProof>(DataProofsJsonOptions.Default)!,
            Fx.Mutate(secured, document => document.Remove("proof")));

    private static async Task<JsonElement> SecuredWindDocAsync(Bbs2023Cryptosuite suite, byte[] sk, byte[] hmacKey)
    {
        var baseProof = await suite.CreateBaseProofAsync(Vector("windDoc.json"), VectorOptions(), sk, hmacKey, Pointers("windMandatory.json"));
        return Fx.Mutate(Vector("windDoc.json"), document => document["proof"] = JsonSerializer.SerializeToNode(baseProof, DataProofsJsonOptions.Default));
    }

    // ------------------------------------------------------------------ the W3C vectors

    [BbsFact]
    public async Task PublishedBaseProof_VerifiesWithTrustedKeyAndAuthorizedResolver()
    {
        var document = Vector("addSignedSDBase.json");
        var (proof, _) = Split(document);
        var key = VectorPublicKey(proof.VerificationMethod!);
        var suite = new Bbs2023Cryptosuite();
        var options = new ProofVerificationOptions { ExpectedProofPurpose = ProofPurposes.AssertionMethod };
        var resolver = BaseProofResolver(proof, key, ProofPurposes.AssertionMethod);

        suite.VerifyBaseProof(document, key, options).Verified.Should().BeTrue();
        var resolved = await suite.VerifyBaseProofAsync(document, resolver, options);
        resolved.Verified.Should().BeTrue();
        resolved.ProofResults.Single().PresentationHeader.Should().BeNull();

        var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023());
        pipeline.Verify(document, key).ProofResults.Single().Problems.Single().Reason
            .Should().Be(ProofProblemCodes.UnexpectedProofKind);
        var derived = Vector("derivedRevealDocument.json");
        pipeline.Verify(derived, key).Verified.Should().BeTrue();
        suite.VerifyBaseProof(derived, key).ProofResults.Single().Problems.Single().Reason
            .Should().Be(ProofProblemCodes.UnexpectedProofKind);
    }

    [BbsFact]
    public async Task BaseProof_RequiresTheResolvedKeyAndControllerAuthorization()
    {
        var document = Vector("addSignedSDBase.json");
        var (proof, _) = Split(document);
        var key = VectorPublicKey(proof.VerificationMethod!);
        using var other = new DefaultKeyGenerator().Generate(KeyType.Bls12381G2);
        var otherKey = PublicKeyMaterial.FromRaw(KeyType.Bls12381G2, other.PublicKey);
        var suite = new Bbs2023Cryptosuite();

        var resolved = await suite.VerifyBaseProofAsync(
            document, BaseProofResolver(proof, otherKey, ProofPurposes.AssertionMethod));
        resolved.ProofResults.Single().Problems.Single().Should().Match<ProofProblem>(problem =>
            problem.Code == ProofProblemCodes.InvalidVerificationMethod
            && problem.Message == "The base proof's embedded key does not match the verification method key.");
        suite.VerifyBaseProof(document, otherKey).Verified.Should().BeFalse();

        var unauthorized = await suite.VerifyBaseProofAsync(
            document, BaseProofResolver(proof, key, ProofPurposes.Authentication));
        unauthorized.ProofResults.Single().Problems.Single().Should().Match<ProofProblem>(problem =>
            problem.Code == ProofProblemCodes.InvalidVerificationMethod
            && problem.Message!.Contains("does not authorize"));
    }

    [BbsTheory]
    [InlineData(true)]
    [InlineData(false)]
    public void BaseProof_BindsBothGroupsOfStatements(bool mandatory)
    {
        var document = Vector("addSignedSDBase.json");
        var (proof, _) = Split(document);
        var key = VectorPublicKey(proof.VerificationMethod!);
        var changed = Fx.Mutate(document, node =>
        {
            if (mandatory)
            {
                node["credentialSubject"]!["sailNumber"] = "Earth102";
            }
            else
            {
                node["credentialSubject"]!["boards"]![1]!["brand"] = "Kihei";
            }
        });

        new Bbs2023Cryptosuite().VerifyBaseProof(changed, key).ProofResults.Single().Problems.Single().Reason
            .Should().Be(ProofProblemCodes.CryptographicVerificationFailed);
    }

    [BbsFact]
    public async Task BaseProof_AppliesPurposeExpiryAndPresentationHeaderPolicies()
    {
        var suite = new Bbs2023Cryptosuite();
        var (secret, hmacKey) = KeyMaterial();
        var options = VectorOptions() with { Expires = "2030-01-02T00:00:00Z" };
        var unsecured = Vector("windDoc.json");
        var proof = await suite.CreateBaseProofAsync(
            unsecured, options, secret, hmacKey, Pointers("windMandatory.json"));
        var signed = Fx.Mutate(unsecured, node =>
            node["proof"] = JsonSerializer.SerializeToNode(proof, DataProofsJsonOptions.Default));
        var key = VectorPublicKey(proof.VerificationMethod!);
        var expiry = DateTimeOffset.Parse(options.Expires, System.Globalization.CultureInfo.InvariantCulture);
        var at = new ProofVerificationOptions
        {
            ExpectedProofPurpose = ProofPurposes.AssertionMethod,
            VerificationTime = expiry.AddTicks(-1),
        };

        suite.VerifyBaseProof(signed, key, at).Verified.Should().BeTrue();
        suite.VerifyBaseProof(signed, key, at with { VerificationTime = expiry })
            .ProofResults.Single().Problems.Single().Reason.Should().Be(ProofProblemCodes.ProofExpired);
        suite.VerifyBaseProof(signed, key, at with { ExpectedProofPurpose = ProofPurposes.Authentication })
            .ProofResults.Single().Problems.Single().Message.Should().Contain("does not match the expected");
        suite.VerifyBaseProof(signed, key, at with { ExpectedPresentationHeader = [] })
            .ProofResults.Single().Problems.Single().Reason.Should().Be(ProofProblemCodes.PresentationHeaderMismatch);
    }

    [Fact]
    public void BaseAndDerivedProofMetadata_ReadsSupportedVectorsWithoutBbs()
    {
        var (baseProof, _) = Split(Vector("addSignedSDBase.json"));
        var (derivedProof, _) = Split(Vector("derivedRevealDocument.json"));

        Bbs2023Cryptosuite.TryGetProofMetadata(baseProof.ProofValue!, out var original).Should().BeTrue();
        original!.Kind.Should().Be(Bbs2023ProofKind.Base);
        original.MandatoryPointers.Should().Equal(Pointers("windMandatory.json"));
        ((IList<string>)original.MandatoryPointers).Invoking(pointers => pointers[0] = "/other")
            .Should().Throw<NotSupportedException>();

        Bbs2023Cryptosuite.TryGetProofMetadata(derivedProof.ProofValue!, out var presentation).Should().BeTrue();
        presentation!.Kind.Should().Be(Bbs2023ProofKind.Derived);
        presentation.MandatoryPointers.Should().BeEmpty();

        Bbs2023Cryptosuite.TryGetProofMetadata("u2V0C", out var absent).Should().BeFalse();
        absent.Should().BeNull();
        Bbs2023Cryptosuite.TryGetProofMetadata("not a proof", out absent).Should().BeFalse();
        absent.Should().BeNull();
        Bbs2023Cryptosuite.TryGetProofMetadata(null, out absent).Should().BeFalse();
        absent.Should().BeNull();

        Bbs2023Cryptosuite.TryGetProofMetadata(WithTrailingCborItem(baseProof.ProofValue!), out absent)
            .Should().BeFalse();
        absent.Should().BeNull();
        Bbs2023Cryptosuite.TryGetProofMetadata(WithTrailingCborItem(derivedProof.ProofValue!), out absent)
            .Should().BeFalse();
        absent.Should().BeNull();
    }

    [BbsFact]
    public void BaseProof_RejectsTrailingCborAndPreservesCallerCancellation()
    {
        var baseDocument = Vector("addSignedSDBase.json");
        var (baseProof, _) = Split(baseDocument);
        var key = VectorPublicKey(baseProof.VerificationMethod!);
        var extraItem = Fx.Mutate(baseDocument,
            node => node["proof"]!["proofValue"] = WithTrailingCborItem(baseProof.ProofValue!));

        new Bbs2023Cryptosuite().VerifyBaseProof(extraItem, key)
            .ProofResults.Single().Problems.Single().Message.Should().Be("The proofValue is not a valid bbs-2023 base proof.");

        var canceled = new OperationCanceledException("The caller canceled the validation.");
        var suite = new Bbs2023Cryptosuite(new DuringCanonicalizer(() => throw canceled));
        Action verify = () => suite.VerifyBaseProof(baseDocument, key);
        verify.Should().Throw<OperationCanceledException>().Which.Should().BeSameAs(canceled);
    }

    private static string WithTrailingCborItem(string proofValue)
    {
        Multibase.TryDecode(proofValue, out var bytes, out _).Should().BeTrue();
        return Multibase.Encode([.. bytes!, 0x00], MultibaseEncoding.Base64Url);
    }

    private static StaticVerificationMethodResolver BaseProofResolver(
        DataIntegrityProof proof, PublicKeyMaterial key, string relationship)
        => new([new ResolvedVerificationMethod
        {
            Id = proof.VerificationMethod!,
            Controller = proof.VerificationMethod!.Split('#')[0],
            PublicKey = key,
            Relationships = new HashSet<string> { relationship },
        }]);

    // The proof result of each holder API, VerifyBaseProof with the trusted key and VerifyBaseProofAsync with an
    // authorizing resolver, each from a suite of its own.
    private static async Task<ProofVerificationResult[]> HolderResults(
        JsonElement secured, Func<Bbs2023Cryptosuite>? suite = null)
    {
        suite ??= () => new Bbs2023Cryptosuite();
        var (proof, _) = Split(secured);
        var key = VectorPublicKey(proof.VerificationMethod!);
        var direct = suite().VerifyBaseProof(secured, key);
        var resolved = await suite().VerifyBaseProofAsync(
            secured, BaseProofResolver(proof, key, ProofPurposes.AssertionMethod));
        return [.. new[] { direct, resolved }.Select(result => result.ProofResults.Should().ContainSingle().Subject)];
    }

    private static string WithMandatoryPointers(string proofValue, IReadOnlyList<string> pointers)
    {
        var components = Bbs2023ProofValue.ParseBaseProof(proofValue);
        return Bbs2023ProofValue.SerializeBaseProof(
            components.BbsSignature, components.BbsHeader, components.PublicKey, components.HmacKey, pointers);
    }

    private static JsonElement WithStoredMandatoryPointers(JsonElement secured, IReadOnlyList<string> pointers)
        => Fx.Mutate(secured, node => node["proof"]!["proofValue"] =
            WithMandatoryPointers(node["proof"]!["proofValue"]!.GetValue<string>(), pointers));

    [BbsTheory]
    [InlineData("created")]
    [InlineData("expires")]
    public async Task StoredBaseWithInvalidTimestamp_IsRefusedByBothHolderVerifiers(string member)
    {
        // PR #89 review: a base that holder verification accepts must not then fail derivation on a timestamp.
        // The fixtures are genuine signatures by an earlier issuer; the W3C base vector is the control.
        foreach (var control in await HolderResults(Vector("addSignedSDBase.json")))
        {
            control.Verified.Should().BeTrue();
        }

        var signedBase = Fx.Json("constructed", "bbs-2023-input-validation", $"base-invalid-{member}.json");
        foreach (var result in await HolderResults(signedBase))
        {
            result.Verified.Should().BeFalse();
            var problem = result.Problems.Should().ContainSingle().Subject;
            problem.Code.Should().Be(ProofProblemCodes.ProofVerificationError);
            problem.Message.Should().Be($"The proof '{member}' is not a valid dateTimeStamp.");
        }
    }

    [BbsFact]
    public async Task StoredBaseWithNonCanonicalMandatoryIndex_IsRefusedByBothHolderVerifiers()
    {
        // Derivation refuses this stored base (issue #72), so holder verification refuses it too.
        var signedBase = Fx.Json("constructed", "bbs-2023-input-validation", "base-legacy-array-index.json");
        foreach (var result in await HolderResults(signedBase))
        {
            result.Verified.Should().BeFalse();
            result.Problems.Should().ContainSingle().Which.Code.Should().Be(ProofProblemCodes.ProofTransformationError);
        }
    }

    [BbsTheory]
    [InlineData("base document", "typed")]
    [InlineData("base document", "wrapper with a data-loss cause")]
    [InlineData("base document", "wrapper")]
    [InlineData("proof configuration", "typed")]
    [InlineData("proof configuration", "wrapper with a data-loss cause")]
    [InlineData("proof configuration", "wrapper")]
    public async Task BaseProof_ReportsDataLossOnlyForTheCanonicalizersTypedFailure(string input, string shape)
    {
        // PR #89 review, as for a derived proof (PR #86): a JsonLdDataLossException is the canonicalizer's data-loss
        // signal. A ProofGenerationException the caller's canonicalizer throws, whatever its cause, is an unexpected
        // failure and says nothing about the credential.
        var canonicalizers = new List<JsonLdFaultingCanonicalizer>();
        var results = await HolderResults(Vector("addSignedSDBase.json"), () =>
        {
            var canonicalizer = new JsonLdFaultingCanonicalizer((document, call) =>
                document.TryGetProperty("cryptosuite", out _) == (input == "proof configuration")
                    ? CanonicalizerFault(shape)
                    : null);
            canonicalizers.Add(canonicalizer);
            return new Bbs2023Cryptosuite(canonicalizer);
        });

        canonicalizers.Select(canonicalizer => canonicalizer.Thrown).Should().Equal(1, 1);
        foreach (var result in results)
        {
            result.Verified.Should().BeFalse();
            var problem = result.Problems.Should().ContainSingle().Subject;
            problem.Reason.Should().BeNull();
            if (shape == "typed")
            {
                problem.Code.Should().Be(ProofProblemCodes.DataLossDetectionError);
            }
            else
            {
                problem.Code.Should().Be(ProofProblemCodes.ProofVerificationError);
                problem.Message.Should().Be("Verification failed unexpectedly (ProofGenerationException).");
            }
        }
    }

    [BbsTheory]
    [InlineData(nameof(IRdfCanonicalizer.CanonicalizeNQuads), "typed")]
    [InlineData(nameof(IRdfCanonicalizer.CanonicalizeNQuads), "wrapper with a data-loss cause")]
    [InlineData(nameof(IRdfCanonicalizer.CanonicalizeNQuadsToMap), "typed")]
    [InlineData(nameof(IRdfCanonicalizer.CanonicalizeNQuadsToMap), "wrapper with a data-loss cause")]
    [InlineData(nameof(IRdfCanonicalizer.CanonicalizeNQuads), "plain")]
    [InlineData(nameof(IRdfCanonicalizer.CanonicalizeNQuadsToMap), "plain")]
    public async Task BaseProof_ClassifiesEachCanonicalizerMethodsFailureAlike(string method, string shape)
    {
        // Base verification calls all three canonicalizer methods; each is the caller's code.
        var results = await HolderResults(Vector("addSignedSDBase.json"),
            () => new Bbs2023Cryptosuite(new NQuadsFaultingCanonicalizer(method, CanonicalizerFault(shape))));

        foreach (var result in results)
        {
            var problem = result.Problems.Should().ContainSingle().Subject;
            switch (shape)
            {
                case "typed":
                    problem.Code.Should().Be(ProofProblemCodes.DataLossDetectionError);
                    break;
                case "plain":
                    problem.Code.Should().Be(ProofProblemCodes.ProofTransformationError);
                    break;
                default:
                    problem.Message.Should().Be("Verification failed unexpectedly (ProofGenerationException).");
                    break;
            }
        }
    }

    [BbsTheory]
    [InlineData(false)]
    [InlineData(true)]
    public void BaseProof_ReportsAProvidersFailureAsUnexpected(bool typed)
    {
        // The BBS provider is caller code too, and is called after both canonicalizations.
        var document = Vector("addSignedSDBase.json");
        var (proof, _) = Split(document);
        var fault = CanonicalizerFault(typed ? "typed" : "wrapper with a data-loss cause");
        var suite = new Bbs2023Cryptosuite(canonicalizer: null, new ThrowingVerifyBbs(fault));

        suite.VerifyBaseProof(document, VectorPublicKey(proof.VerificationMethod!)).ProofResults.Single().Problems
            .Should().ContainSingle().Which.Message.Should().Be($"Verification failed unexpectedly ({fault.GetType().Name}).");
    }

    private static Exception CanonicalizerFault(string shape) => shape switch
    {
        "typed" => new JsonLdDataLossException("caller canonicalizer"),
        "wrapper with a data-loss cause" => new ProofGenerationException(
            "caller canonicalizer", new JsonLdDataLossException("caller canonicalizer")),
        "wrapper" => new ProofGenerationException("caller canonicalizer"),
        "plain" => new RdfCanonicalizationException("caller canonicalizer"),
        _ => throw new ArgumentOutOfRangeException(nameof(shape)),
    };

    [Theory]
    [InlineData("/a~01", "a~1")]
    [InlineData("/a~02b", "a~2b")]
    [InlineData("/~1~0", "/~")]
    public void JsonPointer_DecodesTheTwoEscapes(string pointer, string token)
        => JsonPointer.Parse(pointer).Should().Equal(token);

    [Theory]
    [InlineData("/a~")]
    [InlineData("/a~2")]
    [InlineData("/~")]
    [InlineData("/a~x/b")]
    [InlineData("/b/a~")]
    [InlineData("/a~~0")]
    public void JsonPointer_RefusesAnyOtherTilde(string pointer)
        => FluentActions.Invoking(() => JsonPointer.Parse(pointer)).Should().ThrowExactly<ArgumentException>()
            .WithMessage($"JSON Pointer '{pointer}' has a '~' that is not '~0' or '~1'.*");

    [Theory]
    [InlineData("/a~", false)]
    [InlineData("/a~2", false)]
    [InlineData("a", false)]
    [InlineData("/a~02b", true)]
    public void BaseProofMetadata_RequiresRfc6901Escapes(string pointer, bool parses)
    {
        // PR #89 review: a successful metadata result holds pointers an RFC 6901 consumer accepts.
        var (proof, _) = Split(Vector("addSignedSDBase.json"));

        Bbs2023Cryptosuite.TryGetProofMetadata(WithMandatoryPointers(proof.ProofValue!, [pointer]), out var metadata)
            .Should().Be(parses);
        if (parses)
        {
            metadata!.MandatoryPointers.Should().Equal(pointer);
        }
        else
        {
            metadata.Should().BeNull();
        }
    }

    [BbsFact]
    public async Task PointerWithAnInvalidEscape_IsRefusedAtEveryBbsBoundary()
    {
        // '/credentialSubject/a~2' used to select a member literally named "a~2". RFC 6901 allows only ~0 and ~1, so
        // that member's pointer is '/credentialSubject/a~02'. Each refusal has that valid pointer as its control.
        var (sk, hmacKey) = KeyMaterial();
        var suite = new Bbs2023Cryptosuite();
        var document = Fx.Mutate(Vector("windDoc.json"), node => node["credentialSubject"]!["a~2"] = "tilde");
        string[] mandatory = [.. Pointers("windMandatory.json"), "/credentialSubject/a~02"];
        Task<DataIntegrityProof> Issue(params string[] pointers)
            => suite.CreateBaseProofAsync(document, VectorOptions(), sk, hmacKey, pointers);
        JsonElement Secured(DataIntegrityProof proof)
            => Fx.Mutate(document, node => node["proof"] = JsonSerializer.SerializeToNode(proof, DataProofsJsonOptions.Default));

        // Issuance.
        var withMember = Secured(await Issue(mandatory));
        (await FluentActions.Awaiting(() => Issue([.. Pointers("windMandatory.json"), "/credentialSubject/a~2"]))
            .Should().ThrowAsync<ProofGenerationException>()).WithMessage("A mandatory pointer is invalid.");

        // Derivation, selective pointer.
        var optional = Secured(await Issue(Pointers("windMandatory.json")));
        suite.DeriveProof(optional, ["/credentialSubject/a~02"], new byte[4]).ValueKind.Should().Be(JsonValueKind.Object);
        FluentActions.Invoking(() => suite.DeriveProof(optional, ["/credentialSubject/a~2"], new byte[4]))
            .Should().Throw<ProofGenerationException>().WithMessage("A selective pointer is invalid.");

        // A stored mandatory pointer. The signature binds the statements, not the pointer, so this re-encoded base
        // carries a genuine signature.
        string[] invalid = [.. Pointers("windMandatory.json"), "/credentialSubject/a~2"];
        var stored = WithStoredMandatoryPointers(withMember, invalid);
        foreach (var control in await HolderResults(withMember))
        {
            control.Verified.Should().BeTrue();
        }

        foreach (var result in await HolderResults(stored))
        {
            var problem = result.Problems.Should().ContainSingle().Subject;
            problem.Code.Should().Be(ProofProblemCodes.ProofVerificationError);
            problem.Message.Should().Be("The proofValue is not a valid bbs-2023 base proof.");
        }

        suite.DeriveProof(withMember, Pointers("windSelective.json"), new byte[4]).ValueKind.Should().Be(JsonValueKind.Object);
        FluentActions.Invoking(() => suite.DeriveProof(stored, Pointers("windSelective.json"), new byte[4]))
            .Should().Throw<ProofGenerationException>().WithMessage("The base proof carries an invalid mandatory pointer.");
        Bbs2023Cryptosuite.TryGetProofMetadata(Split(stored).Proof.ProofValue, out _).Should().BeFalse();
    }

    [BbsFact]
    public async Task BaseProof_BindsTheMandatoryStatementsNotThePointerList()
    {
        // PR #89 review: the BBS header binds the hash of the mandatory statements. The pointer strings and their
        // order are not signed: a list that selects the same statements verifies, and a list that selects fewer or
        // more does not. The metadata verifies nothing and reports each list as the proof value gives it.
        var document = Vector("addSignedSDBase.json");
        var pointers = Pointers("windMandatory.json");
        var cases = new (string Name, string[] Pointers, bool Verifies)[]
        {
            ("reordered", [.. pointers.Reverse()], true),
            ("with a duplicate", [.. pointers, pointers[0]], true),
            ("missing one", pointers[1..], false),
            ("with another statement", [.. pointers, "/credentialSubject/sails/0"], false),
        };

        foreach (var (name, list, verifies) in cases)
        {
            var stored = WithStoredMandatoryPointers(document, list);
            foreach (var result in await HolderResults(stored))
            {
                result.Verified.Should().Be(verifies, name);
                if (!verifies)
                {
                    result.Problems.Should().ContainSingle().Which.Reason
                        .Should().Be(ProofProblemCodes.CryptographicVerificationFailed, name);
                }
            }

            Bbs2023Cryptosuite.TryGetProofMetadata(Split(stored).Proof.ProofValue, out var metadata)
                .Should().BeTrue(name);
            metadata!.MandatoryPointers.Should().Equal(list, name);
        }
    }

    [BbsTheory]
    [InlineData(0, false)]
    [InlineData(1, false)]
    [InlineData(2, false)]
    [InlineData(3, false)]
    [InlineData(1, true)]
    public async Task BaseProof_ReadsACanonicalizationFailureAsIssuanceDoes(int failingCall, bool typed)
    {
        // PR #89 adversarial passes: base verification reads a custom canonicalizer's RdfCanonicalizationException as
        // issuance and derivation read it. A failure to canonicalize the skolemized document, the second call, is data
        // loss; on the other calls it fails the transformation. Its JsonLdDataLossException is data loss.
        Exception fault = typed
            ? new JsonLdDataLossException("caller canonicalizer")
            : new RdfCanonicalizationException("caller canonicalizer");
        var canonicalizers = new List<JsonLdFaultingCanonicalizer>();
        var results = await HolderResults(Vector("addSignedSDBase.json"), () =>
        {
            var canonicalizer = new JsonLdFaultingCanonicalizer((_, call) => call == failingCall ? fault : null);
            canonicalizers.Add(canonicalizer);
            return new Bbs2023Cryptosuite(canonicalizer);
        });

        canonicalizers.Select(canonicalizer => canonicalizer.Thrown).Should().Equal(1, 1);
        foreach (var result in results)
        {
            result.Problems.Should().ContainSingle().Which.Code.Should().Be(typed || failingCall == 1
                ? ProofProblemCodes.DataLossDetectionError
                : ProofProblemCodes.ProofTransformationError);
        }
    }

    [BbsTheory]
    [InlineData("/credentialSubject/a~2", true)]
    [InlineData("credentialSubject", true)]
    [InlineData("/credentialSubject/unknown", false)]
    public async Task StoredMandatoryPointer_OutsideRfc6901IsAMalformedProofValue(string pointer, bool malformed)
    {
        // PR #89 adversarial pass: base verification and the metadata API read the same proof value alike. A pointer
        // RFC 6901 does not allow makes it malformed; a well-formed pointer the document lacks fails the transformation.
        var stored = WithStoredMandatoryPointers(Vector("addSignedSDBase.json"), [.. Pointers("windMandatory.json"), pointer]);

        foreach (var result in await HolderResults(stored))
        {
            var problem = result.Problems.Should().ContainSingle().Subject;
            problem.Code.Should().Be(malformed ? ProofProblemCodes.ProofVerificationError : ProofProblemCodes.ProofTransformationError);
            if (malformed)
            {
                problem.Message.Should().Be("The proofValue is not a valid bbs-2023 base proof.");
            }
        }

        Bbs2023Cryptosuite.TryGetProofMetadata(Split(stored).Proof.ProofValue, out _).Should().Be(!malformed);
    }

    [BbsTheory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(0)]
    public async Task BaseDocumentWithAProofArray_IsRefusedByHolderVerification(int proofs)
    {
        // PR #89 adversarial pass: the holder APIs verify one base proof object and refuse a proof array, which the
        // pipeline would verify proof by proof. The W3C base vector, as given, verifies elsewhere. Derivation selects
        // a base proof from a set (issue #69), so its expectations are in the next test (PR #90 review).
        var (arrayed, proof, key) = ArrayedBase(proofs);
        var suite = new Bbs2023Cryptosuite();

        var results = new[]
        {
            suite.VerifyBaseProof(arrayed, key),
            await suite.VerifyBaseProofAsync(arrayed, BaseProofResolver(proof, key, ProofPurposes.AssertionMethod)),
        };

        foreach (var result in results)
        {
            result.Verified.Should().BeFalse();
            result.ProofResults.Should().BeEmpty();
            var problem = result.Problems.Should().ContainSingle().Subject;
            problem.Code.Should().Be(ProofProblemCodes.ProofVerificationError);
            problem.Message.Should().Be("The secured base document must carry a single proof object.");
        }
    }

    [BbsTheory]
    [InlineData(1, null)]
    [InlineData(2, "The secured base document carries multiple matching bbs-2023 base proofs. Specify a unique proof id.")]
    [InlineData(0, "The secured base document must carry a proof object or a nonempty proof array.")]
    public void BaseDocumentWithAProofArray_DerivesFromAUniqueBaseProof(int proofs, string? refusal)
    {
        // The documents of the previous test, given to DeriveProof: a singleton set derives, two copies of the base
        // proof are ambiguous, and a scalar proof member is not a proof object or a set (PR #90 review).
        var (arrayed, _, _) = ArrayedBase(proofs);
        var derive = () => new Bbs2023Cryptosuite().DeriveProof(arrayed, Pointers("windSelective.json"), new byte[4]);

        if (refusal is null)
        {
            var proof = derive.Should().NotThrow().Subject.GetProperty("proof");
            Bbs2023Cryptosuite.TryGetProofMetadata(proof.GetProperty("proofValue").GetString(), out var metadata)
                .Should().BeTrue();
            metadata!.Kind.Should().Be(Bbs2023ProofKind.Derived);
        }
        else
        {
            derive.Should().Throw<ProofGenerationException>().WithMessage(refusal);
        }
    }

    // The W3C base vector with its proof member replaced: by a set of that many copies of its base proof, or, for
    // zero, by a value that is neither an object nor an array.
    private static (JsonElement Arrayed, DataIntegrityProof Proof, PublicKeyMaterial Key) ArrayedBase(int proofs)
    {
        var secured = Vector("addSignedSDBase.json");
        var (proof, _) = Split(secured);
        var arrayed = Fx.Mutate(secured, node => node["proof"] = proofs == 0
            ? JsonValue.Create(proof.ProofValue)
            : new JsonArray([.. Enumerable.Range(0, proofs).Select(_ => node["proof"]!.DeepClone())]));
        return (arrayed, proof, VectorPublicKey(proof.VerificationMethod!));
    }

    [BbsFact]
    public void DeriveProof_RefusesABaseProofValueWithTrailingCbor()
    {
        // PR #89 adversarial pass: base verification refuses bytes after the CBOR array, so derivation does too.
        var secured = Vector("addSignedSDBase.json");
        var (proof, _) = Split(secured);
        var trailing = Fx.Mutate(secured, node => node["proof"]!["proofValue"] = WithTrailingCborItem(proof.ProofValue!));
        var suite = new Bbs2023Cryptosuite();

        suite.DeriveProof(secured, Pointers("windSelective.json"), new byte[4]).ValueKind.Should().Be(JsonValueKind.Object);
        FluentActions.Invoking(() => suite.DeriveProof(trailing, Pointers("windSelective.json"), new byte[4]))
            .Should().Throw<ProofGenerationException>().WithMessage("The base proofValue is not a valid bbs-2023 base proof.");
    }

    [Fact]
    public async Task HolderApis_ThrowForANullArgumentAndADisposedDocument()
    {
        // The documented exceptions (PR #89 adversarial pass). The async API throws for a null resolver before it
        // returns a task, as the pipeline does, and faults the task for a disposed document.
        var secured = Vector("addSignedSDBase.json");
        var (proof, _) = Split(secured);
        var key = VectorPublicKey(proof.VerificationMethod!);
        var resolver = BaseProofResolver(proof, key, ProofPurposes.AssertionMethod);
        var suite = new Bbs2023Cryptosuite();

        FluentActions.Invoking(() => suite.VerifyBaseProof(secured, null!))
            .Should().Throw<ArgumentNullException>().WithParameterName("verificationMethodKey");
        Action nullResolver = () => _ = suite.VerifyBaseProofAsync(secured, null!);
        nullResolver.Should().Throw<ArgumentNullException>().WithParameterName("resolver");

        var document = JsonDocument.Parse(secured.GetRawText());
        var disposed = document.RootElement;
        document.Dispose();
        FluentActions.Invoking(() => suite.VerifyBaseProof(disposed, key)).Should().Throw<ObjectDisposedException>();
        Task<DocumentVerificationResult>? task = null;
        Action start = () => task = suite.VerifyBaseProofAsync(disposed, resolver);
        start.Should().NotThrow();
        await FluentActions.Awaiting(() => task!).Should().ThrowAsync<ObjectDisposedException>();
    }

    [BbsFact]
    public void RepeatedStoredPointer_IsSelectedOnce()
    {
        // PR #89 adversarial pass: a stored base can repeat a mandatory pointer as often as its proofValue allows, and
        // every selection copied what it addresses, before any signature check: 20,000 copies of one pointer to a
        // 50 KB value allocated about 6 GB at derivation in 2.1.0. Each distinct pointer is now selected once. The
        // document is changed, so neither call succeeds; the bound is on the work before the signature check.
        var secured = Vector("addSignedSDBase.json");
        var (proof, _) = Split(secured);
        var key = VectorPublicKey(proof.VerificationMethod!);
        var repeated = Fx.Mutate(secured, node =>
        {
            node["n"] = new string('x', 50_000);
            node["proof"]!["proofValue"] = WithMandatoryPointers(proof.ProofValue!, [.. Enumerable.Repeat("/n", 20_000)]);
        });
        var suite = new Bbs2023Cryptosuite();

        var before = GC.GetAllocatedBytesForCurrentThread();
        var result = suite.VerifyBaseProof(repeated, key);
        var verifying = GC.GetAllocatedBytesForCurrentThread() - before;
        before = GC.GetAllocatedBytesForCurrentThread();
        var derivation = Record.Exception(() => suite.DeriveProof(repeated, ["/n"], new byte[4]));
        var deriving = GC.GetAllocatedBytesForCurrentThread() - before;

        result.ProofResults.Should().ContainSingle().Which.Problems.Should().ContainSingle()
            .Which.Reason.Should().Be(ProofProblemCodes.CryptographicVerificationFailed);
        derivation.Should().BeOfType<ProofGenerationException>()
            .Which.Message.Should().StartWith("The base proof's BBS header does not match");
        verifying.Should().BeLessThan(512L * 1024 * 1024);
        deriving.Should().BeLessThan(512L * 1024 * 1024);
    }

    [BbsFact]
    public async Task APassThroughCanonicalizer_GetsTheSameDataLossAtIssuanceDerivationAndBaseVerification()
    {
        // PR #89 adversarial pass 2: a custom canonicalizer takes the compact skolemization path, which cannot
        // canonicalize this document's skolemized form (an aliased @value). Issuance and derivation refuse it as data
        // loss, so base verification reports data loss too. The built-in canonicalizer issues and verifies it.
        var document = Fx.Mutate(Vector("windDoc.json"), node =>
        {
            ((JsonArray)node["@context"]!)[1]!["val"] = "@value";
            node["credentialSubject"]!["measure"] = new JsonObject { ["val"] = 5 };
        });
        var (sk, hmacKey) = KeyMaterial();
        var builtIn = new Bbs2023Cryptosuite();
        var proof = await builtIn.CreateBaseProofAsync(document, VectorOptions(), sk, hmacKey, Pointers("windMandatory.json"));
        var secured = Fx.Mutate(document, node => node["proof"] = JsonSerializer.SerializeToNode(proof, DataProofsJsonOptions.Default));
        Bbs2023Cryptosuite PassThrough() => new(new DuringCanonicalizer(() => { }));

        foreach (var control in await HolderResults(secured))
        {
            control.Verified.Should().BeTrue();
        }

        (await FluentActions.Awaiting(() => PassThrough().CreateBaseProofAsync(
                document, VectorOptions(), sk, hmacKey, Pointers("windMandatory.json")))
            .Should().ThrowAsync<ProofGenerationException>()).Which.InnerException.Should().BeOfType<JsonLdDataLossException>();
        FluentActions.Invoking(() => PassThrough().DeriveProof(secured, Pointers("windSelective.json"), new byte[4]))
            .Should().Throw<ProofGenerationException>().Which.InnerException.Should().BeOfType<JsonLdDataLossException>();
        foreach (var result in await HolderResults(secured, PassThrough))
        {
            result.Problems.Should().ContainSingle().Which.Code.Should().Be(ProofProblemCodes.DataLossDetectionError);
        }
    }

    [BbsTheory]
    [InlineData("typed")]
    [InlineData("wrapper with a data-loss cause")]
    [InlineData("wrapper")]
    [InlineData("plain")]
    public async Task BaseProof_ClassifiesWhatTheCanonicalizersMapThrowsWhenRead(string shape)
    {
        // PR #89 adversarial pass 2: the map CanonicalizeNQuadsToMap returns is the caller's code too. What reading it
        // throws is classified as what the method throws.
        var results = await HolderResults(Vector("addSignedSDBase.json"),
            () => new Bbs2023Cryptosuite(new LazyMapCanonicalizer(CanonicalizerFault(shape))));

        foreach (var result in results)
        {
            var problem = result.Problems.Should().ContainSingle().Subject;
            switch (shape)
            {
                case "typed":
                    problem.Code.Should().Be(ProofProblemCodes.DataLossDetectionError);
                    break;
                case "plain":
                    problem.Code.Should().Be(ProofProblemCodes.ProofTransformationError);
                    break;
                default:
                    problem.Message.Should().Be("Verification failed unexpectedly (ProofGenerationException).");
                    break;
            }
        }
    }

    [BbsFact]
    public void DerivedProofValue_WithTrailingCbor_IsRefusedByVerificationAndMetadataAlike()
    {
        // PR #89 review 2: ordinary verification and the metadata API agree on what a derived proof value is: one CBOR
        // array with nothing after it. The vector, as published, verifies and parses.
        var reveal = Vector("derivedRevealDocument.json");
        var (proof, unsecured) = Split(reveal);
        var key = VectorPublicKey(proof.VerificationMethod!);
        var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023());
        var suite = new Bbs2023Cryptosuite();
        var trailing = proof with { ProofValue = WithTrailingCborItem(proof.ProofValue!) };
        var trailingReveal = Fx.Mutate(reveal, node => node["proof"]!["proofValue"] = trailing.ProofValue);

        suite.VerifyProof(unsecured, proof, key).Verified.Should().BeTrue();
        pipeline.Verify(reveal, key).Verified.Should().BeTrue();
        Bbs2023Cryptosuite.TryGetProofMetadata(proof.ProofValue, out _).Should().BeTrue();

        foreach (var result in new[] { suite.VerifyProof(unsecured, trailing, key), pipeline.Verify(trailingReveal, key).ProofResults.Single() })
        {
            var problem = result.Problems.Should().ContainSingle().Subject;
            problem.Code.Should().Be(ProofProblemCodes.ProofVerificationError);
            problem.Message.Should().Be("The proofValue is not a valid bbs-2023 derived proof.");
        }

        Bbs2023Cryptosuite.TryGetProofMetadata(trailing.ProofValue, out var metadata).Should().BeFalse();
        metadata.Should().BeNull();
    }

    public static TheoryData<string> DocumentsThePipelineRefusesFirst() => new()
    {
        "a JSON array",
        "default",
        "a duplicate proof member",
        "a duplicate proof member, the array first",
        "an escaped lone surrogate in a member name",
        "nesting deeper than the input check allows",
    };

    [BbsTheory]
    [MemberData(nameof(DocumentsThePipelineRefusesFirst))]
    public async Task ProofArrayCheck_LeavesTheDocumentsThePipelineRefusesToThePipeline(string shape)
    {
        // PR #89 adversarial pass 2: the holder APIs' single-proof check runs the input check only when the proof member
        // is not an object. Each document here also carries a proof array, and still gets the pipeline's own result.
        var secured = Vector("addSignedSDBase.json");
        var (proof, unsecured) = Split(secured);
        var key = VectorPublicKey(proof.VerificationMethod!);
        var proofJson = secured.GetProperty("proof").GetRawText();
        var raw = unsecured.GetRawText();
        string With(string members) => raw[..raw.LastIndexOf('}')] + "," + members + "}";
        var nested = string.Concat(Enumerable.Repeat("[", 70)) + string.Concat(Enumerable.Repeat("]", 70));
        JsonElement document = shape switch
        {
            "a JSON array" => Parse("[" + secured.GetRawText() + "]"),
            "default" => default,
            "a duplicate proof member" => Parse(With($"\"proof\":{proofJson},\"proof\":[{proofJson}]")),
            "a duplicate proof member, the array first" => Parse(With($"\"proof\":[{proofJson}],\"proof\":{proofJson}")),
            "an escaped lone surrogate in a member name" => Parse(With("\"x" + @"\u" + "D800" + $"\":1,\"proof\":[{proofJson}]")),
            _ => Parse(With($"\"proof\":[{proofJson}],\"deep\":{nested}")),
        };
        var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023());
        var expected = pipeline.Verify(document, key);
        expected.Verified.Should().BeFalse();
        expected.Problems.Should().ContainSingle().Which.Message.Should().NotBe("The secured base document must carry a single proof object.");

        var suite = new Bbs2023Cryptosuite();
        foreach (var result in new[]
        {
            suite.VerifyBaseProof(document, key),
            await suite.VerifyBaseProofAsync(document, BaseProofResolver(proof, key, ProofPurposes.AssertionMethod)),
        })
        {
            result.Should().BeEquivalentTo(expected, shape);
        }

        static JsonElement Parse(string json)
        {
            using var parsed = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 256 });
            return parsed.RootElement.Clone();
        }
    }

    [BbsTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task BaseProof_ReportsTheTransformationsOwnDataLossFinding(bool customCanonicalizer)
    {
        // The suite's own finding is still data loss when a custom canonicalizer is seen through the wrapper that
        // carries the canonicalizer's ProofGenerationException out (PR #89 review). Here the finding is an IRI in the
        // urn:bnid: namespace that bbs-2023 reserves for its blank-node identifiers.
        var document = Fx.Mutate(Vector("addSignedSDBase.json"), node =>
            node["credentialSubject"]!["seeAlso"] = new JsonObject { ["id"] = "urn:bnid:_:b0" });

        var results = await HolderResults(document, () => customCanonicalizer
            ? new Bbs2023Cryptosuite(new DuringCanonicalizer(() => { }))
            : new Bbs2023Cryptosuite());

        foreach (var result in results)
        {
            result.Problems.Should().ContainSingle().Which.Code.Should().Be(ProofProblemCodes.DataLossDetectionError);
        }
    }

    [BbsFact]
    public void DerivedRevealVector_Verifies_DirectlyAndThroughThePipeline()
    {
        // The headline: a reveal document and derived proof the reference implementation produced.
        var reveal = Vector("derivedRevealDocument.json");
        var (proof, unsecured) = Split(reveal);
        var publicKey = VectorPublicKey(proof.VerificationMethod!);
        var suite = new Bbs2023Cryptosuite();
        var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023());

        suite.VerifyProof(unsecured, proof, publicKey).Verified.Should().BeTrue();
        pipeline.Verify(reveal, publicKey).Verified.Should().BeTrue();

        // And the mandatory binding holds on the vector too: a mandatory value changed in the reveal fails.
        var tampered = Fx.Mutate(unsecured, document => document["issuer"] = "https://evil.example/");
        suite.VerifyProof(tampered, proof, publicKey).Verified.Should().BeFalse();
    }

    [BbsFact]
    public void DerivedProof_RequireOrReadPresentationHeader()
    {
        var reveal = Vector("derivedRevealDocument.json");
        var (proof, unsecured) = Split(reveal);
        var key = VectorPublicKey(proof.VerificationMethod!);
        var suite = new Bbs2023Cryptosuite();
        var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023());
        byte[] expected = [0x11, 0x33, 0x77, 0xaa];
        byte[] different = [0x11, 0x33, 0x77, 0xbb];

        AssertVerifiedHeader(suite.VerifyProof(unsecured, proof, key), expected);
        // Each verification returns its own header array; two results for one proof stay equal, as on main before #67.
        var again = suite.VerifyProof(unsecured, proof, key);
        again.Should().Be(suite.VerifyProof(unsecured, proof, key));
        again.GetHashCode().Should().Be(suite.VerifyProof(unsecured, proof, key).GetHashCode());
        AssertVerifiedHeader(suite.VerifyProofWithPresentationHeader(unsecured, proof, key, expected), expected);
        AssertHeaderMismatch(suite.VerifyProofWithPresentationHeader(unsecured, proof, key, different));

        AssertVerifiedHeader(pipeline.Verify(reveal, key).ProofResults.Single(), expected);
        var accepted = pipeline.Verify(reveal, key, new() { ExpectedPresentationHeader = expected });
        accepted.Verified.Should().BeTrue();
        AssertVerifiedHeader(accepted.ProofResults.Single(), expected);

        var rejected = pipeline.Verify(reveal, key, new() { ExpectedPresentationHeader = different });
        rejected.Verified.Should().BeFalse();
        AssertHeaderMismatch(rejected.ProofResults.Single());
    }

    [BbsFact]
    public void DerivedProof_EmptyExpectationIsDistinctFromMissingExpectation()
    {
        var baseDocument = Vector("addSignedSDBase.json");
        var suite = new Bbs2023Cryptosuite();
        var reveal = suite.DeriveProof(baseDocument, Pointers("windSelective.json"), ReadOnlyMemory<byte>.Empty);
        var nonempty = Vector("derivedRevealDocument.json");
        var (emptyProof, unsecured) = Split(reveal);
        var (nonemptyProof, nonemptyUnsecured) = Split(nonempty);
        var key = VectorPublicKey(emptyProof.VerificationMethod!);
        var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023());
        var expectEmpty = new ProofVerificationOptions { ExpectedPresentationHeader = [] };

        AssertVerifiedHeader(suite.VerifyProof(unsecured, emptyProof, key), []);
        AssertVerifiedHeader(suite.VerifyProofWithPresentationHeader(unsecured, emptyProof, key, []), []);
        AssertHeaderMismatch(suite.VerifyProofWithPresentationHeader(nonemptyUnsecured, nonemptyProof, key, []));
        AssertHeaderMismatch(suite.VerifyProofWithPresentationHeader(unsecured, emptyProof, key, new byte[] { 1 }));

        AssertVerifiedHeader(pipeline.Verify(reveal, key).ProofResults.Single(), []);
        AssertVerifiedHeader(pipeline.Verify(reveal, key, expectEmpty).ProofResults.Single(), []);
        AssertHeaderMismatch(pipeline.Verify(nonempty, key, expectEmpty).ProofResults.Single());

        // A null array is not an empty expectation: the direct method refuses it, and the option leaves the header
        // unchecked, as the null literal does (PR #88 review 6230122884).
        byte[]? missing = null;
        var refuse = () => suite.VerifyProofWithPresentationHeader(unsecured, emptyProof, key, missing!);
        refuse.Should().Throw<ArgumentNullException>().Which.ParamName.Should().Be("expectedPresentationHeader");
        AssertVerifiedHeader(pipeline.Verify(nonempty, key, new() { ExpectedPresentationHeader = missing })
            .ProofResults.Single(), [0x11, 0x33, 0x77, 0xaa]);
    }

    [BbsFact]
    public async Task RequirePresentationHeader_SnapshotPrecedesCallerCallbacks()
    {
        var reveal = Vector("derivedRevealDocument.json");
        var (proof, unsecured) = Split(reveal);
        var key = VectorPublicKey(proof.VerificationMethod!);
        byte[] expected = [0x11, 0x33, 0x77, 0xaa];
        byte[] directExpectation = [.. expected];
        byte[] resolverExpectation = [.. expected];
        var options = new ProofVerificationOptions { ExpectedPresentationHeader = resolverExpectation };
        var suite = new Bbs2023Cryptosuite(new DuringCanonicalizer(() => directExpectation[0] = 0xff));

        AssertVerifiedHeader(suite.VerifyProofWithPresentationHeader(unsecured, proof, key, directExpectation), expected);
        directExpectation[0].Should().Be(0xff);

        // The proof's extension dictionary is the caller's too, and the suite copies it after the expectation.
        byte[] membersExpectation = [.. expected];
        var members = new HookMembers(() => membersExpectation[0] = 0xff);
        AssertVerifiedHeader(new Bbs2023Cryptosuite().VerifyProofWithPresentationHeader(
            unsecured, proof with { AdditionalProperties = members }, key, membersExpectation), expected);
        members.Reads.Should().BeGreaterThan(0);
        membersExpectation[0].Should().Be(0xff);

        var method = new ResolvedVerificationMethod
        {
            Id = proof.VerificationMethod!,
            Controller = proof.VerificationMethod!.Split('#')[0],
            PublicKey = key,
            Relationships = new HashSet<string> { ProofPurposes.AssertionMethod },
        };
        var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023());
        var resolver = new HeaderTestResolver(method, () => resolverExpectation[0] = 0xff);
        var accepted = await pipeline.VerifyAsync(reveal, resolver, options);
        accepted.Verified.Should().BeTrue();
        AssertVerifiedHeader(accepted.ProofResults.Single(), expected);
        resolverExpectation[0].Should().Be(0xff);

        // The options keep the bytes they were given; options built from the changed buffer expect the new bytes.
        (await pipeline.VerifyAsync(reveal, resolver, options)).Verified.Should().BeTrue();
        var rejected = await pipeline.VerifyAsync(reveal, resolver, options with { ExpectedPresentationHeader = resolverExpectation });
        rejected.Verified.Should().BeFalse();
        AssertHeaderMismatch(rejected.ProofResults.Single());
    }

    [BbsTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RequirePresentationHeader_EveryProofInAMixedSetMustCarryIt(bool headerlessProofFirst)
    {
        var reveal = Vector("derivedRevealDocument.json");
        var (proof, _) = Split(reveal);
        var bbsKey = VectorPublicKey(proof.VerificationMethod!);
        using var other = new DefaultKeyGenerator().Generate(KeyType.Ed25519);
        var otherKey = PublicKeyMaterial.FromRaw(KeyType.Ed25519, other.PublicKey);
        var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023());
        var second = new DataIntegrityProof
        {
            Cryptosuite = EddsaJcs2022Cryptosuite.CryptosuiteName,
            ProofPurpose = ProofPurposes.AssertionMethod,
            VerificationMethod = "https://example.org/issuer#key",
        };
        var signed = await pipeline.AddProofAsync(reveal, second, new KeyPairSigner(other, new DefaultCryptoProvider()));
        // A proof set has no order. The header-less JCS proof runs last, then first, so that checking only the
        // final proof, or only the first, fails one of the two cases (PR #88 review).
        var set = headerlessProofFirst
            ? Fx.Mutate(signed, node =>
            {
                var proofs = (JsonArray)node["proof"]!;
                node["proof"] = new JsonArray(proofs[1]!.DeepClone(), proofs[0]!.DeepClone());
            })
            : signed;
        var (bbsAt, jcsAt) = headerlessProofFirst ? (1, 0) : (0, 1);
        var resolver = new StaticVerificationMethodResolver([
            new()
            {
                Id = proof.VerificationMethod!,
                Controller = proof.VerificationMethod!.Split('#')[0],
                PublicKey = bbsKey,
                Relationships = new HashSet<string> { ProofPurposes.AssertionMethod },
            },
            new()
            {
                Id = second.VerificationMethod!,
                Controller = "https://example.org/issuer",
                PublicKey = otherKey,
                Relationships = new HashSet<string> { ProofPurposes.AssertionMethod },
            },
        ]);
        byte[] header = [0x11, 0x33, 0x77, 0xaa];
        var options = new ProofVerificationOptions { ExpectedPresentationHeader = header };

        var uncheckedResult = await pipeline.VerifyAsync(set, resolver);
        uncheckedResult.Verified.Should().BeTrue();
        uncheckedResult.ProofResults.Select(r => r.Proof!.Cryptosuite).Should().Equal(
            headerlessProofFirst
                ? [EddsaJcs2022Cryptosuite.CryptosuiteName, Bbs2023Cryptosuite.CryptosuiteName]
                : [Bbs2023Cryptosuite.CryptosuiteName, EddsaJcs2022Cryptosuite.CryptosuiteName]);
        AssertVerifiedHeader(uncheckedResult.ProofResults[bbsAt], header);
        uncheckedResult.ProofResults[jcsAt].Verified.Should().BeTrue();
        uncheckedResult.ProofResults[jcsAt].PresentationHeader.Should().BeNull();

        var requiredResult = await pipeline.VerifyAsync(set, resolver, options);
        requiredResult.Verified.Should().BeFalse();
        requiredResult.ProofResults.Should().HaveCount(2);
        AssertVerifiedHeader(requiredResult.ProofResults[bbsAt], header);
        AssertHeaderMismatch(requiredResult.ProofResults[jcsAt]);
        requiredResult.ProofResults[jcsAt].Proof!.Cryptosuite.Should().Be(EddsaJcs2022Cryptosuite.CryptosuiteName);

        var jcsOnly = Fx.Mutate(set, node => node["proof"] = ((JsonArray)node["proof"]!)[jcsAt]!.DeepClone());
        (await pipeline.VerifyAsync(jcsOnly, resolver)).Verified.Should().BeTrue();
        var jcsRequired = await pipeline.VerifyAsync(jcsOnly, resolver, options);
        jcsRequired.Verified.Should().BeFalse();
        AssertHeaderMismatch(jcsRequired.ProofResults.Single());

        // The raw-key entry point applies the same expectation to a proof whose suite supplies no header.
        pipeline.Verify(jcsOnly, otherKey).Verified.Should().BeTrue();
        var rawKeyRequired = pipeline.Verify(jcsOnly, otherKey, options);
        rawKeyRequired.Verified.Should().BeFalse();
        AssertHeaderMismatch(rawKeyRequired.ProofResults.Single());
    }

    [BbsFact]
    public void RequirePresentationHeader_ASetWhoseProofsAllCarryItVerifies()
    {
        // The positive control for the set tests: two proofs derived separately from one base, over one reveal and
        // with one header, verify under that expectation (PR #88 review 6230122884).
        var baseDocument = Vector("addSignedSDBase.json");
        var suite = new Bbs2023Cryptosuite();
        byte[] header = [0x11, 0x33, 0x77, 0xaa];
        var first = suite.DeriveProof(baseDocument, Pointers("windSelective.json"), header);
        var second = suite.DeriveProof(baseDocument, Pointers("windSelective.json"), header);
        var (firstProof, firstReveal) = Split(first);
        var (secondProof, secondReveal) = Split(second);
        secondReveal.GetRawText().Should().Be(firstReveal.GetRawText());
        secondProof.ProofValue.Should().NotBe(firstProof.ProofValue);
        var set = Fx.Mutate(first, node => node["proof"] = new JsonArray(
            node["proof"]!.DeepClone(), JsonNode.Parse(second.GetProperty("proof").GetRawText())));
        var key = VectorPublicKey(firstProof.VerificationMethod!);
        var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023());

        var result = pipeline.Verify(set, key, new() { ExpectedPresentationHeader = header });

        result.Verified.Should().BeTrue();
        result.ProofResults.Should().HaveCount(2);
        foreach (var proofResult in result.ProofResults)
        {
            AssertVerifiedHeader(proofResult, header);
        }
    }

    private static void AssertVerifiedHeader(ProofVerificationResult result, byte[] expected)
    {
        result.Verified.Should().BeTrue();
        result.Problems.Should().BeEmpty();
        result.PresentationHeader.Should().NotBeNull().And.Equal(expected);
    }

    private static void AssertHeaderMismatch(ProofVerificationResult result)
    {
        AssertReason(result, "PRESENTATION_HEADER_MISMATCH", "The proof does not carry the expected presentation header.");
        result.PresentationHeader.Should().BeNull();
    }

    /// <summary>An extension dictionary that runs the caller's code each time it is enumerated.</summary>
    private sealed class HookMembers(Action onRead) : Dictionary<string, JsonElement>, IEnumerable<KeyValuePair<string, JsonElement>>
    {
        public int Reads { get; private set; }

        IEnumerator<KeyValuePair<string, JsonElement>> IEnumerable<KeyValuePair<string, JsonElement>>.GetEnumerator()
        {
            Reads++;
            onRead();
            return GetEnumerator();
        }
    }

    private sealed class HeaderTestResolver(ResolvedVerificationMethod method, Action onResolve) : IVerificationMethodResolver
    {
        public async Task<ResolvedVerificationMethod?> ResolveAsync(string verificationMethodUrl, CancellationToken cancellationToken = default)
        {
            await Task.Yield();
            onResolve();
            return method;
        }
    }

    [BbsFact]
    public void VerifyReportsWhyThePublishedBaseVectorCannotBeVerifiedAsDerived()
    {
        var document = Vector("addSignedSDBase.json");
        var (proof, unsecured) = Split(document);
        var key = VectorPublicKey(proof.VerificationMethod!);
        var suite = new Bbs2023Cryptosuite();
        var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023());

        AssertReason(suite.VerifyProof(unsecured, proof, key), "UNEXPECTED_PROOF_KIND",
            "The proofValue is not a valid bbs-2023 derived proof.");
        AssertReason(pipeline.Verify(document, key).ProofResults.Single(), "UNEXPECTED_PROOF_KIND",
            "The proofValue is not a valid bbs-2023 derived proof.");
    }

    [BbsFact]
    public void VerificationRecognizesThePublishedHolderBindingFeature()
    {
        var document = Fx.Json("w3c", "vc-di-bbs", Vectors, "HolderBinding", "derivedRevealDocument.json");
        var (proof, unsecured) = Split(document);
        var key = VectorPublicKey(proof.VerificationMethod!);
        var suite = new Bbs2023Cryptosuite();
        var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023());

        AssertReason(suite.VerifyProof(unsecured, proof, key), "UNSUPPORTED_BBS_FEATURE",
            "The proofValue is not a valid bbs-2023 derived proof.");
        AssertReason(pipeline.Verify(document, key).ProofResults.Single(), "UNSUPPORTED_BBS_FEATURE",
            "The proofValue is not a valid bbs-2023 derived proof.");
    }

    [BbsTheory]
    [InlineData(0x04, "UNSUPPORTED_BBS_FEATURE")]
    [InlineData(0x05, "UNSUPPORTED_BBS_FEATURE")]
    [InlineData(0x06, "UNSUPPORTED_BBS_FEATURE")]
    [InlineData(0x07, "UNSUPPORTED_BBS_FEATURE")]
    [InlineData(0x08, "UNSUPPORTED_BBS_FEATURE")]
    [InlineData(0x09, "UNSUPPORTED_BBS_FEATURE")]
    [InlineData(0x0a, null)]
    public void VerificationClassifiesKnownOptionalHeaders(byte header, string? expectedReason)
    {
        var (proof, unsecured) = Split(Vector("derivedRevealDocument.json"));
        var key = VectorPublicKey(proof.VerificationMethod!);

        // Only the header is relevant to an unsupported feature. Use a placeholder
        // array to exercise dispatch without needing a specific feature implementation.
        var value = Multibase.Encode([0xd9, 0x5d, header, 0x80], MultibaseEncoding.Base64Url);
        var result = new Bbs2023Cryptosuite().VerifyProof(unsecured, proof with { ProofValue = value }, key);

        AssertReason(result, expectedReason, "The proofValue is not a valid bbs-2023 derived proof.");
    }

    [BbsFact]
    public void VerificationLeavesARecognizedHeaderWithNoPayloadUnclassified()
    {
        var (proof, unsecured) = Split(Vector("derivedRevealDocument.json"));
        var key = VectorPublicKey(proof.VerificationMethod!);
        var headerOnly = Multibase.Encode([0xd9, 0x5d, 0x04], MultibaseEncoding.Base64Url);

        var result = new Bbs2023Cryptosuite().VerifyProof(unsecured, proof with { ProofValue = headerOnly }, key);

        AssertReason(result, null, "The proofValue is not a valid bbs-2023 derived proof.");
    }

    [BbsFact]
    public void TheDerivedVectorReportsCryptographicRejectionWithAnUnrelatedKey()
    {
        var document = Vector("derivedRevealDocument.json");
        var (proof, unsecured) = Split(document);
        using var unrelated = new DefaultKeyGenerator().Generate(KeyType.Bls12381G2);
        var otherKey = PublicKeyMaterial.FromRaw(KeyType.Bls12381G2, unrelated.PublicKey);
        var suite = new Bbs2023Cryptosuite();
        var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023());

        AssertReason(suite.VerifyProof(unsecured, proof, otherKey), "CRYPTOGRAPHIC_VERIFICATION_FAILED",
            "The BBS derived proof did not verify.");
        AssertReason(pipeline.Verify(document, otherKey).ProofResults.Single(), "CRYPTOGRAPHIC_VERIFICATION_FAILED",
            "The BBS derived proof did not verify.");

        var direct = suite.VerifyProofWithPresentationHeader(unsecured, proof, otherKey, []);
        var throughPipeline = pipeline.Verify(document, otherKey,
            new() { ExpectedPresentationHeader = [] }).ProofResults.Single();
        foreach (var failure in new[] { direct, throughPipeline })
        {
            AssertReason(failure, "CRYPTOGRAPHIC_VERIFICATION_FAILED", "The BBS derived proof did not verify.");
            failure.PresentationHeader.Should().BeNull();
        }
    }

    private static void AssertReason(ProofVerificationResult result, string? expectedReason, string expectedMessage)
    {
        result.Verified.Should().BeFalse();
        var problem = result.Problems.Should().ContainSingle().Which;
        problem.Code.Should().Be(ProofProblemCodes.ProofVerificationError);
        problem.Message.Should().Be(expectedMessage);
        problem.Reason.Should().Be(expectedReason);
    }

    [BbsTheory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void VerifyProof_CallerCancellationKeepsItsOriginalInstance(bool throughPipeline, bool throughContextLoader)
    {
        var reveal = Vector("derivedRevealDocument.json");
        var (proof, unsecured) = Split(reveal);
        var publicKey = VectorPublicKey(proof.VerificationMethod!);
        using var cancellation = new CancellationTokenSource();
        var fault = new OperationCanceledException("caller canceled", cancellation.Token);
        IRdfCanonicalizer canonicalizer = throughContextLoader
            ? new RdfcDocumentCanonicalizer(new CancelingDocumentLoader(fault))
            : new DuringCanonicalizer(() => throw fault);
        var suite = new Bbs2023Cryptosuite(canonicalizer);
        var registry = CryptosuiteRegistry.CreateDefault();
        registry.Register(suite);
        var pipeline = new DataIntegrityProofPipeline(registry);

        var thrown = Record.Exception(() =>
        {
            if (throughPipeline)
            {
                _ = pipeline.Verify(reveal, publicKey);
            }
            else
            {
                _ = suite.VerifyProof(unsecured, proof, publicKey);
            }
        });

        // The verification API has no cancellation token of its own. This is the caller's
        // original exception and token from the canonicalizer or its loader.
        Assert.Same(fault, thrown);
        Assert.Equal(cancellation.Token, ((OperationCanceledException)thrown!).CancellationToken);
    }

    [BbsTheory]
    [InlineData("reveal document", false)]
    [InlineData("reveal document", true)]
    [InlineData("proof configuration", false)]
    [InlineData("proof configuration", true)]
    public void VerifyProof_ReportsDataLossOnlyForTheCanonicalizersTypedFailure(string input, bool typed)
    {
        // A JsonLdDataLossException is the canonicalizer's data-loss signal. A ProofGenerationException the
        // caller's canonicalizer throws, whatever its cause, is an unexpected failure (PR #86).
        var reveal = Vector("derivedRevealDocument.json");
        var (proof, unsecured) = Split(reveal);
        var publicKey = VectorPublicKey(proof.VerificationMethod!);
        Exception fault = typed
            ? new JsonLdDataLossException("caller canonicalizer")
            : new ProofGenerationException("caller canonicalizer", new JsonLdDataLossException("caller canonicalizer"));
        var canonicalizer = new JsonLdFaultingCanonicalizer((document, call) =>
            document.TryGetProperty("cryptosuite", out _) == (input == "proof configuration") ? fault : null);

        var result = new Bbs2023Cryptosuite(canonicalizer).VerifyProof(unsecured, proof, publicKey);

        Assert.Equal(1, canonicalizer.Thrown);
        result.Verified.Should().BeFalse();
        var problem = result.Problems.Should().ContainSingle().Which;
        problem.Code.Should().Be(typed
            ? ProofProblemCodes.DataLossDetectionError
            : ProofProblemCodes.ProofVerificationError);
        problem.Reason.Should().BeNull();
    }

    [BbsFact]
    public void VerifyProof_ReportsDataLossOnlyFromTheCanonicalizationCalls()
    {
        // The BBS provider is caller code too. The same exception type from it is an unexpected failure.
        var reveal = Vector("derivedRevealDocument.json");
        var (proof, unsecured) = Split(reveal);
        var suite = new Bbs2023Cryptosuite(canonicalizer: null, new ThrowingVerifyProofBbs(new JsonLdDataLossException("provider")));

        var result = suite.VerifyProof(unsecured, proof, VectorPublicKey(proof.VerificationMethod!));

        result.Problems.Should().ContainSingle().Which.Message.Should().Be("Verification failed unexpectedly (JsonLdDataLossException).");
    }

    // Throws from VerifyProof, after both canonicalization calls.
    private sealed class ThrowingVerifyProofBbs(Exception toThrow) : IBbsCryptoProvider
    {
        public BbsCiphersuite Ciphersuite => BbsCiphersuite.Bls12381Sha256;

        public bool IsAvailable => true;

        public byte[] Sign(ReadOnlySpan<byte> privateKey, IReadOnlyList<byte[]> messages, ReadOnlySpan<byte> header = default)
            => throw new NotSupportedException();

        public bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> signature, IReadOnlyList<byte[]> messages, ReadOnlySpan<byte> header = default)
            => throw new NotSupportedException();

        public byte[] DeriveProof(ReadOnlySpan<byte> publicKey, byte[] signature, IReadOnlyList<byte[]> messages,
            IReadOnlyList<int> revealedIndices, ReadOnlySpan<byte> presentationHeader = default, ReadOnlySpan<byte> header = default)
            => throw new NotSupportedException();

        public bool VerifyProof(ReadOnlySpan<byte> publicKey, byte[] proof, IReadOnlyList<byte[]> revealedMessages,
            IReadOnlyList<int> revealedIndices, ReadOnlySpan<byte> presentationHeader = default, ReadOnlySpan<byte> header = default)
            => throw toThrow;
    }

    // Throws from Verify, the base signature check.
    private sealed class ThrowingVerifyBbs(Exception toThrow) : IBbsCryptoProvider
    {
        public BbsCiphersuite Ciphersuite => BbsCiphersuite.Bls12381Sha256;

        public bool IsAvailable => true;

        public byte[] Sign(ReadOnlySpan<byte> privateKey, IReadOnlyList<byte[]> messages, ReadOnlySpan<byte> header = default)
            => throw new NotSupportedException();

        public bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> signature, IReadOnlyList<byte[]> messages, ReadOnlySpan<byte> header = default)
            => throw toThrow;

        public byte[] DeriveProof(ReadOnlySpan<byte> publicKey, byte[] signature, IReadOnlyList<byte[]> messages,
            IReadOnlyList<int> revealedIndices, ReadOnlySpan<byte> presentationHeader = default, ReadOnlySpan<byte> header = default)
            => throw new NotSupportedException();

        public bool VerifyProof(ReadOnlySpan<byte> publicKey, byte[] proof, IReadOnlyList<byte[]> revealedMessages,
            IReadOnlyList<int> revealedIndices, ReadOnlySpan<byte> presentationHeader = default, ReadOnlySpan<byte> header = default)
            => throw new NotSupportedException();
    }

    // Returns a map whose every read throws, from the call that relabels the document's blank nodes.
    private sealed class LazyMapCanonicalizer(Exception fault) : IRdfCanonicalizer
    {
        private readonly RdfcDocumentCanonicalizer _inner = new();

        public byte[] CanonicalizeJsonLd(JsonElement document, RdfCanonicalizationHashAlgorithm hashAlgorithm)
            => _inner.CanonicalizeJsonLd(document, hashAlgorithm);

        public string CanonicalizeNQuads(string nQuads, RdfCanonicalizationHashAlgorithm hashAlgorithm)
            => _inner.CanonicalizeNQuads(nQuads, hashAlgorithm);

        public IReadOnlyDictionary<string, string> CanonicalizeNQuadsToMap(string nQuads, RdfCanonicalizationHashAlgorithm hashAlgorithm)
            => new ThrowingMap(fault);

        private sealed class ThrowingMap(Exception fault) : IReadOnlyDictionary<string, string>
        {
            public string this[string key] => throw fault;

            public IEnumerable<string> Keys => throw fault;

            public IEnumerable<string> Values => throw fault;

            public int Count => throw fault;

            public bool ContainsKey(string key) => throw fault;

            public bool TryGetValue(string key, [System.Diagnostics.CodeAnalysis.MaybeNullWhen(false)] out string value) => throw fault;

            public IEnumerator<KeyValuePair<string, string>> GetEnumerator() => throw fault;

            System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => throw fault;
        }
    }

    // Throws from one of the two N-Quads methods and canonicalizes as the built-in implementation otherwise.
    private sealed class NQuadsFaultingCanonicalizer(string method, Exception fault) : IRdfCanonicalizer
    {
        private readonly RdfcDocumentCanonicalizer _inner = new();

        public byte[] CanonicalizeJsonLd(JsonElement document, RdfCanonicalizationHashAlgorithm hashAlgorithm)
            => _inner.CanonicalizeJsonLd(document, hashAlgorithm);

        public string CanonicalizeNQuads(string nQuads, RdfCanonicalizationHashAlgorithm hashAlgorithm)
            => method == nameof(CanonicalizeNQuads) ? throw fault : _inner.CanonicalizeNQuads(nQuads, hashAlgorithm);

        public IReadOnlyDictionary<string, string> CanonicalizeNQuadsToMap(string nQuads, RdfCanonicalizationHashAlgorithm hashAlgorithm)
            => method == nameof(CanonicalizeNQuadsToMap) ? throw fault : _inner.CanonicalizeNQuadsToMap(nQuads, hashAlgorithm);
    }

    public static TheoryData<string, bool> LoaderFailuresThroughBothVerifyPaths()
    {
        var rows = new TheoryData<string, bool>();
        foreach (var shape in DocumentLoaderTests.LoaderFailureShapes())
        {
            rows.Add(shape, false);
            rows.Add(shape, true);
        }

        return rows;
    }

    [BbsTheory]
    [MemberData(nameof(LoaderFailuresThroughBothVerifyPaths))]
    public void VerifyProof_ALoadersOwnFailureIsAFailedResult(string shape, bool throughPipeline)
    {
        // PR #86 review: the loader's own exception is a retrieval failure, whatever its causes.
        var reveal = Vector("derivedRevealDocument.json");
        var (proof, unsecured) = Split(reveal);
        var publicKey = VectorPublicKey(proof.VerificationMethod!);
        var suite = new Bbs2023Cryptosuite(new RdfcDocumentCanonicalizer(new ThrowingDocumentLoader(DocumentLoaderTests.LoaderFailure(shape))));
        var registry = CryptosuiteRegistry.CreateDefault();
        registry.Register(suite);

        if (throughPipeline)
        {
            new DataIntegrityProofPipeline(registry).Verify(reveal, publicKey).Verified.Should().BeFalse();
        }
        else
        {
            // The loader's failure is a canonicalization failure, which bbs-2023 verification reports as unexpected.
            suite.VerifyProof(unsecured, proof, publicKey).Problems.Should().ContainSingle()
                .Which.Message.Should().Be("Verification failed unexpectedly (ProofGenerationException).");
        }
    }

    [BbsTheory]
    [InlineData("CreateBaseProofAsync")]
    [InlineData("DeriveProof")]
    public async Task CreationAndDerivation_PropagateALoadersOwnCancellation(string entry)
    {
        var fault = new OperationCanceledException("context loader canceled");
        var suite = new Bbs2023Cryptosuite(new RdfcDocumentCanonicalizer(new CancelingDocumentLoader(fault)));
        var (sk, hmacKey) = KeyMaterial();

        var thrown = entry == "DeriveProof"
            ? Record.Exception(() => suite.DeriveProof(Vector("addSignedSDBase.json"), [], default))
            : await Record.ExceptionAsync(() => suite.CreateBaseProofAsync(
                Vector("windDoc.json"), VectorOptions(), sk, hmacKey, Pointers("windMandatory.json")));

        Assert.Same(fault, thrown);
    }

    [BbsTheory]
    [InlineData(14, true)]
    [InlineData(13, false)]
    [InlineData(0, false)]
    [InlineData(int.MaxValue, true)]
    public void DerivedRevealVector_EnforcesConfiguredMessageLimit(int limit, bool expected)
    {
        // The vector's BBS signature covers 14 non-mandatory statements. The reveal
        // discloses six of them, so the limit must count the other eight as well.
        var reveal = Vector("derivedRevealDocument.json");
        var (proof, unsecured) = Split(reveal);
        var publicKey = VectorPublicKey(proof.VerificationMethod!);
        var canonicalizerCalls = 0;
        var suite = Bbs2023Cryptosuite.CreateWithProofMessageLimit(
            limit, new DuringCanonicalizer(() => canonicalizerCalls++));
        var registry = RdfcCryptosuiteRegistration.CreateWithRdfcSuites();
        registry.Register(suite);

        var direct = suite.VerifyProof(unsecured, proof, publicKey);
        var throughPipeline = new DataIntegrityProofPipeline(registry).Verify(reveal, publicKey);

        new[] { direct.Verified, throughPipeline.Verified }.Should().Equal(expected, expected);
        canonicalizerCalls.Should().BePositive();
        if (!expected)
        {
            var message = FormattableString.Invariant(
                $"The BBS derived proof has a message count of 14, exceeding the verification limit of {limit}.");
            var pipelineProof = throughPipeline.ProofResults.Should().ContainSingle().Subject;
            HasVerificationFailure(direct, message);
            HasVerificationFailure(pipelineProof, message);
            direct.Proof.Should().BeEquivalentTo(proof);
            pipelineProof.Proof.Should().BeEquivalentTo(proof);
        }
    }

    [Theory]
    [InlineData(13, 0)]
    [InlineData(14, 1)]
    public void MessageBudget_IsAppliedBeforeCallingTheProofVerifier(int limit, int callsPerVerification)
    {
        var reveal = Vector("derivedRevealDocument.json");
        var (proof, unsecured) = Split(reveal);
        var publicKey = VectorPublicKey(proof.VerificationMethod!);
        var provider = new RecordingProofVerifier(isAvailable: true);
        var suite = new Bbs2023Cryptosuite(canonicalizer: null, provider, proofMessageLimit: limit);
        var registry = CryptosuiteRegistry.CreateDefault();
        registry.Register(suite);

        var direct = suite.VerifyProof(unsecured, proof, publicKey);
        var throughPipeline = new DataIntegrityProofPipeline(registry).Verify(reveal, publicKey);

        provider.VerifyProofCalls.Should().Be(2 * callsPerVerification);
        new[] { direct.Verified, throughPipeline.Verified }.Should().Equal(limit == 14, limit == 14);
        if (limit == 13)
        {
            const string message = "The BBS derived proof has a message count of 14, exceeding the verification limit of 13.";
            HasVerificationFailure(direct, message);
            HasVerificationFailure(throughPipeline.ProofResults.Should().ContainSingle().Subject, message);
        }
    }

    [Fact]
    public void MessageBudget_PreservesAnUnavailableProvidersException()
    {
        var (proof, unsecured) = Split(Vector("derivedRevealDocument.json"));
        var provider = new RecordingProofVerifier(isAvailable: false);
        var suite = new Bbs2023Cryptosuite(canonicalizer: null, provider, proofMessageLimit: 13);

        var verify = () => suite.VerifyProof(unsecured, proof, VectorPublicKey(proof.VerificationMethod!));

        verify.Should().ThrowExactly<BbsUnavailableException>().WithMessage("The test provider is unavailable.");
        provider.VerifyProofCalls.Should().Be(1);
    }

    [BbsFact]
    public void DefaultMessageBudget_UsesTheSamePreflightAndDiagnostic()
    {
        var suite = new Bbs2023Cryptosuite();
        var proof = VectorOptions();

        suite.ProofMessageLimit.Should().Be(4096);
        suite.CheckProofMessageLimit(4096, proof).Should().BeNull();
        var refusal = suite.CheckProofMessageLimit(4097, proof);
        refusal.Should().NotBeNull();
        HasVerificationFailure(refusal!,
            "The BBS derived proof has a message count of 4097, exceeding the verification limit of 4096.");
    }

    [BbsFact]
    public async Task ZeroMessageLimit_RestrictsVerificationWithoutRestrictingIssuanceOrDerivation()
    {
        var suite = Bbs2023Cryptosuite.CreateWithProofMessageLimit(0);
        var (sk, hmacKey) = KeyMaterial();

        using var document = JsonDocument.Parse(
            """
            {
              "@context": ["https://www.w3.org/ns/credentials/v2", {"claim": "https://example.org/claim"}],
              "id": "urn:example:credential",
              "claim": "value"
            }
            """);
        var baseProof = await suite.CreateBaseProofAsync(document.RootElement, VectorOptions(), sk, hmacKey, []);
        var secured = Fx.Mutate(document.RootElement,
            node => node["proof"] = JsonSerializer.SerializeToNode(baseProof, DataProofsJsonOptions.Default));
        var reveal = suite.DeriveProof(secured, [""], Convert.FromHexString("113377aa"));
        var (proof, unsecured) = Split(reveal);
        var publicKey = VectorPublicKey(proof.VerificationMethod!);

        new Bbs2023Cryptosuite().VerifyProof(unsecured, proof, publicKey).Verified.Should().BeTrue();
        HasVerificationFailure(suite.VerifyProof(unsecured, proof, publicKey),
            "The BBS derived proof has a message count of 1, exceeding the verification limit of 0.");
    }

    [BbsFact]
    public void DerivedRevealVector_WithWrongKeyRetainsOrdinaryVerificationFailure()
    {
        var reveal = Vector("derivedRevealDocument.json");
        var (proof, unsecured) = Split(reveal);
        using var unrelatedKeyPair = Fx.KeyGen.Generate(KeyType.Bls12381G2);
        var wrongKey = PublicKeyMaterial.FromRaw(KeyType.Bls12381G2, unrelatedKeyPair.PublicKey);
        var suite = Bbs2023Cryptosuite.CreateWithProofMessageLimit(14);
        var registry = CryptosuiteRegistry.CreateDefault();
        registry.Register(suite);

        var direct = suite.VerifyProof(unsecured, proof, wrongKey);
        var throughPipeline = new DataIntegrityProofPipeline(registry).Verify(reveal, wrongKey);

        const string message = "The BBS derived proof did not verify.";
        AssertReason(direct, ProofProblemCodes.CryptographicVerificationFailed, message);
        throughPipeline.Verified.Should().BeFalse();
        AssertReason(throughPipeline.ProofResults.Should().ContainSingle().Subject,
            ProofProblemCodes.CryptographicVerificationFailed, message);
    }

    // A refusal by policy, before the BBS verifier runs, carries no reason: a consumer that reads only the
    // reason must not see a valid proof as a cryptographic failure (PR #87 review).
    private static void HasVerificationFailure(ProofVerificationResult result, string message)
        => AssertReason(result, expectedReason: null, message);

    [Theory]
    [InlineData(5000)]
    [InlineData(int.MaxValue)]
    public void CreateWithProofMessageLimit_PreservesLimitsAboveTheDefault(int limit)
        => Bbs2023Cryptosuite.CreateWithProofMessageLimit(limit).ProofMessageLimit.Should().Be(limit);

    [Fact]
    public void CreateWithProofMessageLimit_RejectsNegativeLimit()
        => FluentActions.Invoking(() => Bbs2023Cryptosuite.CreateWithProofMessageLimit(-1))
            .Should().Throw<ArgumentOutOfRangeException>().WithParameterName("maxProofMessageCount");

    [BbsFact]
    public async Task BaseProof_MatchesPublishedVectorByteForByte()
    {
        // bbsHeader = proofHash ‖ mandatoryHash is deterministic for the vector's options and HMAC key,
        // and it pins the proof configuration, the canonical N-Quads, the HMAC labels and the mandatory partition.
        var (sk, hmacKey) = KeyMaterial();
        var hashes = Vector("addHashData.json");
        var expectedHeader = Convert.FromHexString(hashes.GetProperty("proofHash").GetString()! + hashes.GetProperty("mandatoryHash").GetString()!);

        var baseProof = await new Bbs2023Cryptosuite().CreateBaseProofAsync(
            Vector("windDoc.json"), VectorOptions(), sk, hmacKey, Pointers("windMandatory.json"));
        var components = Bbs2023ProofValue.ParseBaseProof(baseProof.ProofValue!);

        components.BbsHeader.Should().Equal(expectedHeader);
        components.MandatoryPointers.Should().Equal(Pointers("windMandatory.json"));
        components.HmacKey.Should().Equal(hmacKey);
        baseProof.ProofValue.Should().Be(Vector("addSignedSDBase.json").GetProperty("proof").GetProperty("proofValue").GetString());
    }

    [BbsFact]
    public void DeriveProof_FromPublishedBase_Verifies()
    {
        var signedBase = Vector("addSignedSDBase.json");
        var header = Convert.FromHexString(Vector("BBSDeriveMaterial.json").GetProperty("presentationHeaderHex").GetString()!);
        var suite = new Bbs2023Cryptosuite();

        var reveal = suite.DeriveProof(signedBase, Pointers("windSelective.json"), header);
        var (proof, unsecured) = Split(reveal);
        var publicKey = VectorPublicKey(signedBase.GetProperty("proof").GetProperty("verificationMethod").GetString()!);

        suite.VerifyProof(unsecured, proof, publicKey).Verified.Should().BeTrue();
        new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023())
            .Verify(reveal, publicKey).Verified.Should().BeTrue();
    }

    [BbsFact]
    public async Task DerivedProof_MatchesTheVectorsDisclosureData()
    {
        // The label map (keyed by the reveal's canonical labels), the relative index sets and the
        // reveal document are deterministic; only the BBS proof bytes are randomized.
        var (sk, hmacKey) = KeyMaterial();
        var suite = new Bbs2023Cryptosuite();
        var secured = await SecuredWindDocAsync(suite, sk, hmacKey);
        var expected = Vector("derivedDisclosureData.json");
        var adjusted = Vector("derivedAdjIndexes.json");

        var reveal = suite.DeriveProof(secured, Pointers("windSelective.json"), Convert.FromHexString("113377aa"));
        var components = Bbs2023ProofValue.ParseDerivedProof(reveal.GetProperty("proof").GetProperty("proofValue").GetString()!);

        var expectedLabelMap = expected.GetProperty("labelMap").GetProperty("value").EnumerateArray()
            .ToDictionary(pair => pair[0].GetString()!, pair => pair[1].GetString()!);
        components.LabelMap.Should().BeEquivalentTo(expectedLabelMap);
        components.MandatoryIndexes.Should().Equal(adjusted.GetProperty("adjMandatoryIndexes").Deserialize<int[]>()!);
        components.SelectiveIndexes.Should().Equal(adjusted.GetProperty("adjSelectiveIndexes").Deserialize<int[]>()!);
        components.PresentationHeader.Should().Equal(Convert.FromHexString("113377aa"));

        var (proof, unsecured) = Split(reveal);
        JsonNode.DeepEquals(JsonNode.Parse(unsecured.GetRawText()), JsonNode.Parse(Vector("derivedUnsignedReveal.json").GetRawText()))
            .Should().BeTrue("the reveal document is the selection of the document as written");
        reveal.GetRawText().Should().NotContain("urn:bnid", "a verifier sees blank nodes, not skolem ids");
        proof.VerificationMethod.Should().Be(VectorOptions().VerificationMethod);
    }

    // ------------------------------------------------------------------ refusals

    [BbsTheory]
    [InlineData("yesterday")]
    [InlineData("2023-08-15T23:36:38")]
    [InlineData("2023-08-15T23:36:38Z\n")]
    [InlineData("02023-08-15T23:36:38Z")]
    public async Task InvalidCreated_IsRefusedAtCreation(string created)
    {
        var (sk, hmacKey) = KeyMaterial();
        var options = VectorOptions() with { Created = created };

        var act = () => new Bbs2023Cryptosuite().CreateBaseProofAsync(
            Vector("windDoc.json"), options, sk, hmacKey, Pointers("windMandatory.json"));

        (await act.Should().ThrowAsync<ProofGenerationException>()).WithMessage("*created*dateTimeStamp*");
    }

    [BbsTheory]
    [InlineData("tomorrow")]
    [InlineData("2099-01-01T00:00:00")]
    public async Task InvalidExpires_IsRefusedAtCreation(string expires)
    {
        var (sk, hmacKey) = KeyMaterial();
        var options = VectorOptions() with { Expires = expires };
        var act = () => new Bbs2023Cryptosuite().CreateBaseProofAsync(
            Vector("windDoc.json"), options, sk, hmacKey, Pointers("windMandatory.json"));

        (await act.Should().ThrowAsync<ProofGenerationException>()).WithMessage("*expires*dateTimeStamp*");
    }

    [BbsTheory]
    [InlineData("created")]
    [InlineData("expires")]
    public void StoredBaseWithInvalidTimestamp_IsRefusedAtDerivation(string member)
    {
        var signedBase = Fx.Json("constructed", "bbs-2023-input-validation", $"base-invalid-{member}.json");
        var act = () => new Bbs2023Cryptosuite().DeriveProof(
            signedBase, Pointers("windSelective.json"), new byte[4]);

        act.Should().Throw<ProofGenerationException>().WithMessage($"*{member}*dateTimeStamp*");
    }

    [BbsTheory]
    [InlineData("created")]
    [InlineData("expires")]
    public void StoredDerivedProofWithInvalidTimestamp_IsRefusedBySuiteAndPipeline(string member)
    {
        var reveal = Fx.Json("constructed", "bbs-2023-input-validation", $"derived-invalid-{member}.json");
        var (proof, unsecured) = Split(reveal);
        var publicKey = VectorPublicKey(proof.VerificationMethod!);

        var direct = new Bbs2023Cryptosuite().VerifyProof(unsecured, proof, publicKey);
        direct.Verified.Should().BeFalse();
        direct.Problems.Should().ContainSingle().Which.Code.Should().Be(ProofProblemCodes.ProofVerificationError);
        direct.Problems[0].Message.Should().Contain(member).And.Contain("dateTimeStamp");

        var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023());
        var result = pipeline.Verify(reveal, publicKey);
        result.Verified.Should().BeFalse();
        result.ProofResults.Should().ContainSingle().Which.Problems.Should().BeEquivalentTo(direct.Problems);
    }

    [BbsFact]
    public async Task WellFormedExpiry_AffectsPipelineVerificationTime()
    {
        var (sk, hmacKey) = KeyMaterial();
        var suite = new Bbs2023Cryptosuite();
        var document = Vector("windDoc.json");
        var options = VectorOptions() with { Expires = "2024-01-01T00:00:00Z" };
        var baseProof = await suite.CreateBaseProofAsync(document, options, sk, hmacKey, Pointers("windMandatory.json"));
        var secured = Fx.Mutate(document, node => node["proof"] = JsonSerializer.SerializeToNode(baseProof, DataProofsJsonOptions.Default));
        var reveal = suite.DeriveProof(secured, Pointers("windSelective.json"), new byte[4]);
        var (proof, unsecured) = Split(reveal);
        var publicKey = VectorPublicKey(proof.VerificationMethod!);
        var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023());

        suite.VerifyProof(unsecured, proof, publicKey).Verified.Should().BeTrue();
        pipeline.Verify(reveal, publicKey, new ProofVerificationOptions
        {
            VerificationTime = new DateTimeOffset(2023, 12, 31, 0, 0, 0, TimeSpan.Zero),
        }).Verified.Should().BeTrue();
        var expired = pipeline.Verify(reveal, publicKey, new ProofVerificationOptions
        {
            VerificationTime = new DateTimeOffset(2024, 1, 2, 0, 0, 0, TimeSpan.Zero),
        });
        expired.Verified.Should().BeFalse();
        expired.ProofResults.Should().ContainSingle().Which.Problems.Should().ContainSingle()
            .Which.Message.Should().Be("The proof has expired.");
    }

    [BbsFact]
    public void StoredBaseWithNonCanonicalMandatoryIndex_IsRefusedAtDerivation()
    {
        var signedBase = Fx.Json("constructed", "bbs-2023-input-validation", "base-legacy-array-index.json");
        var (proof, _) = Split(signedBase);
        Bbs2023ProofValue.ParseBaseProof(proof.ProofValue!).MandatoryPointers
            .Should().Contain("/credentialSubject/sails/01");
        var act = () => new Bbs2023Cryptosuite().DeriveProof(
            signedBase, Pointers("windSelective.json"), new byte[4]);

        act.Should().Throw<ProofGenerationException>()
            .WithMessage("A mandatory pointer in the base proof does not resolve to a selectable value.");
    }

    [BbsFact]
    public void StoredBaseWithMissingMandatoryMember_ReportsResolutionFailure()
    {
        var signedBase = Vector("addSignedSDBase.json");
        var document = Fx.Mutate(signedBase, node => node.Remove("issuer"));
        var act = () => new Bbs2023Cryptosuite().DeriveProof(
            document, Pointers("windSelective.json"), new byte[4]);

        act.Should().Throw<ProofGenerationException>()
            .WithMessage("A mandatory pointer in the base proof does not resolve to a selectable value.");
    }

    [BbsTheory]
    [InlineData("01")]
    [InlineData("+1")]
    [InlineData("1\0")]
    public async Task InvalidArrayIndex_IsRefusedAtCreation(string index)
    {
        var (sk, hmacKey) = KeyMaterial();
        var badPointer = $"/credentialSubject/boards/{index}";
        var act = () => new Bbs2023Cryptosuite().CreateBaseProofAsync(
            Vector("windDoc.json"), VectorOptions(), sk, hmacKey, ["/issuer", badPointer]);

        (await act.Should().ThrowAsync<ProofGenerationException>()).WithMessage("*pointer does not match*");
    }

    [BbsTheory]
    [InlineData("01")]
    [InlineData("+1")]
    [InlineData("1\0")]
    public void InvalidArrayIndex_IsRefusedAtDerivation(string index)
    {
        var badPointer = $"/credentialSubject/boards/{index}";
        var act = () => new Bbs2023Cryptosuite().DeriveProof(
            Vector("addSignedSDBase.json"), ["/credentialSubject/boards/0", badPointer], new byte[4]);

        act.Should().Throw<ProofGenerationException>().WithMessage("*pointer does not match*");
    }

    /// <summary>The wind credential with a list-valued property on the subject.</summary>
    private static JsonElement WindDocWithList()
        => Fx.Mutate(Vector("windDoc.json"), document =>
        {
            ((JsonArray)document["@context"]!).Add(new JsonObject { ["steps"] = new JsonObject { ["@id"] = "https://e.example/vocab#steps", ["@container"] = "@list" } });
            document["credentialSubject"]!["steps"] = new JsonArray("a", "b");
        });

    [BbsFact]
    public async Task ListDocument_IsRefusedAtCreation()
    {
        // The reference implementation cannot sign a document holding an @list either (its skolemizer
        // makes the list object invalid). Here the list's blank nodes have no stable label, so the
        // document is refused up front instead of failing at verification (#43).
        var (sk, hmacKey) = KeyMaterial();

        var act = () => new Bbs2023Cryptosuite().CreateBaseProofAsync(WindDocWithList(), VectorOptions(), sk, hmacKey, Pointers("windMandatory.json"));

        (await act.Should().ThrowAsync<ProofGenerationException>())
            .WithInnerException<JsonLdDataLossException>().WithMessage("*blank node that bbs-2023 skolemization cannot name, such as a @list's*");
    }

    [BbsFact]
    public async Task ListDocument_IsRefusedAtDerivation_BeforeTheSignatureIsRead()
    {
        // A base proof from a list-free document attached to a list document: the holder's boundary
        // refuses the document before the base proof's signature matters.
        var (sk, hmacKey) = KeyMaterial();
        var suite = new Bbs2023Cryptosuite();
        var secured = await SecuredWindDocAsync(suite, sk, hmacKey);
        var withList = Fx.Mutate(WindDocWithList(), document => document["proof"] = JsonNode.Parse(secured.GetProperty("proof").GetRawText()));

        var act = () => suite.DeriveProof(withList, ["/credentialSubject/sails/0"], Convert.FromHexString("113377aa"));

        act.Should().Throw<ProofGenerationException>()
            .WithInnerException<JsonLdDataLossException>().WithMessage("*blank node that bbs-2023 skolemization cannot name*");
    }

    [BbsFact]
    public async Task LanguageMap_WithANoneEntry_DisclosesOnlyTheSelectedLanguage()
    {
        var (sk, hmacKey) = KeyMaterial();
        var document = Fx.Mutate(Vector("windDoc.json"), vc =>
        {
            ((JsonArray)vc["@context"]!).Add(new JsonObject { ["label"] = new JsonObject { ["@id"] = "https://schema.org/name", ["@container"] = "@language" } });
            vc["credentialSubject"]!["label"] = new JsonObject { ["en"] = "x", ["@none"] = "y" };
        });

        var suite = new Bbs2023Cryptosuite();
        var baseProof = await suite.CreateBaseProofAsync(document, VectorOptions(), sk, hmacKey, Pointers("windMandatory.json"));
        var secured = Fx.Mutate(document, vc => vc["proof"] = JsonSerializer.SerializeToNode(baseProof, DataProofsJsonOptions.Default));
        var reveal = suite.DeriveProof(secured, ["/credentialSubject/label/en"], default);
        var (proof, unsecured) = Split(reveal);

        var label = unsecured.GetProperty("credentialSubject").GetProperty("label");
        label.GetProperty("en").GetString().Should().Be("x");
        label.TryGetProperty("@none", out _).Should().BeFalse();
        suite.VerifyProof(unsecured, proof, VectorPublicKey(proof.VerificationMethod!)).Verified.Should().BeTrue();
    }

    [BbsTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task MandatoryOnlyDisclosure_Verifies(bool repeatMandatoryPointer)
    {
        var (sk, hmacKey) = KeyMaterial();
        var suite = new Bbs2023Cryptosuite();
        var secured = await SecuredWindDocAsync(suite, sk, hmacKey);
        string[] selective = repeatMandatoryPointer ? ["/credentialSubject/sails/1"] : [];

        var reveal = suite.DeriveProof(secured, selective, Convert.FromHexString("113377aa"));
        var (proof, unsecured) = Split(reveal);
        var publicKey = VectorPublicKey(proof.VerificationMethod!);

        var components = Bbs2023ProofValue.ParseDerivedProof(proof.ProofValue!);
        components.SelectiveIndexes.Should().BeEmpty();
        components.MandatoryIndexes.Should().NotBeEmpty();
        var boards = unsecured.GetProperty("credentialSubject").GetProperty("boards");
        boards.GetArrayLength().Should().Be(1);
        boards[0].GetProperty("year").GetInt32().Should().Be(2022);
        boards[0].TryGetProperty("boardName", out _).Should().BeFalse();
        BbsDisclosureAssertions.VerifyAndRejectMismatches(suite, reveal, publicKey);

        var verifier = Bbs2023Cryptosuite.CreateWithProofMessageLimit(0);
        var registry = CryptosuiteRegistry.CreateDefault();
        registry.Register(verifier);
        var message = "The BBS derived proof has a message count of 14, exceeding the verification limit of 0.";
        HasVerificationFailure(verifier.VerifyProof(unsecured, proof, publicKey), message);
        var pipelineResult = new DataIntegrityProofPipeline(registry).Verify(reveal, publicKey);
        pipelineResult.Verified.Should().BeFalse();
        HasVerificationFailure(pipelineResult.ProofResults.Should().ContainSingle().Subject, message);
    }

    [BbsFact]
    public async Task AllMandatoryDocument_IssuesDerivesAndVerifies()
    {
        var (sk, hmacKey) = KeyMaterial();
        var document = Vector("windDoc.json");
        var suite = new Bbs2023Cryptosuite();
        var baseProof = await suite.CreateBaseProofAsync(document, VectorOptions(), sk, hmacKey, [""]);
        var secured = Fx.Mutate(document, value =>
            value["proof"] = JsonSerializer.SerializeToNode(baseProof, DataProofsJsonOptions.Default));

        var reveal = suite.DeriveProof(secured, [], Convert.FromHexString("113377aa"));
        var (proof, unsecured) = Split(reveal);
        var publicKey = VectorPublicKey(proof.VerificationMethod!);

        JsonNode.DeepEquals(JsonNode.Parse(unsecured.GetRawText()), JsonNode.Parse(document.GetRawText()))
            .Should().BeTrue();
        var components = Bbs2023ProofValue.ParseDerivedProof(proof.ProofValue!);
        components.SelectiveIndexes.Should().BeEmpty();
        components.MandatoryIndexes.Should().NotBeEmpty();
        BbsDisclosureAssertions.VerifyAndRejectMismatches(suite, reveal, publicKey);

        var verifier = Bbs2023Cryptosuite.CreateWithProofMessageLimit(0);
        var registry = CryptosuiteRegistry.CreateDefault();
        registry.Register(verifier);
        verifier.VerifyProof(unsecured, proof, publicKey).Verified.Should().BeTrue();
        new DataIntegrityProofPipeline(registry).Verify(reveal, publicKey).Verified.Should().BeTrue();
    }

    [BbsTheory]
    [InlineData(false, 14)]
    [InlineData(true, 0)]
    public async Task DeriveWithoutSelectiveDisclosure_ChecksHeaderAndVerifiesBaseSignature(
        bool allMandatory, int messageCount)
    {
        var (sk, hmacKey) = KeyMaterial();
        var issuer = new Bbs2023Cryptosuite();
        var document = Vector("windDoc.json");
        string[] mandatory = allMandatory ? [""] : Pointers("windMandatory.json");
        var baseProof = await issuer.CreateBaseProofAsync(document, VectorOptions(), sk, hmacKey, mandatory);
        var secured = Fx.Mutate(document, node =>
            node["proof"] = JsonSerializer.SerializeToNode(baseProof, DataProofsJsonOptions.Default));
        var provider = new RecordingHolderProvider();
        var holder = new Bbs2023Cryptosuite(canonicalizer: null, provider);

        var differentIssuer = Fx.Mutate(secured, node => node["issuer"] = "https://vc.example/another-issuer");
        var deriveFromMismatchedDocument = () => holder.DeriveProof(differentIssuer, [], new byte[4]);
        deriveFromMismatchedDocument.Should().Throw<ProofGenerationException>().WithMessage(
            "The base proof's BBS header does not match the document and proof configuration.*");
        provider.VerifiedMessageCounts.Should().BeEmpty();
        provider.DeriveCalls.Should().Be(0);

        var reveal = holder.DeriveProof(secured, [], new byte[4]);
        var (proof, _) = Split(reveal);
        Bbs2023ProofValue.ParseDerivedProof(proof.ProofValue!).SelectiveIndexes.Should().BeEmpty();
        provider.VerifiedMessageCounts.Should().Equal(messageCount);
        provider.DeriveCalls.Should().Be(1);
    }

    [BbsFact]
    public async Task DocumentWithoutRdfStatements_IsRefused()
    {
        var (sk, hmacKey) = KeyMaterial();
        var document = JsonSerializer.Deserialize<JsonElement>("""{"@context":"https://www.w3.org/ns/credentials/v2"}""");
        var act = () => new Bbs2023Cryptosuite().CreateBaseProofAsync(document, VectorOptions(), sk, hmacKey, []);

        (await act.Should().ThrowAsync<ProofGenerationException>()).WithMessage("bbs-2023 needs at least one statement.");
    }

    [BbsFact]
    public async Task UnmappedBlankNodeInTheReveal_IsAVerificationFailure()
    {
        // A holder adds a blank node the derived proof's label map does not cover: the verifier cannot
        // relabel it to a signed message and fails closed with a clear reason.
        var (sk, hmacKey) = KeyMaterial();
        var suite = new Bbs2023Cryptosuite();
        var secured = await SecuredWindDocAsync(suite, sk, hmacKey);
        var reveal = suite.DeriveProof(secured, Pointers("windSelective.json"), Convert.FromHexString("113377aa"));
        var (proof, unsecured) = Split(reveal);
        var publicKey = PublicKeyMaterial.FromRaw(KeyType.Bls12381G2, Fx.KeyGen.FromPrivateKey(KeyType.Bls12381G2, sk).PublicKey);
        var extra = Fx.Mutate(unsecured, document => document["credentialSubject"]!["sponsor"] = new JsonObject { ["sailName"] = "x" });

        var result = suite.VerifyProof(extra, proof, publicKey);

        result.Verified.Should().BeFalse();
        result.Problems.Should().ContainSingle().Which.Message.Should().Contain("label map does not cover");
    }

    private sealed class RecordingHolderProvider : IBbsCryptoProvider
    {
        private readonly DefaultBbsCryptoProvider _provider = new();

        public BbsCiphersuite Ciphersuite => _provider.Ciphersuite;
        public bool IsAvailable => _provider.IsAvailable;
        public List<int> VerifiedMessageCounts { get; } = [];
        public int DeriveCalls { get; private set; }

        public byte[] Sign(ReadOnlySpan<byte> privateKey, IReadOnlyList<byte[]> messages, ReadOnlySpan<byte> header = default)
            => _provider.Sign(privateKey, messages, header);

        public bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> signature, IReadOnlyList<byte[]> messages,
            ReadOnlySpan<byte> header = default)
        {
            VerifiedMessageCounts.Add(messages.Count);
            return _provider.Verify(publicKey, signature, messages, header);
        }

        public byte[] DeriveProof(ReadOnlySpan<byte> publicKey, byte[] signature, IReadOnlyList<byte[]> messages,
            IReadOnlyList<int> revealedIndices, ReadOnlySpan<byte> presentationHeader = default, ReadOnlySpan<byte> header = default)
        {
            DeriveCalls++;
            return _provider.DeriveProof(publicKey, signature, messages, revealedIndices, presentationHeader, header);
        }

        public bool VerifyProof(ReadOnlySpan<byte> publicKey, byte[] proof, IReadOnlyList<byte[]> revealedMessages,
            IReadOnlyList<int> revealedIndices, ReadOnlySpan<byte> presentationHeader, ReadOnlySpan<byte> header = default)
            => _provider.VerifyProof(publicKey, proof, revealedMessages, revealedIndices, presentationHeader, header);
    }

    private sealed class RecordingProofVerifier(bool isAvailable) : IBbsCryptoProvider
    {
        public BbsCiphersuite Ciphersuite => BbsCiphersuite.Bls12381Sha256;

        public bool IsAvailable => isAvailable;

        public int VerifyProofCalls { get; private set; }

        public byte[] Sign(ReadOnlySpan<byte> privateKey, IReadOnlyList<byte[]> messages, ReadOnlySpan<byte> header = default)
            => throw new NotSupportedException();

        public bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> signature, IReadOnlyList<byte[]> messages,
            ReadOnlySpan<byte> header = default)
            => throw new NotSupportedException();

        public byte[] DeriveProof(ReadOnlySpan<byte> publicKey, byte[] signature, IReadOnlyList<byte[]> messages,
            IReadOnlyList<int> revealedIndices, ReadOnlySpan<byte> presentationHeader = default, ReadOnlySpan<byte> header = default)
            => throw new NotSupportedException();

        public bool VerifyProof(ReadOnlySpan<byte> publicKey, byte[] proof, IReadOnlyList<byte[]> revealedMessages,
            IReadOnlyList<int> revealedIndices, ReadOnlySpan<byte> presentationHeader, ReadOnlySpan<byte> header = default)
        {
            VerifyProofCalls++;
            return IsAvailable ? true : throw new BbsUnavailableException("The test provider is unavailable.");
        }
    }
}
