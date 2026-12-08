using System.Text.Json;
using DataProofsDotnet.DataIntegrity;
using DataProofsDotnet.Rdfc.DataIntegrity;
using FluentAssertions;
using Xunit;

namespace DataProofsDotnet.Rdfc.Tests;

/// <summary>
/// Code written against 2.1.0 can take <c>Bbs2023Cryptosuite.VerifyProof</c> as a method group or look it up by
/// name. A second public method with that name breaks both: <c>var verify = suite.VerifyProof;</c> stops compiling
/// with CS8917, because a method group whose candidates differ in signature has no natural delegate type, and
/// <c>GetMethod("VerifyProof")</c> throws <see cref="System.Reflection.AmbiguousMatchException"/>. The expected
/// presentation header therefore has its own method name (PR #88 review). For the same reason, selecting a base
/// proof by its ID is <c>DeriveProofById</c>, not a second <c>DeriveProof</c> (PR #90 review). Compiling this file is
/// half the test.
/// </summary>
public class Bbs2023SourceCompatibilityTests
{
    [Fact]
    public void VerifyProof_MethodGroupAndNameLookup_StillBindAsIn210()
    {
        var suite = new Bbs2023Cryptosuite();

        var verify = suite.VerifyProof;
        verify.Should().BeOfType<Func<JsonElement, DataIntegrityProof, PublicKeyMaterial, ProofVerificationResult>>();

        var lookup = () => typeof(Bbs2023Cryptosuite).GetMethod(nameof(Bbs2023Cryptosuite.VerifyProof));
        lookup.Should().NotThrow().Which!.GetParameters().Select(p => p.ParameterType).Should().Equal(
            typeof(JsonElement), typeof(DataIntegrityProof), typeof(PublicKeyMaterial));
    }

    [Fact]
    public void DeriveProof_MethodGroupAndNameLookup_StillBindAsIn210()
    {
        var suite = new Bbs2023Cryptosuite();

        var derive = suite.DeriveProof;
        derive.Should().BeOfType<Func<JsonElement, IReadOnlyList<string>, ReadOnlyMemory<byte>, JsonElement>>();

        var lookup = () => typeof(Bbs2023Cryptosuite).GetMethod(nameof(Bbs2023Cryptosuite.DeriveProof));
        lookup.Should().NotThrow().Which!.GetParameters().Select(p => p.ParameterType).Should().Equal(
            typeof(JsonElement), typeof(IReadOnlyList<string>), typeof(ReadOnlyMemory<byte>));
    }
}
