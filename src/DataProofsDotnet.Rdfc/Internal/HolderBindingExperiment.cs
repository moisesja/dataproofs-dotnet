namespace DataProofsDotnet.Rdfc.Internal;

/// <summary>
/// The <see cref="System.Diagnostics.CodeAnalysis.ExperimentalAttribute"/> diagnostic for the <c>bbs-2023</c> optional
/// features: anonymous holder binding (issue #73) and pseudonyms (issue #74). Each follows an at-risk W3C optional feature
/// over an IRTF CFRG draft-05 profile (Blind BBS, BBS per-verifier linkability) that later drafts superseded, so their API
/// and wire profiles can change in a minor release (RELEASING.md). One diagnostic covers both.
/// </summary>
internal static class HolderBindingExperiment
{
    public const string DiagnosticId = "DPD0001";

    public const string UrlFormat = "https://github.com/moisesja/dataproofs-dotnet/blob/main/README.md#bind-a-bbs-credential-to-its-holder";

    public const string PseudonymUrlFormat = "https://github.com/moisesja/dataproofs-dotnet/blob/main/README.md#pseudonymous-bbs-presentations";
}
