namespace DataProofsDotnet.Rdfc.Internal;

/// <summary>
/// The <see cref="System.Diagnostics.CodeAnalysis.ExperimentalAttribute"/> diagnostic for the <c>bbs-2023</c>
/// anonymous holder binding API (issue #73). The feature follows an at-risk W3C optional feature over Blind BBS
/// draft-05, which later drafts superseded, so its API and wire profile can change in a minor release (RELEASING.md).
/// </summary>
internal static class HolderBindingExperiment
{
    public const string DiagnosticId = "DPD0001";

    public const string UrlFormat = "https://github.com/moisesja/dataproofs-dotnet/blob/main/README.md#bind-a-bbs-credential-to-its-holder";
}
