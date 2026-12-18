using NetCrypto;

namespace DataProofsDotnet.Rdfc.Tests.TestSupport;

/// <summary>
/// AC-8 instrument for <c>bbs-2023</c> (issue #44): wraps an <see cref="ICapableKeyStore"/> and
/// records every member invoked through it, as <c>Core.Tests</c>' <c>RecordingKeyStore</c> does.
/// <see cref="TamperSignature"/> lets a test stand in for a store that
/// answers <see cref="SignBbsAsync"/> wrongly, and the tokens each call received are kept.
/// </summary>
internal sealed class RecordingCapableKeyStore : ICapableKeyStore, IDisposable
{
    private readonly ICapableKeyStore _inner;
    private readonly List<string> _calls = [];
    private readonly List<CancellationToken> _tokens = [];

    public RecordingCapableKeyStore(ICapableKeyStore inner) => _inner = inner;

    /// <summary>A store over NetCrypto's in-memory backend that advertises BBS signing.</summary>
    public static RecordingCapableKeyStore WithBbs()
        => new(new CapableInMemoryKeyStore(Fx.KeyGen, Fx.Crypto, new DefaultBbsCryptoProvider(BbsCiphersuite.Bls12381Sha256)));

    /// <summary>The recorded member names, in invocation order; overloads are told apart by a suffix.</summary>
    public IReadOnlyList<string> Calls => _calls;

    /// <summary>The cancellation token each recorded call received, in invocation order.</summary>
    public IReadOnlyList<CancellationToken> Tokens => _tokens;

    /// <summary>The last BBS signing request the store received.</summary>
    public KeyBbsSignRequest? LastBbsRequest { get; private set; }

    /// <summary>Replaces the key info the inner store reported for <c>GetInfoAsync(alias, instanceId)</c>.</summary>
    public Func<StoredKeyInfo, StoredKeyInfo>? TamperInfo { get; set; }

    /// <summary>Replaces the signature the inner store produced (request, genuine signature → returned).</summary>
    public Func<KeyBbsSignRequest, byte[], byte[]>? TamperSignature { get; set; }

    public void ClearCalls()
    {
        _calls.Clear();
        _tokens.Clear();
    }

    private void Record(string name, CancellationToken ct)
    {
        _calls.Add(name);
        _tokens.Add(ct);
    }

    public KeyStoreNamespaceId NamespaceId => _inner.NamespaceId;

    public Task<KeyStoreCapabilitySet> GetCapabilitiesAsync(CancellationToken ct = default)
    {
        Record(nameof(GetCapabilitiesAsync), ct);
        return _inner.GetCapabilitiesAsync(ct);
    }

    public Task<KeyMutationResult> GenerateAsync(KeyGenerateRequest request, CancellationToken ct = default)
    {
        Record(nameof(GenerateAsync) + "(request)", ct);
        return _inner.GenerateAsync(request, ct);
    }

    public Task<KeyMutationResult> ImportAsync(KeyImportRequest request, CancellationToken ct = default)
    {
        Record(nameof(ImportAsync) + "(request)", ct);
        return _inner.ImportAsync(request, ct);
    }

    public Task<KeyDeleteResult> DeleteAsync(KeyDeleteRequest request, CancellationToken ct = default)
    {
        Record(nameof(DeleteAsync) + "(request)", ct);
        return _inner.DeleteAsync(request, ct);
    }

    public Task<KeyMutationOutcome?> GetMutationOutcomeAsync(KeyMutationKind kind, KeyOperationId operationId, CancellationToken ct = default)
    {
        Record(nameof(GetMutationOutcomeAsync), ct);
        return _inner.GetMutationOutcomeAsync(kind, operationId, ct);
    }

    public async Task<StoredKeyInfo?> GetInfoAsync(string alias, KeyInstanceId instanceId, CancellationToken ct = default)
    {
        Record(nameof(GetInfoAsync) + "(alias, instanceId)", ct);
        var info = await _inner.GetInfoAsync(alias, instanceId, ct).ConfigureAwait(false);
        return info is not null && TamperInfo is { } tamper ? tamper(info) : info;
    }

    public Task<byte[]> SignAsync(KeySignRequest request, CancellationToken ct = default)
    {
        Record(nameof(SignAsync) + "(request)", ct);
        return _inner.SignAsync(request, ct);
    }

    public async Task<byte[]> SignBbsAsync(KeyBbsSignRequest request, CancellationToken ct = default)
    {
        Record(nameof(SignBbsAsync), ct);
        LastBbsRequest = request;
        var signature = await _inner.SignBbsAsync(request, ct).ConfigureAwait(false);
        return TamperSignature is { } tamper ? tamper(request, signature) : signature;
    }

    public Task<byte[]> DeriveSharedSecretAsync(KeyAgreementRequest request, CancellationToken ct = default)
    {
        Record(nameof(DeriveSharedSecretAsync) + "(request)", ct);
        return _inner.DeriveSharedSecretAsync(request, ct);
    }

    public Task<StoredKeyInfo?> GetInfoAsync(string alias, CancellationToken ct = default)
    {
        Record(nameof(GetInfoAsync) + "(alias)", ct);
        return _inner.GetInfoAsync(alias, ct);
    }

    public Task<IReadOnlyList<StoredKeyInfo>> ListKeysAsync(CancellationToken ct = default)
    {
        Record(nameof(ListKeysAsync), ct);
        return _inner.ListKeysAsync(ct);
    }

    public Task<RecoverableSignature> SignDigestAsync(KeySignDigestRequest request, CancellationToken ct = default)
    {
        Record(nameof(SignDigestAsync) + "(request)", ct);
        return _inner.SignDigestAsync(request, ct);
    }

    public Task<ISigner> CreateSignerAsync(
        string alias, KeyInstanceId instanceId, KeyStoreAlgorithmId algorithm, CancellationToken ct = default)
    {
        Record(nameof(CreateSignerAsync), ct);
        return _inner.CreateSignerAsync(alias, instanceId, algorithm, ct);
    }

    public KeyBbsBlindSignRequest? LastBlindRequest { get; private set; }

    public Func<KeyBbsBlindSignRequest, byte[], byte[]?>? TamperBlindSignature { get; set; }

    public async Task<byte[]> SignBbsBlindAsync(KeyBbsBlindSignRequest request, CancellationToken ct = default)
    {
        Record(nameof(SignBbsBlindAsync), ct);
        LastBlindRequest = request;
        var signature = await _inner.SignBbsBlindAsync(request, ct).ConfigureAwait(false);
        return TamperBlindSignature is { } tamper ? tamper(request, signature)! : signature;
    }

    public KeyBbsPseudonymSignRequest? LastPseudonymRequest { get; private set; }

    public Func<KeyBbsPseudonymSignRequest, byte[], byte[]?>? TamperPseudonymSignature { get; set; }

    public async Task<byte[]> SignBbsPseudonymAsync(KeyBbsPseudonymSignRequest request, CancellationToken ct = default)
    {
        Record(nameof(SignBbsPseudonymAsync), ct);
        LastPseudonymRequest = request;
        var signature = await _inner.SignBbsPseudonymAsync(request, ct).ConfigureAwait(false);
        return TamperPseudonymSignature is { } tamper ? tamper(request, signature)! : signature;
    }

    /// <summary>
    /// Test setup: imports <paramref name="keyPair"/> under <paramref name="alias"/> through the
    /// request-based <see cref="ImportAsync"/> (recorded), and returns the stored key's info.
    /// </summary>
    public async Task<StoredKeyInfo> ImportKeyAsync(string alias, KeyPair keyPair)
    {
        using var material = TransferableKeyMaterial.FromKeyPair(keyPair);
        var result = await ImportAsync(new KeyImportRequest(NewOperationId(), alias, material)).ConfigureAwait(false);
        return result.Info;
    }

    /// <summary>A fresh operation id for a request-based mutation.</summary>
    public static KeyOperationId NewOperationId() => new(Guid.NewGuid().ToString());

    public void Dispose() => (_inner as IDisposable)?.Dispose();
}
