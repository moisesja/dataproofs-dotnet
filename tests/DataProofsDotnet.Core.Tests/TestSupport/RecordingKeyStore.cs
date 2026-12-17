using NetCrypto;

namespace DataProofsDotnet.Core.Tests.TestSupport;

/// <summary>
/// AC-8 instrument: wraps an <see cref="ICapableKeyStore"/> (NetCrypto's
/// <see cref="CapableInMemoryKeyStore"/> in these tests) and records every
/// <see cref="ICapableKeyStore"/> member invoked through it.
/// <see cref="CreateSignerAsync"/> returns a <see cref="KeyInstanceSigner"/> bound to THIS
/// wrapper, so the signer's signing calls are recorded too.
/// </summary>
internal sealed class RecordingKeyStore : ICapableKeyStore, IDisposable
{
    private readonly ICapableKeyStore _inner;
    private readonly List<string> _calls = [];

    public RecordingKeyStore(ICapableKeyStore inner) => _inner = inner;

    /// <summary>A recording store over NetCrypto's in-memory backend.</summary>
    public static RecordingKeyStore InMemory() => new(new CapableInMemoryKeyStore(Fx.KeyGen, Fx.Crypto));

    /// <summary>The recorded member names, in invocation order.</summary>
    public IReadOnlyList<string> Calls => _calls;

    public void ClearCalls() => _calls.Clear();

    /// <summary>
    /// Test setup: imports <paramref name="keyPair"/> under <paramref name="alias"/> through the
    /// request-based <see cref="ImportAsync"/> (recorded), and returns the stored key's info.
    /// </summary>
    public async Task<StoredKeyInfo> ImportKeyAsync(string alias, KeyPair keyPair)
    {
        using var material = TransferableKeyMaterial.FromKeyPair(keyPair);
        var result = await ImportAsync(
            new KeyImportRequest(new KeyOperationId(Guid.NewGuid().ToString()), alias, material)).ConfigureAwait(false);
        return result.Info;
    }

    public KeyStoreNamespaceId NamespaceId => _inner.NamespaceId;

    public Task<KeyStoreCapabilitySet> GetCapabilitiesAsync(CancellationToken ct = default)
    {
        _calls.Add(nameof(GetCapabilitiesAsync));
        return _inner.GetCapabilitiesAsync(ct);
    }

    public Task<KeyMutationResult> GenerateAsync(KeyGenerateRequest request, CancellationToken ct = default)
    {
        _calls.Add(nameof(GenerateAsync));
        return _inner.GenerateAsync(request, ct);
    }

    public Task<KeyMutationResult> ImportAsync(KeyImportRequest request, CancellationToken ct = default)
    {
        _calls.Add(nameof(ImportAsync));
        return _inner.ImportAsync(request, ct);
    }

    public Task<KeyDeleteResult> DeleteAsync(KeyDeleteRequest request, CancellationToken ct = default)
    {
        _calls.Add(nameof(DeleteAsync));
        return _inner.DeleteAsync(request, ct);
    }

    public Task<KeyMutationOutcome?> GetMutationOutcomeAsync(
        KeyMutationKind kind, KeyOperationId operationId, CancellationToken ct = default)
    {
        _calls.Add(nameof(GetMutationOutcomeAsync));
        return _inner.GetMutationOutcomeAsync(kind, operationId, ct);
    }

    public Task<StoredKeyInfo?> GetInfoAsync(string alias, CancellationToken ct = default)
    {
        _calls.Add(nameof(GetInfoAsync));
        return _inner.GetInfoAsync(alias, ct);
    }

    public Task<StoredKeyInfo?> GetInfoAsync(string alias, KeyInstanceId instanceId, CancellationToken ct = default)
    {
        _calls.Add(nameof(GetInfoAsync));
        return _inner.GetInfoAsync(alias, instanceId, ct);
    }

    public Task<IReadOnlyList<StoredKeyInfo>> ListKeysAsync(CancellationToken ct = default)
    {
        _calls.Add(nameof(ListKeysAsync));
        return _inner.ListKeysAsync(ct);
    }

    public Task<byte[]> SignAsync(KeySignRequest request, CancellationToken ct = default)
    {
        _calls.Add(nameof(SignAsync));
        return _inner.SignAsync(request, ct);
    }

    public Task<RecoverableSignature> SignDigestAsync(KeySignDigestRequest request, CancellationToken ct = default)
    {
        _calls.Add(nameof(SignDigestAsync));
        return _inner.SignDigestAsync(request, ct);
    }

    public async Task<ISigner> CreateSignerAsync(
        string alias, KeyInstanceId instanceId, KeyStoreAlgorithmId algorithm, CancellationToken ct = default)
    {
        _calls.Add(nameof(CreateSignerAsync));

        // Bind the signer to the wrapper (not the inner store) so its SignAsync calls are
        // recorded. The info and capability lookups are the instrument's own plumbing, the work a
        // store does inside CreateSignerAsync, so they go to the inner store unrecorded.
        var info = await _inner.GetInfoAsync(alias, instanceId, ct).ConfigureAwait(false)
            ?? throw new KeyNotFoundException($"No key instance '{instanceId}' under alias '{alias}'.");
        var capabilities = await _inner.GetCapabilitiesAsync(ct).ConfigureAwait(false);
        var capability = capabilities.Find(info.KeyType, KeyStoreOperation.Sign, algorithm)
            ?? throw new KeyStoreException(KeyStoreError.Unsupported, $"The store does not advertise '{algorithm}' for {info.KeyType}.");
        return new KeyInstanceSigner(this, info, capability);
    }

    public Task<byte[]> SignBbsAsync(KeyBbsSignRequest request, CancellationToken ct = default)
    {
        _calls.Add(nameof(SignBbsAsync));
        return _inner.SignBbsAsync(request, ct);
    }

    public Task<byte[]> SignBbsBlindAsync(KeyBbsBlindSignRequest request, CancellationToken ct = default)
    {
        _calls.Add(nameof(SignBbsBlindAsync));
        return _inner.SignBbsBlindAsync(request, ct);
    }

    public Task<byte[]> SignBbsPseudonymAsync(KeyBbsPseudonymSignRequest request, CancellationToken ct = default)
    {
        _calls.Add(nameof(SignBbsPseudonymAsync));
        return _inner.SignBbsPseudonymAsync(request, ct);
    }

    public Task<byte[]> DeriveSharedSecretAsync(KeyAgreementRequest request, CancellationToken ct = default)
    {
        _calls.Add(nameof(DeriveSharedSecretAsync));
        return _inner.DeriveSharedSecretAsync(request, ct);
    }

    public void Dispose() => (_inner as IDisposable)?.Dispose();
}
