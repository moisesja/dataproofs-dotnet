namespace DataProofsDotnet;

/// <summary>
/// Reports a host failure when initializing the native validator for a BLS12-381 public key.
/// </summary>
/// <remarks>The original loader or initialization failure is retained in <see cref="Exception.InnerException"/>.</remarks>
public sealed class BlsPublicKeyValidationUnavailableException : DataProofsException
{
    internal BlsPublicKeyValidationUnavailableException(Exception innerException)
        : base("The native BLS public-key validator could not load.", innerException)
    {
    }
}
