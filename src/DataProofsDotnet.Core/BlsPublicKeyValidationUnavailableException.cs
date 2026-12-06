namespace DataProofsDotnet;

/// <summary>
/// Reports a host failure when initializing the native validator for a BLS12-381 public key.
/// </summary>
/// <remarks>
/// Created by the library when public-key import encounters this host fault.
/// The original failure is retained in the exception chain, starting at <see cref="Exception.InnerException"/>.
/// </remarks>
public sealed class BlsPublicKeyValidationUnavailableException : DataProofsException
{
    internal BlsPublicKeyValidationUnavailableException(Exception innerException)
        : base("The native BLS public-key validator could not load.", innerException)
    {
    }
}
