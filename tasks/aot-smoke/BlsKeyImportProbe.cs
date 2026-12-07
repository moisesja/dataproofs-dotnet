using System.Runtime.InteropServices;
using NetCid;
using NetCrypto;

namespace DataProofsDotnet.Tools.AotSmoke;

internal static class BlsKeyImportProbe
{
    public static int CheckResolverConflict()
    {
        // The host registers its resolver before any code initializes the binding.
        // Run this mode separately so the ordinary parity run can use blst.
        NativeLibrary.SetDllImportResolver(typeof(Nethermind.Crypto.Bls).Assembly, static (_, _, _) => nint.Zero);

        const KeyType keyType = KeyType.Bls12381G1;
        // The compressed G1 generator used in NetCrypto's public-key validation fixtures.
        var bytes = Convert.FromHexString("97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb");
        var multikey = Multikey.Encode(keyType.GetMulticodec(), bytes);
        var jwk = JwkConverter.ToPublicJwk(keyType, bytes);

        Check(() => PublicKeyMaterial.FromRaw(keyType, bytes), nameof(PublicKeyMaterial.FromRaw));
        Check(() => PublicKeyMaterial.FromMultikey(multikey), nameof(PublicKeyMaterial.FromMultikey));
        Check(() => PublicKeyMaterial.FromJsonWebKey(jwk), nameof(PublicKeyMaterial.FromJsonWebKey));
        return 0;
    }

    private static void Check(Func<PublicKeyMaterial> import, string factoryName)
    {
        try
        {
            _ = import();
            Gate.Fail($"{factoryName} accepted a key with a duplicate host resolver.");
        }
        catch (BlsPublicKeyValidationUnavailableException ex)
        {
            Gate.Expect(ex.InnerException is TypeInitializationException
                    && ex.GetBaseException() is InvalidOperationException,
                $"{factoryName} preserves the native resolver registration failure");
        }
        catch (Exception ex)
        {
            Gate.Fail($"{factoryName} reported {ex.GetType().Name} for duplicate native resolver registration.");
        }
    }
}
