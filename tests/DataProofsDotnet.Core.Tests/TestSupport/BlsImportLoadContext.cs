using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Loader;

namespace DataProofsDotnet.Core.Tests.TestSupport;

/// <summary>Isolates native BLS initialization state from the ordinary public-key tests.</summary>
internal sealed class BlsImportLoadContext(Exception? loadFailure = null) : AssemblyLoadContext(isCollectible: true), IDisposable
{
    public Type LoadType(Type original)
        => LoadFromAssemblyPath(original.Assembly.Location).GetType(original.FullName!, throwOnError: true)!;

    public void RegisterHostResolver()
    {
        var binding = LoadFromAssemblyName(new AssemblyName("Nethermind.Crypto.Bls"));
        NativeLibrary.SetDllImportResolver(binding, (_, _, _) => nint.Zero);
    }

    protected override Assembly? Load(AssemblyName assemblyName)
        => assemblyName.Name is "DataProofsDotnet.Core" or "NetCrypto" or "Nethermind.Crypto.Bls"
            ? LoadFromAssemblyPath(Path.Combine(AppContext.BaseDirectory, $"{assemblyName.Name}.dll"))
            : null;

    protected override nint LoadUnmanagedDll(string unmanagedDllName)
        => loadFailure is null ? nint.Zero : throw loadFailure;

    public void Dispose() => Unload();
}
