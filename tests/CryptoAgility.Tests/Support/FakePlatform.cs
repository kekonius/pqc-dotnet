namespace CryptoAgility.Tests;

/// <summary>The capability seam, faked: <c>MLKem.IsSupported</c> cannot be.</summary>
internal sealed class FakePlatform(bool mlKem, bool ecdh) : IAgilityPlatform
{
    public bool IsMLKemSupported => mlKem;

    public bool IsEcdhP256Supported => ecdh;
}
