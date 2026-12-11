namespace HybridTls.Tests;

/// <summary>The recipe's OpenSSL config files, as copied beside the build output.</summary>
internal static class Profile
{
    public const string Hybrid = "hybrid.cnf";
    public const string PqcPinned = "pqc-pinned.cnf";

    public static string PathOf(string profile) => System.IO.Path.Combine(AppContext.BaseDirectory, "openssl", profile);
}
