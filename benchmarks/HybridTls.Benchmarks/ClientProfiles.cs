namespace HybridTls.Benchmarks;

/// <summary>The client's OpenSSL configs: each offers one group, so the server negotiates exactly it.</summary>
internal static class ClientProfiles
{
    public static string Hybrid => Path.Combine(AppContext.BaseDirectory, "client", "x25519mlkem768.cnf");

    public static string X25519 => Path.Combine(AppContext.BaseDirectory, "client", "x25519.cnf");

    /// <summary>The size table's rows; null keeps OpenSSL 3.5's own client defaults.</summary>
    public static IEnumerable<(string Label, string? Profile)> All =>
    [
        ("X25519MLKEM768 alone", Hybrid),
        ("X25519 alone", X25519),
        ("OpenSSL 3.5 defaults (X25519MLKEM768 and X25519 key shares)", null),
    ];
}
