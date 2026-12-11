namespace MlDsaJwt.Benchmarks;

/// <summary>The two claim sets measured: none beyond the recipe's own, and a typical access token's.</summary>
internal static class Claims
{
    public static readonly MlDsaTokenOptions Options = new("https://issuer.example", "api");

    public static readonly IReadOnlyDictionary<string, object> None = new Dictionary<string, object>();

    public static readonly IReadOnlyDictionary<string, object> Typical = new Dictionary<string, object>
    {
        ["sub"] = "8f14e45f-ceea-467f-a8e5-0b0c3a2f6d1e",
        ["scope"] = "orders.read orders.write invoices.read",
        ["tid"] = "tenant-42",
        ["azp"] = "web-frontend",
        ["roles"] = new[] { "orders.admin", "invoices.viewer" },
        ["jti"] = "6c84fb90-12c4-11e1-840d-7b25c5ee775a",
    };
}
