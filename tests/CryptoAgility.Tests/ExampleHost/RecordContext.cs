using System.Text;

namespace CryptoAgility.Tests.ExampleHost;

/// <summary>
/// The context an example host binds to each envelope: "{tenant}/{record}". The scope comes
/// first and a tenant id holds no '/', so the scope part is unambiguous.
/// </summary>
public static class RecordContext
{
    public static byte[] For(string tenantId, string recordId)
    {
        if (tenantId.Length == 0 || !tenantId.All(c => char.IsAsciiLetterOrDigit(c) || c == '-'))
        {
            throw new ArgumentException("A tenant id is ASCII letters, digits and '-'.", nameof(tenantId));
        }

        return Encoding.UTF8.GetBytes($"{tenantId}/{recordId}");
    }

    /// <summary>The tenant part, for the key store's scope check.</summary>
    public static string ScopeOf(ReadOnlySpan<byte> context)
    {
        int slash = context.IndexOf((byte)'/');
        return slash <= 0 ? "" : Encoding.UTF8.GetString(context[..slash]);
    }
}
