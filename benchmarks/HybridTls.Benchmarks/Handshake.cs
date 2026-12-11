using System.Globalization;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;

namespace HybridTls.Benchmarks;

/// <summary>One full TLS 1.3 handshake from .NET's SslStream to the recipe's Kestrel host.</summary>
internal static class Handshake
{
    public const string PortVariable = "HYBRIDTLS_BENCH_PORT";
    public const string CertificateVariable = "HYBRIDTLS_BENCH_CERT_SHA256";

    public static int PortFromEnvironment() => int.Parse(FromEnvironment(PortVariable), CultureInfo.InvariantCulture);

    private static string FromEnvironment(string name) =>
        Environment.GetEnvironmentVariable(name)
            ?? throw new InvalidOperationException($"{name} is not set: run the benchmarks through Program.");

    public static async Task RunAsync(int port)
    {
        using var tcp = new TcpClient();
        await tcp.ConnectAsync("127.0.0.1", port);
        await using var tls = new SslStream(tcp.GetStream());
        await tls.AuthenticateAsClientAsync(Options);
    }

    /// <summary>Bytes on the wire for one handshake, both directions, TLS records included.</summary>
    public static async Task<(long Sent, long Received)> CountBytesAsync(int port)
    {
        using var tcp = new TcpClient();
        await tcp.ConnectAsync("127.0.0.1", port);
        var counting = new CountingStream(tcp.GetStream());
        await using var tls = new SslStream(counting);
        await tls.AuthenticateAsClientAsync(Options);
        return (counting.BytesWritten, counting.BytesRead);
    }

    // A full handshake every time: no session resumption. The server's throwaway certificate is
    // self-signed, so the client pins its SHA-256 hash rather than building a chain.
    private static SslClientAuthenticationOptions Options
    {
        get
        {
            string pinned = FromEnvironment(CertificateVariable);
            return new()
            {
                TargetHost = "localhost",
                EnabledSslProtocols = SslProtocols.Tls13,
                AllowTlsResume = false,
                RemoteCertificateValidationCallback = (_, certificate, _, _) =>
                    certificate is not null && certificate.GetCertHashString(HashAlgorithmName.SHA256) == pinned,
            };
        }
    }
}
