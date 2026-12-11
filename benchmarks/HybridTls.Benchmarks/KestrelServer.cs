using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;

namespace HybridTls.Benchmarks;

/// <summary>
/// The recipe's Kestrel host as its own process, with OPENSSL_CONF naming its default profile
/// and a throwaway P-256 certificate, deleted with the server.
/// </summary>
// tests/HybridTls.Tests/KestrelProcess.cs starts the same host on purpose: benchmarks and tests
// share no project, so each keeps its own copy.
internal sealed partial class KestrelServer : IAsyncDisposable
{
    private readonly Process _process;
    private readonly string _directory;

    private KestrelServer(Process process, string directory, int port, string certificateSha256)
    {
        _process = process;
        _directory = directory;
        Port = port;
        CertificateSha256 = certificateSha256;
    }

    public int Port { get; }

    /// <summary>The throwaway certificate's SHA-256 hash, for the client to pin.</summary>
    public string CertificateSha256 { get; }

    public static async Task<KestrelServer> StartAsync()
    {
        string directory = Directory.CreateTempSubdirectory("hybrid-tls-bench-").FullName;
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string certificateSha256;
        using (X509Certificate2 certificate = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1)))
        {
            await File.WriteAllTextAsync(Path.Combine(directory, "cert.pem"), certificate.ExportCertificatePem());
            certificateSha256 = certificate.GetCertHashString(HashAlgorithmName.SHA256);
        }

        WritePrivateKeyPem(key, Path.Combine(directory, "key.pem"));

        var start = new ProcessStartInfo(DotnetHost(), [Path.Combine(AppContext.BaseDirectory, "HybridTls.dll"), "--urls", "https://127.0.0.1:0"])
        {
            RedirectStandardOutput = true,
            UseShellExecute = false,
        };
        start.Environment["OPENSSL_CONF"] = Path.Combine(AppContext.BaseDirectory, "openssl", "hybrid.cnf");
        start.Environment["Kestrel__Certificates__Default__Path"] = Path.Combine(directory, "cert.pem");
        start.Environment["Kestrel__Certificates__Default__KeyPath"] = Path.Combine(directory, "key.pem");
        start.Environment["ASPNETCORE_ENVIRONMENT"] = "Production";
        start.Environment["Logging__LogLevel__Default"] = "Warning";
        start.Environment["Logging__LogLevel__Microsoft.Hosting.Lifetime"] = "Information";

        Process process = Process.Start(start)!;
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        while (await process.StandardOutput.ReadLineAsync(timeout.Token) is { } line)
        {
            Match match = ListeningOn().Match(line);
            if (match.Success)
            {
                // Keep draining stdout so a chatty server never blocks on a full pipe.
                _ = process.StandardOutput.BaseStream.CopyToAsync(Stream.Null, CancellationToken.None);
                return new KestrelServer(process, directory, int.Parse(match.Groups[1].Value, CultureInfo.InvariantCulture), certificateSha256);
            }
        }

        process.Kill(entireProcessTree: true);
        throw new InvalidOperationException("Kestrel exited before it reported a listening port.");
    }

    public async ValueTask DisposeAsync()
    {
        _process.Kill(entireProcessTree: true);
        await _process.WaitForExitAsync();
        _process.Dispose();
        Directory.Delete(_directory, recursive: true);
    }

    // The throwaway key goes to disk without ever becoming a string: DER and PEM live in arrays
    // that are cleared once the file is written. The StreamWriter's own buffers are not cleared;
    // acceptable for a key generated per test run and deleted with its directory.
    private static void WritePrivateKeyPem(AsymmetricAlgorithm key, string path)
    {
        byte[] der = key.ExportPkcs8PrivateKey();
        char[] pem = [];
        try
        {
            pem = PemEncoding.Write("PRIVATE KEY", der);
            using var writer = new StreamWriter(path);
            writer.Write(pem);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(der);
            Array.Clear(pem);
        }
    }

    /// <summary>The dotnet host running this process: &lt;root&gt;/shared/Microsoft.NETCore.App/&lt;version&gt;/ to &lt;root&gt;/dotnet.</summary>
    public static string DotnetHost()
    {
        string host = Path.GetFullPath(Path.Combine(RuntimeEnvironment.GetRuntimeDirectory(), "..", "..", "..", "dotnet"));
        return File.Exists(host) ? host : "dotnet";
    }

    [GeneratedRegex(@"Now listening on: https://127\.0\.0\.1:(\d+)")]
    private static partial Regex ListeningOn();
}
