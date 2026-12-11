using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;

namespace HybridTls.Tests;

/// <summary>
/// The recipe's Kestrel host, run as its own process the way a deployment runs it: on Linux
/// OPENSSL_CONF names a profile, and the certificate and URL come from configuration. The certificate is a
/// throwaway one, generated per server and deleted with it.
/// </summary>
// benchmarks/HybridTls.Benchmarks/KestrelServer.cs starts the same host on purpose: benchmarks
// and tests share no project, so each keeps its own copy.
internal sealed partial class KestrelProcess : IAsyncDisposable
{
    private static readonly TimeSpan StartTimeout = TimeSpan.FromSeconds(30);

    private readonly Process _process;
    private readonly string _directory;

    private KestrelProcess(Process process, string directory, int port)
    {
        _process = process;
        _directory = directory;
        Port = port;
    }

    public int Port { get; }

    /// <param name="profile">The OPENSSL_CONF profile, or null to start without one (Windows, where Schannel reads none).</param>
    public static async Task<KestrelProcess> StartAsync(string? profile)
    {
        string directory = Directory.CreateTempSubdirectory("hybrid-tls-").FullName;
        (string certPath, string keyPath) = WriteThrowawayCertificate(directory);

        var start = new ProcessStartInfo(DotnetHost(), [Path.Combine(AppContext.BaseDirectory, "HybridTls.dll"), "--urls", "https://127.0.0.1:0"])
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        start.Environment.Remove("OPENSSL_CONF");
        if (profile is not null)
        {
            start.Environment["OPENSSL_CONF"] = Profile.PathOf(profile);
        }

        start.Environment["Kestrel__Certificates__Default__Path"] = certPath;
        start.Environment["Kestrel__Certificates__Default__KeyPath"] = keyPath;
        start.Environment["ASPNETCORE_ENVIRONMENT"] = "Production";
        start.Environment.Remove("ASPNETCORE_URLS");

        Process process = Process.Start(start) ?? throw new InvalidOperationException("dotnet did not start.");
        try
        {
            return new KestrelProcess(process, directory, await ReadListeningPortAsync(process));
        }
        catch
        {
            await StopAsync(process, directory);
            throw;
        }
    }

    public ValueTask DisposeAsync() => StopAsync(_process, _directory);

    private static async ValueTask StopAsync(Process process, string directory)
    {
        if (!process.HasExited)
        {
            process.Kill(entireProcessTree: true);
        }

        await process.WaitForExitAsync();
        process.Dispose();
        Directory.Delete(directory, recursive: true);
    }

    // Kestrel logs "Now listening on: https://127.0.0.1:<port>" once it has bound port 0.
    private static async Task<int> ReadListeningPortAsync(Process process)
    {
        using var timeout = new CancellationTokenSource(StartTimeout);
        var seen = new List<string>();
        try
        {
            while (await process.StandardOutput.ReadLineAsync(timeout.Token) is { } line)
            {
                seen.Add(line);
                Match match = ListeningOn().Match(line);
                if (match.Success)
                {
                    return int.Parse(match.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture);
                }
            }
        }
        catch (OperationCanceledException)
        {
        }

        string stderr = process.HasExited ? await process.StandardError.ReadToEndAsync() : "";
        throw new InvalidOperationException(
            $"Kestrel did not report a listening port within {StartTimeout.TotalSeconds} s.\n{string.Join('\n', seen)}\n{stderr}");
    }

    // P-256 on Linux. RSA-2048 on Windows: with an ECDSA certificate, Schannel refused a client
    // that offered X25519MLKEM768 alone (alert 70) on the hosted runner, while an RSA one
    // negotiated it (docs/research/windows-schannel-hybrid-tls.md).
    private static (string CertPath, string KeyPath) WriteThrowawayCertificate(string directory)
    {
        using AsymmetricAlgorithm key = OperatingSystem.IsWindows() ? RSA.Create(2048) : ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CertificateRequest request = key switch
        {
            RSA rsa => new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
            ECDsa ecdsa => new CertificateRequest("CN=localhost", ecdsa, HashAlgorithmName.SHA256),
            _ => throw new InvalidOperationException(),
        };
        using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));

        string certPath = Path.Combine(directory, "cert.pem");
        string keyPath = Path.Combine(directory, "key.pem");
        File.WriteAllText(certPath, certificate.ExportCertificatePem());
        WritePrivateKeyPem(key, keyPath);
        return (certPath, keyPath);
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

    // The dotnet host that runs these tests: <root>/shared/Microsoft.NETCore.App/<version>/ -> <root>/dotnet.
    private static string DotnetHost()
    {
        string root = Path.GetFullPath(Path.Combine(RuntimeEnvironment.GetRuntimeDirectory(), "..", "..", ".."));
        string host = Path.Combine(root, OperatingSystem.IsWindows() ? "dotnet.exe" : "dotnet");
        return File.Exists(host) ? host : "dotnet";
    }

    [GeneratedRegex(@"Now listening on: https://127\.0\.0\.1:(\d+)")]
    private static partial Regex ListeningOn();
}
