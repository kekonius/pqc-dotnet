using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using BenchmarkDotNet.Running;
using HybridTls.Benchmarks;

// A child run measures one handshake's bytes under the client profile its OPENSSL_CONF names.
if (args is ["--handshake-bytes", string portText])
{
    (long sent, long received) = await Handshake.CountBytesAsync(int.Parse(portText, CultureInfo.InvariantCulture));
    Console.WriteLine($"{sent} {received}");
    return 0;
}

if (!OperatingSystem.IsLinux() || !MLKem.IsSupported)
{
    Console.Error.WriteLine($"Needs Linux with OpenSSL 3.5 or newer ({RuntimeInformation.OSDescription}); nothing to measure.");
    return 1;
}

// The server is the recipe as shipped: its default profile, X25519MLKEM768 then X25519.
await using KestrelServer server = await KestrelServer.StartAsync();
// The benchmark processes inherit these: where the server is, and the certificate to pin.
Environment.SetEnvironmentVariable(Handshake.PortVariable, server.Port.ToString(CultureInfo.InvariantCulture));
Environment.SetEnvironmentVariable(Handshake.CertificateVariable, server.CertificateSha256);

// Sizes are deterministic for a given pair of profiles: measure them once, before timing anything.
// OPENSSL_CONF is read once per process, so each client profile runs in its own process.
Console.WriteLine("| Client offers | Client sent (bytes) | Client received (bytes) |");
Console.WriteLine("| ------------- | ------------------: | ----------------------: |");
foreach ((string label, string? profile) in ClientProfiles.All)
{
    Console.WriteLine($"| {label} | {string.Join(" | ", await CountInChildAsync(server.Port, profile))} |");
}

// Warm the server before timing: the first job would otherwise also pay for Kestrel's JIT.
for (int i = 0; i < 2000; i++)
{
    await Handshake.RunAsync(server.Port);
}

BenchmarkSwitcher.FromAssembly(typeof(HandshakeBenchmarks).Assembly).Run(args);
return 0;

static async Task<string[]> CountInChildAsync(int port, string? profile)
{
    var start = new ProcessStartInfo(KestrelServer.DotnetHost(), [typeof(Handshake).Assembly.Location, "--handshake-bytes", port.ToString(CultureInfo.InvariantCulture)])
    {
        RedirectStandardOutput = true,
        UseShellExecute = false,
    };
    if (profile is null)
    {
        start.Environment.Remove("OPENSSL_CONF");
    }
    else
    {
        start.Environment["OPENSSL_CONF"] = profile;
    }

    using Process child = Process.Start(start)!;
    string output = await child.StandardOutput.ReadToEndAsync();
    await child.WaitForExitAsync();
    return output.Trim().Split(' ');
}
