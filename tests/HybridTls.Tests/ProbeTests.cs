using PlatformGate;

namespace HybridTls.Tests;

// Kestrel runs as its own process and openssl s_client probes it from outside, offering exactly
// one group. .NET cannot report the negotiated group, so the probe is the only witness.
//
// The server's groups come from outside the application on both platforms: on Linux from the
// OPENSSL_CONF profile the process starts with, on Windows from Schannel's machine-wide curve
// list, which the platform gate checks puts x25519_mlkem768 first.
public class ProbeTests
{
    [Fact]
    public async Task Kestrel_negotiates_X25519MLKEM768_with_a_client_that_offers_it_alone()
    {
        Pqc.RequireTlsProbe();
        await using var server = await KestrelProcess.StartAsync(DefaultProfile);

        ProbeResult probe = await OpenSslProbe.RunAsync(server.Port, "X25519MLKEM768");

        probe.NegotiatedGroup.Should().Be("X25519MLKEM768", probe.Summary);
    }

    // The control: the same server still completes a classical handshake, so a refused hybrid
    // probe means the group is off, not that the endpoint is broken. The classical group is the
    // next one in the server's list: X25519 in hybrid.cnf; on Windows P-256, which every Schannel
    // list checked carries (the hosted runner's policy list has no X25519).
    [Fact]
    public async Task Kestrel_falls_back_to_a_classical_group_for_a_client_without_the_hybrid()
    {
        Pqc.RequireTlsProbe();
        await using var server = await KestrelProcess.StartAsync(DefaultProfile);
        (string offered, string reported) = OperatingSystem.IsWindows() ? ("P-256", "prime256v1") : ("X25519", "X25519");

        ProbeResult probe = await OpenSslProbe.RunAsync(server.Port, offered);

        probe.NegotiatedGroup.Should().Be(reported, probe.Summary);
    }

    // On Windows Schannel ignores OPENSSL_CONF, so the server starts without one.
    private static string? DefaultProfile => OperatingSystem.IsWindows() ? null : Profile.Hybrid;
}
