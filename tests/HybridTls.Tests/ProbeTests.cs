using PlatformGate;

namespace HybridTls.Tests;

// Kestrel runs as its own process with OPENSSL_CONF naming one of the recipe's profiles, and
// openssl s_client probes it from outside, offering exactly one group. .NET cannot report the
// negotiated group, so the probe is the only witness.
public class ProbeTests
{
    // Why these tests skip on Windows: Kestrel there runs on Schannel, which ignores OPENSSL_CONF.
    internal const string OffLinux =
        "the OPENSSL_CONF profiles are an OpenSSL setting; on Windows Kestrel runs on Schannel, whose proof is #12";

    [Fact]
    public async Task The_default_profile_negotiates_X25519MLKEM768_with_a_client_that_offers_it_alone()
    {
        Pqc.RequireOpenSslProbe(OffLinux);
        await using var server = await KestrelProcess.StartAsync(Profile.Hybrid);

        ProbeResult probe = await OpenSslProbe.RunAsync(server.Port, "X25519MLKEM768");

        probe.NegotiatedGroup.Should().Be("X25519MLKEM768", probe.Output);
    }

    [Fact]
    public async Task The_default_profile_falls_back_to_X25519_for_a_client_without_the_hybrid()
    {
        Pqc.RequireOpenSslProbe(OffLinux);
        await using var server = await KestrelProcess.StartAsync(Profile.Hybrid);

        ProbeResult probe = await OpenSslProbe.RunAsync(server.Port, "X25519");

        probe.NegotiatedGroup.Should().Be("X25519", probe.Output);
    }

    // The control: OpenSSL's own defaults accept X25519, so only a server that read the pinned
    // profile refuses it. This is also the check that proves a deployment reads its OPENSSL_CONF.
    [Fact]
    public async Task The_PQC_pinned_profile_refuses_a_client_that_offers_only_X25519()
    {
        Pqc.RequireOpenSslProbe(OffLinux);
        await using var server = await KestrelProcess.StartAsync(Profile.PqcPinned);

        ProbeResult probe = await OpenSslProbe.RunAsync(server.Port, "X25519");

        probe.Completed.Should().BeFalse(probe.Output);
        probe.Output.Should().Contain("alert handshake failure");
    }

    [Fact]
    public async Task The_PQC_pinned_profile_negotiates_X25519MLKEM768()
    {
        Pqc.RequireOpenSslProbe(OffLinux);
        await using var server = await KestrelProcess.StartAsync(Profile.PqcPinned);

        ProbeResult probe = await OpenSslProbe.RunAsync(server.Port, "X25519MLKEM768");

        probe.NegotiatedGroup.Should().Be("X25519MLKEM768", probe.Output);
    }
}
