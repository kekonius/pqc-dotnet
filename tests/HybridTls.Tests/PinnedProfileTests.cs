using PlatformGate;

namespace HybridTls.Tests;

// The PQC-pinned profile is an OPENSSL_CONF file, so these tests are about OpenSSL alone. On
// Windows Kestrel runs on Schannel, which never reads the file; the Windows half of the recipe
// has no pinned variant, and its hybrid handshake is proven by ProbeTests.
public class PinnedProfileTests
{
    private const string OpenSslOnly =
        "OPENSSL_CONF profiles configure OpenSSL; Kestrel on this OS does not use OpenSSL for TLS. " +
        "ProbeTests prove the hybrid handshake here";

    // The control: OpenSSL's own defaults accept X25519, so only a server that read the pinned
    // profile refuses it. This is also the check that proves a deployment reads its OPENSSL_CONF.
    [Fact]
    public async Task The_PQC_pinned_profile_refuses_a_client_that_offers_only_X25519()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), OpenSslOnly);
        Pqc.RequireTlsProbe();
        await using var server = await KestrelProcess.StartAsync(Profile.PqcPinned);

        ProbeResult probe = await OpenSslProbe.RunAsync(server.Port, "X25519");

        probe.Completed.Should().BeFalse(probe.Summary);
        probe.Alert.Should().Contain("alert handshake failure", probe.Summary);
    }

    [Fact]
    public async Task The_PQC_pinned_profile_negotiates_X25519MLKEM768()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), OpenSslOnly);
        Pqc.RequireTlsProbe();
        await using var server = await KestrelProcess.StartAsync(Profile.PqcPinned);

        ProbeResult probe = await OpenSslProbe.RunAsync(server.Port, "X25519MLKEM768");

        probe.NegotiatedGroup.Should().Be("X25519MLKEM768", probe.Summary);
    }
}
