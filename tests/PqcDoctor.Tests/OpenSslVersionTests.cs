using PqcDoctor;

namespace PqcDoctor.Tests;

public class OpenSslVersionTests
{
    [Theory]
    [InlineData("OpenSSL 3.5.5", true)]
    [InlineData("OpenSSL 3.5.6", false)]
    [InlineData("OpenSSL 3.6.1", true)]
    [InlineData("OpenSSL 3.6.2", false)]
    [InlineData("OpenSSL 3.0.13", false)]
    public void The_CVE_2026_2673_flag_turns_off_at_3_5_6_and_3_6_2(string version, bool affected)
    {
        OpenSslVersion.Parse(version).IsAffectedByCve2026_2673.Should().Be(affected);
    }

    [Theory]
    [InlineData("OpenSSL 3.5")]
    [InlineData("LibreSSL 3.5.6")]
    public void A_version_without_a_patch_level_is_refused(string version)
    {
        Action parse = () => OpenSslVersion.Parse(version);

        parse.Should().Throw<FormatException>();
    }

    [Fact]
    public void The_patch_level_is_read_from_the_version_number_OpenSSL_reports()
    {
        // OPENSSL_VERSION_NUMBER for 3.5.10 is 0x305000A0.
        OpenSslVersion.FromVersionNumber(0x305000A0).ToString().Should().Be("OpenSSL 3.5.10");
    }
}
