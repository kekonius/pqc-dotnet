using System.Diagnostics;
using System.Text.RegularExpressions;

namespace HybridTls.Tests;

/// <summary>
/// The probe the README prints: <c>openssl s_client -connect host:port -tls1_3 -groups G &lt;/dev/null</c>.
/// The client offers group G alone, so a completed handshake proves G was negotiated.
/// </summary>
internal static partial class OpenSslProbe
{
    public static async Task<ProbeResult> RunAsync(int port, string group)
    {
        var start = new ProcessStartInfo("openssl", ["s_client", "-connect", $"127.0.0.1:{port}", "-tls1_3", "-groups", group])
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        // The probing client keeps OpenSSL's own defaults: only -groups decides what it offers.
        start.Environment.Remove("OPENSSL_CONF");

        using Process openssl = Process.Start(start) ?? throw new InvalidOperationException("openssl did not start.");
        openssl.StandardInput.Close(); // </dev/null: handshake, then disconnect
        Task<string> stdout = openssl.StandardOutput.ReadToEndAsync();
        Task<string> stderr = openssl.StandardError.ReadToEndAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        await openssl.WaitForExitAsync(timeout.Token);

        var result = new ProbeResult(openssl.ExitCode, await stdout + await stderr);
        // One line per probe in the test output, so a CI log shows which group was negotiated.
        // Not the whole transcript: s_client also prints the session's resumption secret.
        TestContext.Current.TestOutputHelper?.WriteLine(
            $"openssl s_client -tls1_3 -groups {group}: exit code {result.ExitCode}, negotiated {result.NegotiatedGroup ?? "nothing"}");
        return result;
    }
}

/// <summary>What <c>s_client</c> reported: its exit code and everything it printed.</summary>
internal sealed partial record ProbeResult(int ExitCode, string Output)
{
    /// <summary>True when the TLS 1.3 handshake completed with a cipher suite.</summary>
    public bool Completed => ExitCode == 0 && Output.Contains("New, TLSv1.3, Cipher is TLS_", StringComparison.Ordinal);

    /// <summary>
    /// The key-exchange group of a completed handshake. OpenSSL 3.5 prints
    /// "Negotiated TLS1.3 group: X25519MLKEM768" for a hybrid group and
    /// "Peer Temp Key: X25519, 253 bits" for a classical one; for a NIST curve the key line reads
    /// "Peer Temp Key: ECDH, prime256v1, 256 bits", and the curve name is reported.
    /// </summary>
    public string? NegotiatedGroup
    {
        get
        {
            if (!Completed)
            {
                return null;
            }

            Match match = Group().Match(Output);
            return match.Success ? match.Groups["hybrid"].Success ? match.Groups["hybrid"].Value : match.Groups["classical"].Value : null;
        }
    }

    [GeneratedRegex(@"Negotiated TLS1\.3 group: (?<hybrid>\S+)|Peer Temp Key: (?:ECDH, )?(?<classical>[^,\s]+),")]
    private static partial Regex Group();
}
