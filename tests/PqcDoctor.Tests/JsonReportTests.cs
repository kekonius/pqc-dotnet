using System.Text.Json;
using PqcDoctor;

namespace PqcDoctor.Tests;

public class JsonReportTests
{
    [Fact]
    public void The_JSON_report_parses_and_carries_the_fields_of_the_text_report()
    {
        CapabilityRecord record = Records.NothingSupportedOn(Records.AlpineWithOpenSsl355);

        using JsonDocument json = JsonDocument.Parse(ReportRenderer.RenderJson(record));
        JsonElement root = json.RootElement;

        root.GetProperty("tool").GetString().Should().Be("pqc-doctor");
        root.GetProperty("os").GetString().Should().Be("Alpine Linux v3.23");
        root.GetProperty("osBuild").GetString().Should().Be("6.8.0.1");
        root.GetProperty("cryptoLibrary").GetString().Should().Be("OpenSSL 3.5.5");
        root.GetProperty("openSslAffectedByCve2026_2673").GetBoolean().Should().BeTrue();

        JsonElement mlKem = root.GetProperty("capabilities")[0];
        mlKem.GetProperty("name").GetString().Should().Be("MLKem");
        mlKem.GetProperty("supported").GetBoolean().Should().BeFalse();
        mlKem.GetProperty("reason").GetString().Should().Be("OpenSSL 3.5.5 does not provide it");
    }

    [Fact]
    public void Every_value_in_the_text_report_is_in_the_JSON_report()
    {
        CapabilityRecord record = Records.NothingSupportedOn(Records.OldWindows);

        string json = ReportRenderer.RenderJson(record);

        string[] lines = ReportRenderer.RenderText(record).Split('\n');
        // Values start in one column; the OS line shows where.
        int valueColumn = lines.Single(line => line.StartsWith("OS:", StringComparison.Ordinal)).IndexOf(record.OsDescription, StringComparison.Ordinal);
        string[] textValues = lines.Skip(1)
            .Where(line => line.Length > valueColumn && !line.StartsWith("CVE-", StringComparison.Ordinal))
            .Select(line => line[valueColumn..].Replace("not supported: ", "", StringComparison.Ordinal))
            .Where(value => value != "supported")
            .ToArray();
        textValues.Should().NotBeEmpty();
        using JsonDocument parsed = JsonDocument.Parse(json);
        string[] jsonStrings = Strings(parsed.RootElement).ToArray();
        jsonStrings.Should().Contain(textValues);
        parsed.RootElement.GetProperty("openSslAffectedByCve2026_2673").ValueKind.Should().Be(JsonValueKind.Null);
    }

    [Fact]
    public void A_supported_capability_has_a_null_reason_in_JSON()
    {
        using JsonDocument json = JsonDocument.Parse(ReportRenderer.RenderJson(Records.AlpineWithoutMLDsa()));

        json.RootElement.GetProperty("capabilities")[0].GetProperty("reason").ValueKind.Should().Be(JsonValueKind.Null);
    }

    private static IEnumerable<string> Strings(JsonElement element) => element.ValueKind switch
    {
        JsonValueKind.String => [element.GetString()!],
        JsonValueKind.Object => element.EnumerateObject().SelectMany(p => Strings(p.Value)),
        JsonValueKind.Array => element.EnumerateArray().SelectMany(Strings),
        _ => [],
    };
}
