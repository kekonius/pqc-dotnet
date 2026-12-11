using System.Text;
using System.Text.Json;

namespace PqcDoctor;

/// <summary>Renders a capability record as text or JSON. Pure: the same record always gives the same output.</summary>
public static class ReportRenderer
{
    private const int LabelWidth = 17;

    public static string RenderText(CapabilityRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);

        var text = new StringBuilder()
            .Append(record.Tool).Append(" capability record\n\n")
            .Append(Line("OS:", record.OsDescription))
            .Append(Line("OS build:", record.OsBuild))
            .Append(Line("Crypto library:", record.CryptoLibrary))
            .Append(Line("CVE-2026-2673:", record.OpenSslAffectedByCve2026_2673 switch
            {
                true => "affected: upgrade OpenSSL to 3.5.6, 3.6.2 or later",
                false => "not affected",
                null => "not applicable: the crypto library is not OpenSSL",
            }))
            .Append('\n');

        foreach (Capability capability in record.Capabilities)
        {
            text.Append(Line(capability.Name, capability.IsSupported ? "supported" : $"not supported: {capability.Reason}"));
        }

        return text.ToString();
    }

    /// <summary>The same fields as <see cref="RenderText"/>, as one indented JSON object.</summary>
    public static string RenderJson(CapabilityRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);

        using var buffer = new MemoryStream();
        using (var json = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = true }))
        {
            json.WriteStartObject();
            json.WriteString("tool", record.Tool);
            json.WriteString("os", record.OsDescription);
            json.WriteString("osBuild", record.OsBuild);
            json.WriteString("cryptoLibrary", record.CryptoLibrary);
            if (record.OpenSslAffectedByCve2026_2673 is bool affected)
            {
                json.WriteBoolean("openSslAffectedByCve2026_2673", affected);
            }
            else
            {
                json.WriteNull("openSslAffectedByCve2026_2673");
            }

            json.WriteStartArray("capabilities");
            foreach (Capability capability in record.Capabilities)
            {
                json.WriteStartObject();
                json.WriteString("name", capability.Name);
                json.WriteBoolean("supported", capability.IsSupported);
                json.WriteString("reason", capability.Reason);
                json.WriteEndObject();
            }

            json.WriteEndArray();
            json.WriteEndObject();
        }

        return Encoding.UTF8.GetString(buffer.ToArray()) + "\n";
    }

    private static string Line(string label, string value) => $"{label.PadRight(LabelWidth)}{value}\n";
}
