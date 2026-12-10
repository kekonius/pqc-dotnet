using System.Text;

namespace PqcDoctor;

/// <summary>Renders a capability record. Pure: the same record always gives the same text.</summary>
public static class ReportRenderer
{
    private const int LabelWidth = 17;

    public static string RenderText(CapabilityRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);

        var text = new StringBuilder()
            .Append("pqc-doctor capability record\n\n")
            .Append(Line("OS:", record.OsDescription))
            .Append(Line("OS build:", record.OsBuild))
            .Append(Line("Crypto library:", record.CryptoLibrary))
            .Append('\n');

        foreach (Capability capability in record.Capabilities)
        {
            text.Append(Line(capability.Name, capability.IsSupported ? "supported" : "not supported"));
        }

        return text.ToString();
    }

    private static string Line(string label, string value) => $"{label.PadRight(LabelWidth)}{value}\n";
}
