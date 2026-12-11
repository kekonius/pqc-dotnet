using System.Security.Cryptography;

namespace PqcDoctor.Experimental;

/// <summary>The probes pqc-doctor leaves out because their types are experimental in .NET 10.</summary>
public static class ExperimentalProbes
{
    public static CapabilityRecord Record(Host host)
    {
        ArgumentNullException.ThrowIfNull(host);

        return host.Record(ToolName.Experimental,
        [
            (CapabilityName.SlhDsa, SlhDsa.IsSupported),
            (CapabilityName.CompositeMLDsa, CompositeMLDsa.IsSupported),
        ]);
    }
}
