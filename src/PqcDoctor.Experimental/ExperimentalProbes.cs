using System.Security.Cryptography;

namespace PqcDoctor.Experimental;

/// <summary>The probes pqc-doctor leaves out because their types are experimental in .NET 10.</summary>
public static class ExperimentalProbes
{
    public const string Tool = "pqc-doctor-experimental";

    public static CapabilityRecord Record(Host host)
    {
        ArgumentNullException.ThrowIfNull(host);

        return host.Record(Tool,
        [
            (nameof(SlhDsa), SlhDsa.IsSupported),
            (nameof(CompositeMLDsa), CompositeMLDsa.IsSupported),
        ]);
    }
}
