using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Configs;
using BenchmarkDotNet.Jobs;

namespace HybridTls.Benchmarks;

/// <summary>
/// A full TLS 1.3 handshake (TCP connect included) against the recipe's default profile. Each
/// job runs in its own process with OPENSSL_CONF naming a client profile that offers one group.
/// </summary>
[Config(typeof(ClientGroups))]
[MemoryDiagnoser]
public class HandshakeBenchmarks
{
    private int _port;

    [GlobalSetup]
    public void Setup() => _port = Handshake.PortFromEnvironment();

    [Benchmark]
    public Task FullHandshake() => Handshake.RunAsync(_port);

    private sealed class ClientGroups : ManualConfig
    {
        public ClientGroups()
        {
            AddJob(Job.Default.WithId("X25519").WithEnvironmentVariable("OPENSSL_CONF", ClientProfiles.X25519).AsBaseline());
            AddJob(Job.Default.WithId("X25519MLKEM768").WithEnvironmentVariable("OPENSSL_CONF", ClientProfiles.Hybrid));
        }
    }
}
