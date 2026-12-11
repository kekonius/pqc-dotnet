// The whole application: an ordinary Kestrel host. Nothing here names a TLS group.
//
// OpenSSL reads its groups when the process starts, from the file the OPENSSL_CONF
// environment variable names: openssl/hybrid.cnf (X25519MLKEM768, then X25519) or
// openssl/pqc-pinned.cnf (X25519MLKEM768 alone). The certificate and the URL come from
// configuration too, for example:
//
//   OPENSSL_CONF=openssl/hybrid.cnf \
//   Kestrel__Certificates__Default__Path=cert.pem \
//   Kestrel__Certificates__Default__KeyPath=key.pem \
//   dotnet HybridTls.dll --urls https://0.0.0.0:5001

WebApplication app = WebApplication.CreateBuilder(args).Build();

app.MapGet("/", () => "Hello from Kestrel.");

app.Run();
