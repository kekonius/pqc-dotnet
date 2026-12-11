# pqc-dotnet

Small, independent recipes that make .NET 10 applications quantum-safe, plus `pqc-doctor`, which reports what a machine supports. The terms below are the ones every spec, ticket, test name and README uses. Seeded from spec #1.

## Language

### Recipes

**Recipe**:
One self-contained piece of guidance: a project, its tests, a benchmark and a five-part README. A reader can lift it out whole because it references no other recipe.
_Avoid_: Sample, example, library, module, package

**Hybrid**:
A protection that uses a classical algorithm and a post-quantum algorithm together, so that it holds as long as either one is unbroken. The default form of every recipe that protects something classical today.
_Avoid_: Composite (only for the IETF composite signature formats), dual, PQ/T

**PQC-only**:
A protection that uses a post-quantum algorithm with no classical partner. Always a separately named option, never the default.
_Avoid_: Pure PQC, quantum-only

**Combiner**:
The single step that turns the shared secrets of a hybrid key exchange into one key, taking each secret in a fixed order and binding the names of the recipe and both algorithms.
_Avoid_: KDF (names the primitive, not the step), mixer, XOR

### Outputs

**Algorithm id**:
A versioned identifier, stored with every output, naming exactly which algorithms and parameter sets produced it. A reader takes the algorithm from its own configuration and checks it against this id; it never infers the algorithm from a length.
_Avoid_: Algorithm name, alg (except for the JOSE header field), cipher suite

**Header**:
The labelled fields at the front of an output (format version, algorithm id, key id, and any public values the reader needs). Bound to the protected content, so changing any header byte makes the output unreadable.
_Avoid_: Metadata, preamble, prefix

**Data key**:
The symmetric key that actually encrypts application data. It is what a wrapped key protects.
_Avoid_: DEK, content key, session key

**Wrapped key**:
The output of hybrid key wrapping: a header plus a data key encrypted for one recipient, from which only that recipient can recover the data key.
_Avoid_: Encrypted key, key blob, envelope

**Envelope**:
The output of the crypto-agility layer: format version, algorithm id, key id and payload. It is what lets a system rotate its default algorithm without a format change.
_Avoid_: Wrapper, container, wrapped key

**Member**:
One algorithm id's way of agreeing a key inside the crypto-agility layer: classical, hybrid or PQC-only. Members differ only in key exchange; the envelope seals the payload the same way for all of them.
_Avoid_: Provider, scheme, suite, strategy

**Rotation**:
Changing the default algorithm id a writer uses, while readers keep accepting the previous ids on their allow-list until those are retired. The chain runs classical, then hybrid, then PQC-only.
_Avoid_: Migration (for the data itself), upgrade

**Allow-list**:
The configured set of algorithm ids a reader accepts. An id not on it is refused, never downgraded to.
_Avoid_: Whitelist, supported algorithms

### Platform

**Capability probe**:
A check of whether this machine's crypto library supports one PQC type or setting, and, when it doesn't, why not. `pqc-doctor` runs the stable probes and the experimental-probes executable runs the rest.
_Avoid_: Feature check, health check, detection

**Capability record**:
The set of capability probe results for one machine, together with the crypto library version and the OS name and build. `pqc-doctor` renders it as text or JSON.
_Avoid_: Report (the rendered form only), diagnostics

**Platform gate**:
The call that opens every PQC test: it skips the test with a reason on an unsupported host, or fails it when `PQC_REQUIRED=1`.
_Avoid_: Guard, skip check, IsSupported check

**OS-scoped test**:
A PQC test about one operating system's crypto library alone, such as an OpenSSL configuration file. Off that OS the platform gate skips it with a reason, and `PQC_REQUIRED=1` leaves the skip a skip: the one exception to that rule.
_Avoid_: Platform-specific test, Linux-only test
