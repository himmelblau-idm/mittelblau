# Mittelblau

Mittelblau is an Entra ID-compatible authentication server implementation in Rust.
It uses Kanidm's `compact_jwt` and `crypto-glue` libraries for protocol cryptography.

The initial implementation supports a small part of Entra ID: TAP authentication,
device registration, Hello key provisioning, PRT issuance and access-token/SSO
exchanges. Additional behavior is TODO; this is the implementation that will be
extended as more of the Entra protocols are supported.

## Using the implementation

The normal library API is `mittelblau::server`. `EntraServer` processes protocol
requests and `serve` runs its HTTPS transport. `ServerConfig` supplies the current
single tenant/principal, TAP, identity IDs, service hostnames and registered
clients with exact redirect URIs and consented API permissions. Server behavior
is available with the default Cargo features and does not depend on CI fixtures.

The current state is in memory and supports one principal/device. Persistent
storage, multiple identities, directory integration and additional authentication
methods are TODO. See [implementation status and TODOs](IMPLEMENTATION.md) and
[design and roadmap](DESIGN.md).

## Tests and the first consumer

Himmelblau's CI-only `blaud` executable is the first consumer of the server.
It exercises the same protocol implementation through real PAM/NSS, broker and
native SSO clients. `blaud` is currently built and run only in Himmelblau CI.

The optional `test-support` feature adds fixture configuration, temporary PKI,
fault injection and observation endpoints. Those helpers are separate from the
server implementation and are absent from the normal build.

```sh
cargo test --locked --no-default-features
cargo test --locked --all-features
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo fmt --all -- --check
```

