# Mittelblau

Mittelblau is an embeddable Entra ID-compatible authentication server in Rust,
using Kanidm's `compact_jwt` and `crypto-glue` for protocol cryptography.

It implements TAP, password and local MFA, trusted-key WebAuthn assertions,
OAuth/OIDC code/PKCE/refresh/device/application grants, signed device registration,
Hello/PRT exchanges and a bounded Graph subset. It is an evolving protocol
implementation with explicit limitations, not a complete replacement for Entra ID.

`server::EntraServer` accepts transport-independent requests. Configure local
credentials using `set_authentication`, attach directory/delivery providers as
needed, and optionally enable encrypted snapshots with `enable_persistence`.
The caller supplies CA/TLS material, ServerConfig and the snapshot encryption
key. No open administrative or enrollment UI is installed. Trusted embedding
APIs manage policy and enrolled credentials. Default policy preserves the original
static TAP; disable `legacy_tap` when configuring password/MFA accounts.

`server::serve` is a convenience HTTPS listener for the original single-principal
configuration. Embedders using new policies or directory partitions should
configure their EntraServer and use `serve_with_backend` or call `dispatch` from their transport.

Open the authorize URL in a browser to sign in with the methods enrolled for the
configured principal. The interactive page supports account hints, password,
Temporary Access Pass, MFA, WebAuthn and required local password changes. It
returns a query-mode authorization code to the registered callback. API clients
can continue to drive the ESTS configuration and endpoints directly.

The [browser CI](tests/browser/) drives Chromium against a loopback HTTPS
fixture and redeems the observed redirect using published libhimmelblau. It also
exercises a generic OIDC client with a loopback redirect and nonce.

See [implementation status](IMPLEMENTATION.md), the [source research and complete
TODO proposal](docs/RESEARCH.md), and the original [design](DESIGN.md).
The disposable [test server](tests/test-server/) is a separate consumer of the
public library API. Fixture credentials, fault injection and control endpoints
live under `tests/`, never in the library. The legacy `test-support` feature is
a compatibility no-op. See the [embedding contract](docs/EMBEDDING.md).

```sh
cargo test --locked --no-default-features
cargo test --locked --all-features
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo clippy --locked --all-targets --no-default-features -- -D warnings
cargo fmt --all -- --check
```

The [independent client test](tests/interop/README.md) runs published libhimmelblau
over HTTPS in a disposable Linux runner; it does not use a Microsoft tenant.

Additional [ROADtools and native PowerShell AADInternals CI](tests/research-clients/README.md)
checks OAuth, device enrollment, PRT renewal/cookies and TOTP over real local TLS,
with pinned source/dependencies, loopback-only execution and sanitized evidence.
Client findings and reviewed AADInternals patches are documented separately.
