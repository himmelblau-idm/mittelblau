# Initial protocol implementation

Mittelblau's first implementation supplies the protocol subset needed to test
Himmelblau after Temporary Access Pass authentication. It is a Rust library;
Himmelblau owns the CI-only `blaud` executable and systemd service. This repository
does not install a server, connect to a directory or register real identities.

The `ci` feature supplies one synthetic tenant, user and TAP, with in-memory
device, Hello and token state. It supports federation discovery, the login HTML
configuration and credential-type request, TAP form authentication,
authorization-code/refresh-token exchanges, registration discovery, CSR-based
device registration, Hello key registration, challenge nonces, device-signed PRT
issuance, PRT-backed authorization and PRT v3 access-token exchange. Graph user
and group responses contain the minimal directory fixtures required by the client.

The protocol exchanges use real cryptography:

- Kanidm's `crypto-glue` generates RSA keys and derives MS-OAPXBC session keys
  with its SP800-108 implementation.
- Kanidm's `compact_jwt` signs/verifies JWTs, wraps PRT session keys with
  RSA-OAEP/A256GCM, and authenticates/encrypts PRT v3 responses with `dir/A256GCM`.
- OpenSSL supplies X.509 CSR/certificate and HTTPS handling. Device certificates
  contain the submitted CSR public key; Hello assertions are checked against the
  registered Hello key. The transport public key encrypts the PRT session secret.
- Authorization codes and request challenges are consumed once. Bearer tokens
  must have been issued by this backend. Algorithm selection is constrained by
  the expected proof type, preventing session HMACs from substituting for device
  or Hello RSA signatures.

`Backend` accepts transport-independent requests so protocol rejection cases can
be tested without a socket. `serve` supplies HTTPS. `make_pki` creates fresh CA,
TLS material and `fixture.json`; downstream tests read that file to avoid copying
synthetic identities into their test code. Private key files are created with
mode 0600 and are never included in event diagnostics.

The CI backend also exposes `/__control` for explicit fault injection,
`/__events` for non-secret observations, and `/__cookie` for checking the actual
session-key signature and nonce/time binding of a client-generated PRT cookie.
Himmelblau runs it in a disconnected disposable container. These interfaces
belong to the optional CI backend, not the future production server API.

Run the library's checks with:

```sh
cargo test --locked --all-features
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo fmt --all -- --check
```

Tests include an independently calculated KDF vector, OpenSSL decryption of
Kanidm-generated RSA-OAEP/GCM output, GCM header/tag tampering, cross-algorithm
proof rejection, cookie signature/nonce checks and single-use artifacts. The
downstream Himmelblau tests exercise the installed daemon, PAM/NSS modules,
session broker and native SSO host through this wire implementation.

Unimplemented grants/routes fail. Passwords, device-code authentication,
Authenticator/FIDO bootstrapping, Intune, Kerberos, PRT renewal and general tenant
or directory management are outside this first subset. Add those protocols when
a concrete client test requires them, preserving the shared cryptographic
implementation and the real request/response boundaries.
