# Entra ID-compatible server implementation

`server::EntraServer` is Mittelblau's Entra ID-compatible implementation. The
initial subset implements TAP login, federation discovery, login HTML and
credential-type negotiation, authorization-code/refresh-token exchanges,
registration discovery, CSR-based device registration, Hello key registration,
challenge nonces, device-signed PRT issuance, PRT-backed authorization, PRT v3
access tokens, and the Graph user/group responses used by Himmelblau.

`ServerConfig` supplies identity and hostname configuration. The initial model
supports one tenant, principal and device with in-memory state. These are current
implementation limits, to be extended in this same server implementation.

## API and cryptography

`EntraServer::dispatch` processes transport-independent requests; `server::serve`
exposes HTTPS. Both are normal library APIs, available without feature flags.
The caller supplies CA/TLS material and `ServerConfig`.

- Kanidm's `crypto-glue` generates RSA keys and derives MS-OAPXBC session keys
  using SP800-108.
- Kanidm's `compact_jwt` signs and verifies JWTs, wraps PRT session keys with
  RSA-OAEP/A256GCM, and encrypts/authenticates PRT v3 responses with `dir/A256GCM`.
- OpenSSL handles X.509 CSR/certificate and HTTPS operations. Device certificates
  bind the submitted CSR public key. Hello proofs use the registered Hello key;
  PRT session secrets are encrypted to the registered transport key.
- Challenges and authorization codes are consumed once. Issued bearer tokens,
  proof algorithm types, token audience/client binding, Hello assertions, and
  PRT v3 issuer/audience/validity are checked by the implemented protocol paths.

## TODO

Unimplemented routes/grants currently return errors; their implementation is TODO:

- Persistent server state and signing-key management/rotation.
- Multiple tenants, principals and devices; directory/credential-provider integration.
- Full TAP lifecycle, expiration and management APIs.
- Password, device-code, Authenticator, FIDO and federated authentication.
- Remaining OAuth/OIDC discovery, policy/consent and Graph operations.
- PRT renewal, Intune, Kerberos and device attestation.

These limitations do not define a separate mock protocol. New behavior belongs
in the same Entra-compatible implementation.

## Test support

Himmelblau owns the CI-only `blaud` executable and service. It consumes this server
with `test-support` enabled. `test_support` provides the synthetic identity,
temporary CA/TLS material, fixture metadata, fault injection (`/__control`),
events (`/__events`) and cookie verification (`/__cookie`) used by that harness.
The normal build excludes these interfaces and fixture credentials.

Tests cover default server configuration, exclusion of test endpoints, real
JWT/JWE operations, an independently calculated KDF vector, independent OpenSSL
RSA-OAEP/GCM decryption, tampering and algorithm confusion, cookie nonce binding,
single-use artifacts and token audiences. Both the normal build and the build
with test support are tested in CI. Himmelblau tests the protocol implementation
through installed PAM/NSS, broker and native SSO components.
