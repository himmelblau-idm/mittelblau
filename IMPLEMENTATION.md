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
- Challenges and authorization codes expire after five minutes and are consumed once. Issued bearer tokens,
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
bounded events (`/__events`) and cookie verification (`/__cookie`) used by that harness.
The normal build excludes these interfaces and fixture credentials.

Tests cover default server configuration, exclusion of test endpoints, real
JWT/JWE operations, an independently calculated KDF vector, independent OpenSSL
RSA-OAEP/GCM decryption, tampering and algorithm confusion, cookie nonce binding,
single-use artifacts and token audiences. Both the normal build and the build
with test support are tested in CI. Himmelblau tests the protocol implementation
through installed PAM/NSS, broker and native SSO components.


## Protocol checks added for CI

- OAuth state is echoed on TAP redirects; OIDC nonce is carried into ID tokens.
  Advertised PKCE uses S256 and requires the matching verifier at redemption.
- Issued bearer tokens carry an enforced audience and one-hour expiry. Graph
  tokens cannot authorize device registration, and DRS tokens cannot read Graph.
- Refresh grants retain their client binding and expire after one day in this
  initial implementation. Successful redemption issues a replacement without
  revoking the old token, matching Entra reuse behavior. Each requested resource/scope must be consented in the configured client policy.
  First-party client-family refresh behavior remains TODO.
- Login sessions, challenges, authorization codes and PRTs have enforced expiry;
  `EntraServer::with_clock` allows deterministic expiry tests without sleeping.
- RSA device/Hello proofs and HMAC session proofs have distinct expected types.
  An absent registered key cannot fall back to accepting a session proof.
- Group membership supports pagination. Configuration supplies additional groups
  and a page size; the CI fixture places its allowed group on the second page.
- Dispatch returns HTTP errors for unsupported paths/grants and Graph bearer
  rejection. Test event file writes are bounded and nonfatal, and are compiled
  out of the normal build. Disconnected request bodies do not stop the listener.
- Generated X.509 chains include key identifiers and are checked using OpenSSL's
  strict verification mode.

Client registrations and consent are configured in memory; registration/consent
management APIs, signing-key discovery/rotation, and durable state remain TODO.

## Review hardening

`ServerConfig.clients` lists registered public clients. Each `ClientConfig`
contains exact redirect URIs, API audiences and consented delegated permissions,
and whether that client may bootstrap a PRT. Authorization requests validate
client, redirect, and consent before creating a session. Code redemption requires
the original redirect and client. PKCE accepts S256 with RFC 7636 challenge and
verifier syntax; legacy flows that do not advertise PKCE remain supported.

Refreshes may target another consented resource, but cannot invent consent or
switch clients. Omitting `scope` and `resource` keeps the original grant. A
new `scope` replaces it. A new `resource` without a new `scope` keeps a scope
that already targets that resource; a scope qualified for a different audience
is dropped, and the token uses the consented permissions of the requested
resource. Sending both rejects a qualified scope whose audience disagrees with
`resource`. The token response `scope` lists the granted permissions, plus any
requested OpenID scopes, rather than echoing the raw request. Non-v3 PRT
bootstrap additionally requires the original client's DRS refresh grant and
explicit PRT permission. Graph and enrollment endpoints enforce
resource-specific delegated permissions as well as audience and expiry.

HTTP status and OAuth or Graph error codes are chosen from a typed protocol
error. Rewording a diagnostic does not change the wire response. Errors that
are not protocol failures, such as a malformed body, remain HTTP 400.
Unknown Graph routes require a Graph bearer first, so a missing token is 401.

Login sessions and `srv_challenge` nonces expire after five minutes and are
also capped at 1024 outstanding entries. Other artifacts keep their existing
TTLs.

Four request workers read bodies before taking the shared state lock. One
stalled body blocks only its worker. Four stalled bodies fill the pool and
block further clients until one read finishes or the client disconnects.
tiny_http does not expose the accepted socket, so this transport has no
per-connection read deadline. Body, response and diagnostic failures on a
worker are isolated to that request. Production transport hardening beyond
the current HTTPS implementation remains follow-up work.
