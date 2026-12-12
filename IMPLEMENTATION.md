# Implementation status

Mittelblau exposes one Entra-compatible implementation through `server::EntraServer`.
Default and all-feature builds expose the same protocol behavior. The separate
`tests/test-server` crate owns fixture credentials, fault injection and control
endpoints and consumes only public APIs. `test-support` is a compatibility no-op.
Existing TAP/device/Hello/PRT CI paths exercise that shared implementation.

## Authentication

`server::authentication::AuthenticationPolicy` configures local PBKDF2 password
verifiers, RFC 6238 six-digit SHA-1 TOTP, scheduled/expiring/single-use TAPs,
trusted enrolled WebAuthn keys, delivery methods and required MFA. Default policy
preserves the original configured TAP for compatibility. Set `legacy_tap: false`
for password/MFA deployments. Set `tap_passwordless: false` to permit TAP only
after primary password verification. An empty ServerConfig TAP cannot authenticate.

Password sign-in supports the libhimmelblau/ESTS `$Config` contract. Required MFA
advertises enrolled methods and uses BeginAuth/EndAuth/ProcessAuth. TOTP and
out-of-band SMS/email codes have bounded attempts; voice approvals use polling.
`ConsolidatedTelephony` completes as `OneWaySMS`. Challenge state expires and is
bound to context, canary, session and method. TOTP replay counters, account
cooldowns, delivery limits and challenge state survive snapshots. Microsoft
Authenticator number matching supports password + notification and passwordless Remote NGC.
The embedder supplies an authenticated DeliveryProvider callback; no mobile app or Microsoft push gateway is implemented.

The authorize endpoint serves an interactive Mittelblau page when the request
accepts HTML. It uses credential discovery, MFA challenges and token issuance
from the same principal partition as the API. A login hint selects the initial
account and the user can switch accounts before authenticating. Cancelling a
live attempt consumes its challenge and returns `access_denied` with the client
state. Browser sign-in uses preconfigured client consent and creates no persistent
browser SSO session.

FIDO bootstrap preserves the initiating page state. Assertion verification checks
P-256/RSA signatures, origin/RP, challenge, presence/verification, optional user
handle and counter. Enrollment is a trusted embedding API, not an unauthenticated
key-registration endpoint. Passwordless possession without UV is not reported
as MFA. Local authenticated password change implements SSPR begin/poll/confirm;
it invalidates outstanding sign-in grants. Directory password changes need the
external directory's own integration.

`DeliveryProvider`, `CredentialProvider` and `FederationProvider` attach real
integrations. Federation trust verification (signature, issuer, audience,
conditions, replay and context) belongs to the configured trust adapter; no
built-in SAML signature validator is claimed. Delivery destinations are masked
in public method descriptions. Providers must enforce their own deadlines.

## OAuth, directory and Graph

The server implements code/PKCE S256, client-bound refresh, password grants that
refuse interactive MFA/password-change bypass, application client credentials
with separately registered roles, RFC 8628 device authorization and revocation.
Device-code approval requires a separately authenticated issued user bearer and
an explicit decision; the informational verification page is not a standalone
browser login/consent application. The embedding application supplies that UI.
Pending/slow_down/denied/expired/single-use behavior is enforced.

Authorization code responses include an opaque GUID `session_state`, separate
from client `state`, stored with the authorization grant. This response metadata
does not implement OIDC session checking or logout. PRT browser cookies use the
same signature/nonce/assurance checks as the corresponding header; conflicts fail.

OIDC discovery, JWKS, user-info, instance discovery and managed-user realm
responses support client setup. Application tokens contain roles rather than
user scopes; only registered delegated grants authorize the implemented Graph
and DRS routes. Delegated permissions and actual authentication assurance are
preserved in issued artifacts. New consent does not enlarge old bearers.

Graph supports the original user/memberOf responses and pagination, user/group
collections within the selected partition, group lookup/displayName filter,
selected beta user attributes and permission-gated TAP create/list/delete.
Remaining Graph paths fail closed. These are not complete Graph/SCIM APIs.

`directory::DirectoryServer` holds isolated tenant/principal/device partitions.
The embedding directory must resolve the partition before dispatch. The simple
`serve` convenience function still serves one configured principal/device and
does not install new authentication policies. `serve_with_backend` accepts a
configured EntraServer with its providers and restored state; embedders may also
dispatch from their own transport.

## Cryptography and durability

Kanidm `compact_jwt`/`crypto-glue` implement RSA JWT signing, session-key wrapping,
MS-OAPXBC KDF and authenticated JWE. OpenSSL supplies X.509/TLS and credential
primitives. KDF v2 verifies using SHA256(ctx || raw decoded JWT payload), rejecting
unknown KDF versions. Legacy HMAC-authenticated PRT renewal uses the observed TLS-protected CBC
response framing (historically labelled A256GCM with an empty tag). V3 remains
authenticated GCM. Renewal preserves the session
key and assurance, binds the broker identity/nonce, and encrypts its response.

`enable_persistence(path, key)` opts into an AES-256-GCM encrypted snapshot,
including private signing material, credentials, replay state and grants.
Snapshots bind to ServerConfig, write through private temporary files, fsync and
atomic rename, and authenticate before restore. Wrong keys/configurations and
corruption fail closed. A dispatch storage failure stops further dispatch.

Snapshots require a private local directory and a single writer. The embedding
application owns the 256-bit encryption key; do not store it alongside the
snapshot. Snapshot rollback is outside this storage model. Call `checkpoint()`
after trusted configuration/enrollment APIs outside dispatch. Attach runtime
providers and configure current policy **before** restoring. Current explicit
policy/providers win; matching credential replay counters retain their high-water
marks and prior grants are revoked. Provider-dependent snapshots refuse restore
without those adapters. Version 2 snapshots intentionally reject the earlier
experimental format. Read-only requests do not rewrite an unchanged snapshot.
See [embedding and restore ownership](docs/EMBEDDING.md). `rotate_signing_key()` commits the new private key and
retained public keys together; old JWKS remain for previously issued tokens.

## Validation and TODO scope

Unit/protocol tests cover cryptographic vectors, actual signed WebAuthn
assertions, state tampering, MFA retries/replay/limits, assurance propagation,
TAP lifecycle/permissions, device grants, password change, snapshot corruption,
key rotation, directory partition isolation and the original CI contracts.
`tests/interop` runs 15 scenarios with published unmodified libhimmelblau over
HTTPS. CI uses loopback-only networking and requires runtime witnesses for all
60 inventoried HTTP call sites, distinguishing actual client requests from
labelled rejection probes for blocked private continuations. See its README
for precise coverage limits and the scoped client workarounds.

`tests/research-clients` additionally runs pinned unmodified ROADtools and native
PowerShell AADInternals OAuth/PRT/TOTP cases over the same HTTPS fixture. Reviewed
AADInternals compatibility patches and unfiled client findings are documented
there. Microsoft documentation governs covered behavior; the eSTS synthesis and
client source are labelled observations where public documentation has gaps.

The complete TODO audit and implementation proposal are in
[docs/RESEARCH.md](docs/RESEARCH.md). Unfinished work includes automatic multi-user
HTTP routing, shared directory/multi-device credential state, transactional
multi-process persistence, full Graph/SCIM/consent administration, client families,
WebAuthn registration/attestation, built-in signed federation, full PRT v3/v4 and
PoP/OBO, Intune/MDM, Kerberos/KDC, TPM attestation and production transport deadlines.
These remain real integrations to implement; this change does not claim to
complete them or silently return simulated success.
