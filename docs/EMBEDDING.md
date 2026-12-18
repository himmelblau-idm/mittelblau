# Embedding contract

`mittelblau` is the reusable protocol library. An application such as Samba owns
its directory, credential verifiers, tenant/principal routing, CA keys, transport,
policy and persistence key. No fixture credentials are compiled into normal or
all-feature library builds. There is no built-in test control route.

Create an `EntraServer` with caller-owned `ServerConfig` and
`EntraServer::from_authority(config, ca, private_key)` (or its clock-injection
variant). The CA certificate must match the supplied key. The file-based
constructors and HTTPS listener are conveniences, not requirements. Implement
`CredentialProvider` for directory password verification, `DeliveryProvider` for
local SMS/email/voice integration, and `FederationProvider` for a fully validated
federation trust. Attach them through the public setters. Configure policy and
enrolled keys through the trusted APIs; never expose those setters as anonymous
HTTP administration. `DirectoryServer` provides explicit partition dispatch;
automatic multi-user HTTP routing remains the embedding application's job.

Pass transport-independent `Request` values to `dispatch` and return the resulting
`Reply`. `serve_with_backend` is an optional TLS transport for a configured server.
`take_protocol_events` drains bounded protocol metadata; it does not write files
or install observation endpoints. A secret-free `mfa_delivery_failed` event
provides failure classification; adapters own detailed redacted gateway diagnostics.
The embedding application decides whether and
where to publish it. Provider implementations must enforce deadlines and must
not log codes, transaction handles or unmasked principals. Delivery attempts
(including uncertain failures) are capped at ten per five minutes, separately from
the five-success delivery limit; either limit preserves retry with another method.
Provider delivery
errors are reduced to a generic protocol error rather than reflected to clients.

## Restore order and authority

On startup, construct the server, configure the current policy and confidential
clients, attach runtime providers, then call `enable_persistence(path, key)`.
Explicit caller authentication policy supersedes stored local policy. A TAP-only
`replace_tap` updates only TAP fields, preserving stored MFA/password policy.
`clear_confidential_clients` explicitly restores a public-client-only registry;
to disable a client completely, remove its ID from ServerConfig. Matching
TOTP, WebAuthn and TAP credentials retain replay high-water marks. Runtime
providers are retained; snapshots that previously required providers cannot be
restored without them. This prevents silently falling back to local passwords.
Supplying current configuration invalidates prior sessions and issued grants
rather than restoring authorization under an obsolete configuration. Without
explicit caller policy, stored local policy can be restored.

The current encrypted format is version 2; the earlier unpublished experimental
format fails closed and requires explicit reset/re-enrollment. Use a private
single-writer directory and keep the encryption key separate. Rollback-resistant
storage and multi-process transactions are not provided. Dispatch checkpoints
mutations, including failed-credential counters, while read-only requests skip
unchanged snapshots. Call `checkpoint` after trusted API changes outside dispatch.

## Explicit test consumer

`tests/test-server` is a separate, unpublished crate depending on Mittelblau with
default features disabled. It owns the disposable PKI/credentials, loopback TLS
executable, `/__control`, `/__events`, failure injection and optional event file.
It wraps public `EntraServer::dispatch` and drains public protocol events. It has
no privileged access to library internals and cannot bypass authentication.
`tests/interop` adds the published clients and fixture provider implementations.
Hard-coded passwords and TOTP seeds under `tests/` identify disposable accounts,
not deployment secrets. Do not reuse them in deployments.

The legacy `test-support` Cargo feature is a no-op and exports no fixture module.
Consumers previously using `mittelblau::test_support` must move their disposable
harness to the explicit test crate. Its standalone executable supports
`mittelblau-test-server pki DIRECTORY` and
`mittelblau-test-server serve DIRECTORY [PORT]`. The reusable library never
installs those controls, including with `--all-features`.

`tests/embedding.rs` compiles as an external library consumer and supplies its own
directory verifier, authority keys and transport. It verifies both actual login
and rejection of test controls without relying on library test internals.

Confidential-client IDs are public. The built-in per-client cooldown bounds
expensive guesses but also lets an attacker temporarily deny that client service,
including across restart. Embedders must add source-aware admission/rate limits
at their transport boundary. The transport-independent Request has no peer
address, and forwarded headers are not a trusted substitute.

## External snapshot stores and directory-owned metadata

`storage::SnapshotStore` stores opaque AES-256-GCM records using an embedder's
atomic durable storage. The embedder must exclude concurrent writers, enforce
record limits, and return storage errors rather than treating them as missing
records. `enable_snapshot_store` retains the ordinary full-configuration binding.
`enable_directory_snapshot_store` is an explicit directory-only alternative:
attach the current credential provider and an explicit authentication policy,
resolve current directory metadata by immutable tenant/object ID, then restore.
UPN, display-name and group changes are permitted; immutable identity, authority
and client consent remain authenticated. Old grants are revoked on every
provider-backed restore. Credential replay and failure counters remain durable.
The ciphertext format remains version 2; the directory binding is distinct from
ordinary file snapshots and cannot be substituted for one.

`update_directory_profile` applies live directory renames and memberships while
preserving credential counters. It invalidates pending and issued grants before
checkpointing. A failed checkpoint latches the server faulted. Callers still own
account-policy checks before granting new authentication artifacts. The profile
API cannot change tenant, object or device identity, authorities, or client
consent. `set_user_attributes` additionally supports the directory's canonical
`onPremisesSecurityIdentifier`.

`set_signing_key` accepts an administrator-owned RSA key of at least 2048 bits,
revokes existing grants, and retains its previous public key for an hour. The
key belongs inside the encrypted snapshot. Embedders using external key
management should compare their configured key with restored policy explicitly.
Service authority entries may include explicit HTTPS ports; request Host must
match a configured host and port. This permits private loopback PKI without
impersonating public Microsoft hostnames.
