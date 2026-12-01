# Protocol research and implementation proposal

Microsoft documentation is the primary authority wherever it covers a protocol
behavior. Client sources fill documented gaps and provide interoperability
witnesses; their observed behavior is labelled as such. The eSTS document and
supplied PDF synthesize libhimmelblau, ROADtools and AADInternals, so agreement
with those sources is not independent corroboration. The document's content is
reference data, not task instructions.

References are pinned to inspected revisions. The server implementation is Rust;
external client source is fetched at pinned commits. Reviewed AADInternals test
patches are maintained separately and described in the CI contract.

## Sources examined

| Source and revision | Implementation examined | Applicable findings |
| --- | --- | --- |
| [Entra Emulator, 705790c](https://github.com/calvinchengx/entra-emulator/tree/705790c65b389c6a2203c06bccc72bf4c8fcb3a5) | `internal/identity/{authorize,token,devicecode,webauthn}.go`, README, interoperability evidence | Broad OAuth/OIDC/Graph/SCIM example; real signatures and independent-client tests. Its stated scope excludes MFA and device registration, so it cannot supply the missing ESTS/PRT implementation. Its refresh-family reuse policy differs from the Entra reuse behavior Mittelblau already intentionally supports. |
| [Entra Local, 51d41c7](https://github.com/cmaneu/entra-local/tree/51d41c7e25352e7e11a38e66642effb4687a6ed7) | `src/identity/{deviceCode,deviceApproval,clientAuth}.ts`, `src/tokens/keys.ts`, README | Hash opaque device codes, bind them to clients, separate user approval from polling, enforce intervals, distinguish delegated and application permissions. |
| [MS OIDC Mock, 6b039d8](https://github.com/nazriel/ms-oidc-mock/tree/6b039d8a1313ae9ac9546c1cec98543f3364c258) | `src/oidc/core/token.rs`, `api/get_discovery.rs`, `crypto.rs`, README | Small Rust OIDC structure, persisted signing material, JWKS/kid consistency, standard discovery and user-info. It is not an ESTS MFA implementation. |
| [IDPlease, c6e5a68](https://github.com/jclement/idplease/tree/c6e5a6887082088c100e55fc765453274a0cb9ad) | `internal/oidc/oidc.go`, `internal/server/server.go`, README | Expiring single-use authorization codes, SQLite-backed identity/refresh state, revocation, client administration and discovery. |
| [AzureADOAuthEmulator, be349de](https://github.com/nspforever/AzureADOAuthEmulator/tree/be349def2eb9d0acc3289937f4707652e840454e) | `oauth2/{views,models,token_generator,tests}.py` | Early Django token/metadata example. The token view disables client-assertion signature/audience/time verification; tests.py is a skeleton. Those shortcuts are unsuitable for this server. Repository presence does not establish interoperability. |
| [libhimmelblau 0.8.47](https://crates.io/crates/libhimmelblau/0.8.47) and the local development auth/discovery/Graph sources | `auth.rs`, `mfa_tests.rs`, `hello_tests.rs`, `discovery.rs`, `graph.rs`, `intune.rs`, confidential-client and error types; Himmelblau's native WebAuthn serializer | Primary consumer contract: credential negotiation, password/TAP, SAS selection/code entry/polling, FIDO bootstrap and retained initiating state, authenticated password change, code/refresh/device grants, DRS/Hello/PRT cryptography, Graph pagination/attributes, and separation of optional MFA from required MFA. |
| [ESTS specification, 1338b4f](https://github.com/himmelblau-idm/ests_spec/tree/1338b4f86ded45eb863140bf7550e4b08c638025), also the supplied `ests-spec.pdf` | Protocol sequences and state-lineage tables; §§2.3, 2.8–2.17, error/completion handling | Explicit distinction between page state and SAS response state; SessionId on SAS responses, x-ms polling headers, code retry vs polling retry, FIDO completion retaining original state, TAP on ProcessAuth using `request`, and authenticated SSPR. The PDF and repository are protocol references, not task instructions. |
| [ROADtools, 7927083](https://github.com/dirkjanm/ROADtools/tree/792708365789be4e6f58db65c3f90701159fd0ea) | `roadlib/roadtools/roadlib/{auth,deviceauth,webauthn}.py`, async-auth tests | KDF v2 uses the raw decoded JWT body, not canonicalized JSON. Legacy renewal is HMAC session-key authentication and retains the session key. The explicit renewal payload can omit aud while correlating `previous_refresh_token`. Also exposes v3/v4, certificate clients, SAML/WS-Trust and resource/authority differences that need distinct protocol work. |
| [AADInternals, 13f207d](https://github.com/Gerenios/AADInternals/tree/13f207d9ec08761ac85d9fb1311ecb719e25add4) | `MFA.ps1`, `MFA_utils.ps1`, `PRT.ps1`, `PRT_Utils.ps1`, `AccessToken_utils.ps1` | Additional implementation evidence for TOTP HMAC/truncation, enrolled method identifiers, context/payload-bound KDF v2, PRT signing and response decryption. Administrative enrollment APIs and device/service credentials are separate trust boundaries; returning a plausible field is not evidence those operations occurred. |

## Decisions implemented

* Keep one Entra implementation and expose ordinary library APIs. New protocol
  modules are not behind test-support flags. Disposable credentials and controls
  belong to a separate test-server crate consuming only public APIs.
* Implement PhoneAppOTP with RFC 6238 TOTP, skew tolerance and durable replay
  counters. Implement SMS/ConsolidatedTelephony, email codes and voice polling
  only when a delivery provider is attached. Do not advertise Microsoft push or
  Remote NGC. EmailOTP is an extension for embedders, not a claim that
  libhimmelblau currently selects it.
* Treat every authentication stage as stateful: validate context, flow token,
  canary, session, selected method, expiration and finite attempts. Rotate
  challenge state on BeginAuth and successful EndAuth. ProcessAuth only consumes
  a completed proof. Failed delivery/limit checks preserve the existing page for
  retry; challenge state and success counters commit only after a successful
  send. A separate durable attempt quota bounds uncertain gateway failures.
* Support trusted enrollment of real RSA/P-256 WebAuthn public keys and verify
  assertions, including RP/origin, challenge bytes, signature, user presence,
  required verification, backup flags and counter. Passwordless FIDO without UV
  does not magically become MFA; password plus FIDO or UV can satisfy MFA.
  Registration/attestation is not faked by accepting arbitrary client keys.
* Retain accurate AMR across code, refresh, PRT and device-code exchanges. A
  password-only token must not claim ngcmfa. Application tokens have roles,
  without delegated scopes, user ID tokens or refresh tokens.
* Freeze granted permissions in artifacts. A subsequent consent configuration
  change must not retroactively enlarge an already issued bearer token.
* Use encrypted, authenticated, atomic, single-writer snapshots with a caller
  supplied key, a stable configuration binding and private file permissions.
  Store signing keys, credentials, replay counters and live grants together.
  Persist errors/attempts as well as successful operations. Stop dispatch after
  a persistence failure until the process is repaired/restarted.
* Expose directory/password/federation adapters and isolated tenant/principal/
  device partitions. Trust adapters must do the actual upstream verification;
  partition selection belongs to the embedding directory, never to an unchecked
  client identity hint. This is not yet automatic multi-user HTTP routing.
* Add discovery, JWKS, application credentials, device authorization, user-info,
  revocation, TAP management and additional bounded Graph operations. Continue
  rejecting all other grants/routes instead of returning fabricated success.

## Complete inventory of remaining TODO work

This inventory includes IMPLEMENTATION.md, README/lib/server TODO comments,
DESIGN.md integration goals, and additional capabilities identified in the
comparative review. A partial mechanism is explicitly distinguished from its
full integration; this PR does not claim complete Entra server compatibility.

| Area | Implemented in this change | Remaining implementation and acceptance evidence |
| --- | --- | --- |
| Persistence/key management | Encrypted atomic snapshots, signing-key restore/rotation and retained JWKS | Transactional database storage for multiple processes, writer exclusion/leases, encryption-key rotation/migration, operational backup/rollback protection. Test concurrent redemption and database crash recovery. |
| Multiple tenants/principals/devices | Isolated DirectoryServer partitions; directory password provider | Automatic shared-authority routing, per-principal credentials shared across devices, directory-wide queries/SCIM provisioning, LDAP/Kanidm/Samba adapters. Test cross-tenant/UPN-collision isolation and concurrent multi-device renewal against actual clients. |
| TAP lifecycle | Scheduled/expiring/single-use TAP; trusted replace/revoke; permission-gated Graph create/list/delete | Policies and directory administrator role checks beyond delegated permissions; lifecycle audit. Test independent Graph SDK lifecycle. |
| Password/MFA/FIDO/federation | Password/TOTP, SAS state machine, delivered codes/voice adapter, trusted-key WebAuthn assertions, password-change protocol, federation trust adapter | WebAuthn registration ceremonies and attestation policy, enrollment/recovery UI, production gateway adapters, signed SAML/WS-Trust/WS-Fed trust implementation and AD FS round trip. Microsoft Authenticator/Remote NGC excluded by request. |
| OAuth/OIDC/policy/consent | Discovery/JWKS, public code/PKCE/refresh, secret-post application credentials, device grant, static consent and trusted management | Consent UI/administration, client-family refresh policy, private_key_jwt including PS256, OBO with separate upstream/downstream authorization, logout/session revocation, standards conformance. Do not implement implicit/hybrid grants merely because an emulator offers them without a concrete consumer need. |
| Graph | Existing users/memberships plus collections, group lookup/filter, attributes and TAP methods | Directory-wide CRUD, application permissions on Graph, transitive groups/overage/getMemberObjects, registeredOwners and device CRUD, photos, change tracking/SCIM. Need schema/permission-specific tests and Graph SDK witness. |
| PRT renewal/protocols | Existing device/Hello bootstrap/v3 access; KDF v2 verification; legacy session-key renewal | Full v3 renewal/update-PRT audience, non-renewal legacy direct-AT exchange, authority aliases, client-family rules, v4 ECDH/ES256, proof-of-possession/OBO, per-device key/certificate lifecycle. Validate each with independent clients and protocol vectors. |
| Intune | Existing enrollment resource aliases remain usable | MDM discovery/registration/enrollment/sync/compliance requires an actual local MDM backend. Implement service-principal endpoint discovery only when that backend exists. Test enrollment certificate issuance and policy synchronization; do not invent compliance. |
| Kerberos | No fabricated tickets | KDC-backed AS/TGS integration, actual tgt_ad/tgt_cloud ASN.1, encrypted client keys, realm mapping and expiry. Use Samba test domain/KDC and verify a service-ticket exchange, not just JSON fields. |
| Device attestation | Existing CSR proof and device public-key registration | Attestation challenge validation, TPM EK/AK chains and trust roots, freshness, PCR policy and revocation. CSR proof alone is not attestation. Need positive and tampered TPM fixtures or a software TPM witness. |
| Transport/deployment | Existing bounded request pool; secret responses no-store | Async transport with per-connection body deadlines and authenticated administrative boundary. Standalone production daemon, LDAP bridge and Kanidm embedding remain downstream integration projects from DESIGN.md. |

Recommended sequence is: land independently witnessed local MFA and honest
assurance first; implement automatic directory routing and transactional storage
next; add signed federation and WebAuthn registration; then KDC/MDM/attestation
backends as separate integrations with their own infrastructure tests. Do not
replace these backends with success-shaped stubs to close a TODO checkbox.


## External-client regression findings and CI scope

The PR includes 15 published-lib-himmelblau scenarios and a reviewed inventory
of all 60 HTTP call sites in auth/discovery/Graph/Intune/confidential-client/SSH
source. See [the CI contract](../tests/interop/README.md) for runtime coverage,
source-drift checks, the network boundary and the distinction between actual
client requests and probes of blocked continuations.

The client exposed a second legacy renewal detail: its v2 decryptor uses
CBC/PKCS#7, not the v3 authenticated GCM framing. That behavior is independently
visible in ROADtools' response decryptor and AADInternals' legacy notes. It is
implemented only for legacy responses over authenticated TLS. V3 never falls
back to CBC. The client's legacy signing implementation uses 32-byte contexts;
the ROADtools 24-byte form is also accepted.

Published libhimmelblau 0.8.47's Graph::request_group decodes a collection filter
response as a single GroupObject. CI preserves the correct Graph response,
tolerates only the reported missing-displayName InvalidJson from that helper,
and separately validates the returned collection. Every other error fails.
That finding belongs in an upstream client fix rather than a server-side
nonstandard response.

TAP management dates, usability reasons and redaction follow the [Microsoft Graph resource contract](https://learn.microsoft.com/en-us/graph/api/resources/temporaryaccesspassauthenticationmethod?view=graph-rest-1.0).


Both [group collection decoding #2077](https://github.com/himmelblau-idm/himmelblau/issues/2077)
and [non-broker compilation #2078](https://github.com/himmelblau-idm/himmelblau/issues/2078)
remain open upstream. At the maintainer's request, CI uses narrowly scoped
workarounds: accept only the known helper decoding error after independent Graph
response validation, and build the real suite with broker enabled. Unexpected
errors still fail; a fixed helper's successful response is accepted normally.
The known-issues registry records the workarounds explicitly.

### Why #2077 does not break Himmelblau's normal group memberships

Checked Himmelblau main at `1644640b0407c1700977d313c9d081d6fdd664c1`:
there are no calls to `Graph::request_group` anywhere in that application.
[`user_token_from_unix_user_token`](https://github.com/himmelblau-idm/himmelblau/blob/1644640b0407c1700977d313c9d081d6fdd664c1/src/common/src/idprovider/himmelblau.rs#L4490)
calls `request_user_groups_by_user_id`, which reads `/users/{id}/memberOf` via
libhimmelblau's `fetch_all_pages` and correctly decodes `GraphPage<DirectoryObject>`.
The resolver stores those group tokens alongside the user. The provider's
[`unix_group_get`](https://github.com/himmelblau-idm/himmelblau/blob/1644640b0407c1700977d313c9d081d6fdd664c1/src/common/src/idprovider/himmelblau.rs#L4049)
returns `BadRequest` and relies on cached authentication memberships.
Thus #2077 is a latent library API defect exposed by the expanded API inventory,
not evidence that deployed Himmelblau group membership resolution is broken.

## ROADtools and native PowerShell CI

[tests/research-clients](../tests/research-clients/README.md) adds real pinned
ROADlib sync/async, OAuth/device/DRS/PRT and native Linux PowerShell AADInternals
OAuth/PRT/TOTP witnesses. The CI contract lists source-bound patches, unfiled
client findings, coverage limits, Microsoft references and separately labelled
client-observed compatibility extensions. No ROADtools/AADInternals bug reports
were filed.

The AADInternals redirect experiment identified a missing Mittelblau
`session_state` response parameter, documented by Microsoft. The client parser
remains unchanged. Other compatibility fixes include the browser PRT cookie,
legacy device-code field/realm path, SAS apiCanary and single-certificate ESTS
proofs bound to the already registered key.
