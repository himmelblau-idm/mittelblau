# Published-client CI

This separate workspace links **published, unmodified libhimmelblau 0.8.47**.
Client implementation source is not copied, patched, or replaced with a client
written for Mittelblau. Enabled features cover broker/SoftTPM, method selection,
optional/required MFA, password change, redirect overrides, OBO/PoP and Intune
portal-version requests. Hardware TPM and Microsoft integrations are not needed.

Build with `cargo build --locked --manifest-path tests/interop/Cargo.toml`.
In a **disposable Linux runner/container**, as root:

```sh
mkdir -p interop-reports
MITTELBLAU_DISPOSABLE_ENVIRONMENT=1 INTEROP_REPORT_DIR="$PWD/interop-reports" \
  tests/interop/run_all.sh tests/interop/target/debug/mittelblau-client-interop
```

With `CARGO_TARGET_DIR`, pass the corresponding binary path. The runner installs
an ephemeral test CA and maps all four fixture service hostnames to loopback;
cleanup restores hosts and removes the CA. It refuses to run outside an explicitly
marked disposable environment. CI additionally runs the test processes in a
network namespace with **only loopback** after the build, making accidental
Microsoft/AD FS/Intune traffic impossible. Each scenario has a finite timeout.

## Scenarios

| Scenario | Real client operations and assertions |
| --- | --- |
| `totp` | Password → credential negotiation → BeginAuth → recoverable wrong OTP → EndAuth → ProcessAuth → code → refresh, preserving actual MFA. |
| `password` | ROPC rejection/success, optional-MFA direct code, refresh without elevation, public PKCE generation/redemption and code replay. Browser-form completion uses a labelled browser fixture. |
| `password-change` | Expired-password page, SSPR begin/poll/confirm, then MFA with the replacement password. |
| `tap`, `tap-stepup` | Single-use TAP passwordlessly and as a post-password AccessPass on ProcessAuth. |
| `sms`, `telephony` | Delivered-code retry/completion; ConsolidatedTelephony must complete as OneWaySMS. Delivery uses a local test provider, never a messaging service. |
| `voice`, `voice-mobile`, `voice-alternate`, `voice-denied` | All three native voice method IDs, initial pending poll, five-second cadence, approval and terminal denial. |
| `fido` | Passwordless FIDO and password + FidoKey using actual P-256 signatures from an independently provisioned software authenticator; counter advancement and MFA recognition. No physical-key claim. |
| `device` | Device initialization, pending, slow_down, authenticated explicit approval, real client token polling, replay rejection and explicit denial. |
| `broker` | TAP enrollment token, DRS discovery/nonces, SoftTPM CSR/device/transport keys, device-signed PRT bootstrap, PRT v3 access, legacy renewal and v1 SSO, time/nonce-bound browser cookies, Hello provisioning/sign-in and wrong PIN, Graph discovery/users/pagination/attributes; actual client attempts for unsupported P2P/SID/SSH/PoP operations. |
| `rejections` | Actual confidential-secret client credentials; OBO denial; actual Intune enrollment/details/status/policies/compliance/version-index attempts; labelled local rejection probes for excluded/unreachable private continuations. |

The HTTPS test transport dispatches every request into a real EntraServer. It
captures only method, path without query, grant/protocol purpose, status and
driver label. No passwords, OTPs, tokens, assertions, signing keys or PKI enter
the uploaded artifacts. No fixture bypasses the protocol authentication state.

## Every-request inventory gate

`request-inventory.json` freezes hashes of `auth.rs`, `discovery.rs`, `graph.rs`,
`intune.rs`, `confidential_client.rs`, and `ssh.rs` from the published crate, and
60 HTTP call sites (including request-builder helpers and feature-gated code).
The scanner handles comments, Rust string/character literals and Content-Type
semicolons; its regressions are tested separately. SSH's HTTP operations live in
auth.rs; ssh.rs itself is framing/parsing code.

`coverage-plan.json` maps **every** call site to a scenario, method/path, purpose,
driver and allowed HTTP outcomes. CI fails on a source change, an unmapped/stale
call site, a missing runtime witness or a failed client scenario. The checked-in
source inventory deliberately makes library upgrades require review rather than
silently reducing coverage.

```sh
python3 -m unittest discover -s tests/interop -p test_inventory.py
python3 tests/interop/inventory.py --source /path/to/libhimmelblau-0.8.47/src \
  --reports interop-reports
```

Reports distinguish `libhimmelblau`, `fixture` browser/approval requests, and
`probe` requests. For private continuations that cannot be reached because a
prerequisite is unsupported (Remote NGC, personal accounts, AD FS, auto-submit
wrappers and the second SSH-certificate step), CI **attempts the request shape
locally and requires rejection**. These are not reported as execution of private
client code. The gate is source/request-shape accountability, not instrumented
Rust line/branch coverage, and does not claim every possible input combination.

One pinned-client defect is explicit: `Graph::request_group` sends a collection
filter query but deserializes a single GroupObject. CI propagates its InvalidJson after attempting the remaining requests, so
the broker scenario and job fail. An independent fixture verifies the correct
Graph collection response.
Mittelblau does not return a non-Graph response to make that client defect green.

## Findings driven by the external client

* Auth Config's raw CDATA terminator is escaped by the client's HTML serializer;
  pre-escaping it on the wire prevents config discovery.
* Legacy proofs can contain a 32-byte context; ROADtools also uses 24 bytes.
* Legacy PRT renewal uses CBC/PKCS#7 response framing with an empty tag under the
  historical `enc=A256GCM` label. V3 is a distinct authenticated-GCM path.
* Renewal preserves the session key. The replacement PRT and subsequent v1/v3
  access/SSO must work through libhimmelblau, not just a self-written decryptor.
* P2P/PoP/SSH purposes must be rejected explicitly, rather than accidentally
  interpreting their request as an ordinary PRT renewal or bearer refresh.


## Known client issues remain blocking

[known-issues.json](known-issues.json) tracks component, affected version,
reproducer and filed issue. It is documentation, not an allowlist. There are no
xfails, skipped assertions or continue-on-error settings for client defects.

* [Himmelblau #2077](https://github.com/himmelblau-idm/himmelblau/issues/2077):
  Graph collection decoding fails the broker scenario after the rest of its
  request coverage is attempted.
* [Himmelblau #2078](https://github.com/himmelblau-idm/himmelblau/issues/2078):
  a separate CI job compiles the real public-client-only consumer in
  tests/public-client-features and fails while the published configuration is
  broken.

`scenario-outcomes.json` records every scenario's actual success/failure. The
request-shape inventory can be complete while a client scenario fails; these are
separate CI checks, and both outcomes remain visible.
