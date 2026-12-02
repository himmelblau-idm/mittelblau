# ROADtools and native PowerShell AADInternals interoperability

The `research-clients` CI job runs actual pinned clients against the same
Mittelblau HTTPS fixture used by libhimmelblau. Source checkout and dependency
installation finish before test execution enters a loopback-only network
namespace. It neither contacts Microsoft nor replaces the clients' HTTP methods.

* ROADtools: `792708365789be4e6f58db65c3f90701159fd0ea`, ROADlib 1.7.0,
  **unmodified** Python implementation. Dependency versions and hashes are locked
  in `requirements.txt`. The installed auth source is checked against the pinned
  checkout before testing.
* AADInternals: `13f207d9ec08761ac85d9fb1311ecb719e25add4`, actual PowerShell
  scripts running natively under `pwsh` on `ubuntu-24.04`. The runner's PowerShell
  version is printed in the job. Local validation also uses native PowerShell
  Core 7.4 in a disposable Linux container.

## Coverage

ROADtools has 15 required cases:

* Both user-realm discovery variants and server challenges.
* v1/v2 password, refresh-token and application-secret grants; wrong passwords
  and wrong application secrets must fail. Application roles stay separate from
  delegated scopes and password authentication does not become MFA.
* S256 PKCE code exchange, replay rejection and wrong-verifier rejection.
* Real asynchronous `AsyncAuthentication` discovery, password/refresh and nonce
  calls. TLS uses an SSLContext with the test CA; verification is enabled.
* v1/v2 device-code authentication, including an initial pending poll. The fixture
  reads the client's user-facing code and approves it with a separately issued
  user bearer through the real verification endpoint. No HTTP calls are mocked.
* Real DRS CSR enrollment, device certificate proof, wrapped session-key
  decryption, PRT bootstrap, KDF-v2 renewal with session-key retention, and browser
  PRT-cookie authentication followed by code redemption.

AADInternals has nine baseline cases and six MFA-profile cases (the latter repeat
five discovery/crypto checks in a fresh server): OIDC discovery, managed-user
realm, credential lookup, RFC 6238 and independent SP800-108 KDF vectors, password
ROPC, refresh, invalid-refresh rejection, PRT KDF-v2 signing/code exchange, and a
complete password + TOTP SAS BeginAuth/EndAuth/ProcessAuth/code-exchange flow.
The baseline PRT is issued through ROADtools in the same fixture; AADInternals'
cookie construction and token exchange are independent client paths, **not** a
claim that its Windows device-enrollment code ran. Token signatures, audience,
tenant, expiry and assurance are checked with independent primitives.

`check_reports.py` requires every expected outcome and real HTTP request-shape
witnesses. Missing/skipped cases, other client failures and invalid server
responses fail CI. This is selected-path interoperability, not a claim to cover
all ROADtools commands or all AADInternals modules. Federation, PRT v4, actual
MDM/KDC services and Windows-specific operations remain outside this job.

## Client observations and reviewed AADInternals patches

[known-issues.json](known-issues.json) records findings without filing upstream
bugs, as requested. ROADtools' `setprt` accepts a base64 representation of the
opaque PRT; that input form avoids its assumption that plaintext PRTs contain a
dot. The decoded original token is used on the wire. Its source is not patched.

`prepare_aadinternals.py` verifies source hashes before applying
[the checked-in patch](patches/aadinternals-portable.patch):

1. Floor the TOTP time-step counter and remove `New-OTP`'s old rounding
   compensation. The original helper fails the RFC 6238 vector at 59 seconds.
2. Route one PRT redirect request through the upstream `Invoke-WebRequest2`
   compatibility wrapper, which already handles PowerShell Core HTTP redirects.

The portable implementation scripts are loaded directly, and the module's
`New-AADIntOTP` prefix is reproduced with an alias to its actual `New-OTP`
function. The complete module's Windows assembly loader is not imported.
No network response or crypto result is fabricated, and the patches do not
rewrite OAuth payloads or server responses.

There is **no** authorization-code parser patch. Mittelblau now supplies the
`session_state` response parameter shown in Microsoft's documentation; the
upstream AADInternals parser works with that response unchanged.

## Microsoft documentation and observed compatibility details

Microsoft documentation is the primary reference wherever it covers a behavior.
The community eSTS document is a synthesis of libhimmelblau, ROADtools and
AADInternals and is not independent confirmation or an authoritative standard.

* Microsoft's [authorization-response documentation](https://learn.microsoft.com/graph/auth-v2-user#authorization-response)
  describes `session_state` as an opaque GUID for the session. Mittelblau returns
  a fresh identifier with each new authorization session and stores it with the
  grant. Client-supplied `state` is preserved separately and never invented.
  This does not implement the separate OIDC session-check/logout protocols.
* Microsoft's [cookie documentation](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-web-browser-cookies)
  lists `x-ms-refreshtokencredential`. The [MS-OAPXBC signed-header contract](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-oapxbc/9a1cba52-1de9-496c-9702-e64276d30fd2)
  defines the signed PRT/nonce/context contents. Cookie input uses the same
  registered PRT signature, fresh nonce and assurance validation as header input;
  duplicate cookies and conflicting header/cookie credentials are rejected.
* [Microsoft's device-code documentation](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-device-code)
  describes the v2 `device_code` parameter. Supporting the legacy `code` alias
  and capitalized `UserRealm` path additionally follows the actual pinned client
  requests, rather than claiming the current v2 document mandates those aliases.
  The same client binding, expiry, polling and one-time redemption checks apply.
* ROADtools sends a single-string `x5c` certificate header. This is explicitly a
  **client-observed compatibility extension**, not JOSE's normative array form
  or a requirement inferred from the unrelated MS-OAPX `x5c` response field.
  The certificate must match the already registered device key, RS256 verifies
  the original signed bytes, and unsupported critical/b64 extensions fail.
  Tests reject wrong keys, tampering and unsupported extensions. Standard
  certificate-array requests retain the existing shared JWT verifier.
* SAS `apiCanary` is supplied alongside the page canary for these clients. This
  is a client-observed ESTS convention; no public Microsoft SAS contract is
  claimed on the basis of the community synthesis.

## Reproducing

Use a disposable root-capable Linux runner/container: the shared fixture
installs a temporary CA and updates that environment's hosts file. It restores
both during cleanup. Keep the source checkouts at the revisions above.

```sh
python3 -m venv .research-venv
.research-venv/bin/pip install --require-hashes -r tests/research-clients/requirements.txt
.research-venv/bin/pip install --no-build-isolation --no-deps .clients/roadtools/roadlib
python3 tests/research-clients/prepare_aadinternals.py .clients/aadinternals
cargo build --locked --manifest-path tests/interop/Cargo.toml
# Inside the disposable environment, with only loopback enabled:
CI=true INTEROP_REPORT_DIR="$PWD/research-client-reports" \
  tests/research-clients/run_suite.sh tests/interop/target/debug/mittelblau-client-interop \
  .research-venv/bin/python "$(command -v pwsh)" .clients/roadtools .clients/aadinternals
python3 tests/research-clients/check_reports.py research-client-reports
```

Artifacts contain sanitized request shapes and outcome names/types only. They
exclude bodies, query strings, tokens, user codes, OTPs, certificates, private
keys and the private ROADtools-to-PowerShell PRT handoff. Native clients can print
secrets, so ROADtools output and PowerShell result objects are captured rather
than uploaded. Local verbose diagnostics are opt-in and never enabled in CI.
