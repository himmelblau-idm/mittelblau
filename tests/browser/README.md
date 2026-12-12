# Browser sign-in CI

The `browser-sign-in` job runs Chromium, the HTTPS test server, and published
libhimmelblau in a loopback-only network namespace. The SDK creates an S256
verifier and authorize URL with Himmelblau's enrollment scope and broker
callback. Playwright uses the visible form controls, captures the browser's
callback navigation, and passes it back to the SDK. The SDK checks state,
redeems the code, checks the identity, audience, refresh token and MFA result,
and verifies that a second redemption fails.

The scenarios cover account hints and account entry, credential retries,
cancellation with a second login outstanding, password, primary and step-up TAP,
policy-required and client-requested TOTP, SMS, voice, Authenticator number
matching, passwordless Remote NGC, required password change, and security keys.
Chromium's virtual USB authenticator signs a challenge with a fixture key for
both primary and step-up WebAuthn. The password scenario also runs OIDC discovery,
S256 code exchange, ID-token signature and nonce verification, and user-info checks against the generic
greeter's loopback callback. The browser test starts at the authorization URL.
The GDM worker, PAM transport, physical keys and external delivery services are
outside this job.

To run a scenario on a disposable Linux runner with Chrome, the Python packages in `requirements.txt`,
and the dependencies listed in the CI workflow:

```sh
cargo build --locked --manifest-path tests/interop/Cargo.toml
binary=tests/interop/target/debug/mittelblau-client-interop
sudo env MITTELBLAU_DISPOSABLE_ENVIRONMENT=1 CHROME_BIN="$(command -v google-chrome)" \
  unshare --net -- bash -euc '
    ip link set lo up
    tests/interop/run.sh "$1" totp "$2" tests/browser/sign_in.py "$1"
  ' -- "$binary" "$(command -v python3)"
```

`tests/interop/run.sh` temporarily maps the fixture hostnames and installs the
test CA in the disposable runner. Chromium receives the generated leaf key's
SPKI pin. The SDK uses the runner's CA store.
