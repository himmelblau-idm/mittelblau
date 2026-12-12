"""Drive the same public-client PKCE flow used by the Himmelblau greeter."""

import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import subprocess
import sys
import time
from urllib.request import Request, urlopen
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit

import jwt
from playwright.sync_api import expect, sync_playwright


AUTHORITY = "https://login.microsoftonline.com"
CALLBACK = AUTHORITY + "/applebroker/msauth"
USER = "tux@example.test"
PASSWORD = "interop-test-password"
TAP = "interop-temporary-access-pass"


def ca_pin(pki):
    pem = subprocess.check_output(["openssl", "x509", "-in", pki / "server.pem", "-pubkey", "-noout"])
    der = subprocess.check_output(["openssl", "pkey", "-pubin", "-outform", "DER"], input=pem)
    return base64.b64encode(hashlib.sha256(der).digest()).decode()


def with_query(url, **overrides):
    parts = urlsplit(url)
    query = parse_qs(parts.query)
    query.update(overrides)
    return urlunsplit(parts._replace(query=urlencode(query, doseq=True)))


def otp():
    step = (int(time.time()) // 30).to_bytes(8, "big")
    digest = hmac.digest(b"12345678901234567890", step, "sha1")
    offset = digest[-1] & 15
    return f"{(int.from_bytes(digest[offset:offset + 4], 'big') & 0x7fffffff) % 1_000_000:06}"


def install_key(page, pki, rp_id):
    cdp = page.context.new_cdp_session(page)
    cdp.send("WebAuthn.enable")
    authenticator = cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
        "protocol": "ctap2", "transport": "usb", "hasUserVerification": True, "isUserVerified": True,
    }})
    key = subprocess.check_output(["openssl", "pkcs8", "-topk8", "-nocrypt", "-in", pki / "fido.key", "-outform", "der"])
    cdp.send("WebAuthn.addCredential", {**authenticator, "credential": {
        "credentialId": base64.b64encode(b"interop-security-key").decode(),
        "rpId": rp_id, "privateKey": base64.b64encode(key).decode(),
        "isResidentCredential": False, "signCount": 0,
    }})


def capture_callback(page, uri):
    return page.expect_request(lambda req: req.is_navigation_request() and req.url.partition("?")[0] == uri,
                               timeout=20000)


def button(page, label):
    return page.get_by_role("button", name=label, exact=True)


def submit(page, label, value, action):
    page.get_by_label(label, exact=True).fill(value)
    button(page, action).click()


def check_cancel(context, url, mfa=False):
    page = context.new_page()
    page.goto(with_query(url, state="cancel-state"))
    if mfa:
        submit(page, "Password", PASSWORD, "Sign in")
        button(page, "Authenticator code").click()
        expect(page.get_by_label("Verification code")).to_be_visible()
    with capture_callback(page, CALLBACK) as navigation:
        button(page, "Cancel").click()
    assert parse_qs(urlsplit(navigation.value.url).query) == {"error": ["access_denied"], "state": ["cancel-state"]}
    # Keep both tabs alive until context teardown. Closing the foreground tab
    # during a redirect can stall Chromium's navigation acknowledgement.
    page.wait_for_url(CALLBACK + "?**", wait_until="load")


def approve_notification(page):
    number = page.get_by_text(re.compile(r"Enter [0-9]+ in your Authenticator app"))
    entropy = int(re.search(r"[0-9]+", number.inner_text()).group())
    response = page.evaluate("""async entropy => {
        const res = await fetch('/__authenticator', {method: 'POST', headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({session_id: window.$Config.sessionId, entropy})});
        return res.json();
    }""", entropy)
    assert response.get("approved") is True


def drive(page, url, scenario, pki):
    page.goto(url)
    if scenario == "password":
        check_cancel(page.context, url)
        page.bring_to_front()
        submit(page, "Email address", "unknown@example.test", "Next")
        expect(page.get_by_role("alert")).to_contain_text("couldn't find")
        submit(page, "Email address", USER, "Next")
        submit(page, "Password", "incorrect-fixture-password", "Sign in")
        expect(page.get_by_role("alert")).to_contain_text("didn't work")
    if scenario == "ngc":
        button(page, "Authenticator notification").click()
        approve_notification(page)
    elif scenario == "tap":
        submit(page, "Temporary Access Pass", "incorrect-fixture-pass", "Sign in")
        expect(page.get_by_role("alert")).to_contain_text("didn't work")
        submit(page, "Temporary Access Pass", TAP, "Sign in")
    elif scenario == "fido":
        install_key(page, pki, "login.microsoftonline.com")
        button(page, "Sign-in options").click()
        button(page, "Security key").click()
        button(page, "Use security key").click()
    else:
        submit(page, "Password", PASSWORD, "Sign in")
        if scenario in {"totp", "forced-mfa"}:
            if scenario == "totp":
                check_cancel(page.context, url, mfa=True)
                page.bring_to_front()
            button(page, "Authenticator code").click()
            submit(page, "Verification code", "invalid", "Verify")
            expect(page.get_by_role("alert")).to_contain_text("didn't work")
            submit(page, "Verification code", otp(), "Verify")
        elif scenario == "fido-stepup":
            install_key(page, pki, "microsoftonline.com")
            button(page, "Security key").click()
            button(page, "Use security key").click()
        elif scenario == "tap-stepup":
            button(page, "Temporary Access Pass").click()
            submit(page, "Temporary Access Pass", "incorrect-fixture-pass", "Verify")
            expect(page.get_by_role("alert")).to_contain_text("didn't work")
            submit(page, "Temporary Access Pass", TAP, "Verify")
        elif scenario == "sms":
            button(page, "Text a code to ***1234").click()
            code_field = page.get_by_label("Verification code")
            expect(code_field).to_be_visible()
            submit(page, "Verification code", (pki / "delivered-code").read_text(), "Verify")
        elif scenario == "authenticator":
            button(page, "Authenticator").click()
            approve_notification(page)
        elif scenario == "voice":
            button(page, "Call ***1234").click()
        elif scenario == "password-change":
            page.get_by_label("Current password").fill(PASSWORD)
            page.get_by_label("New password", exact=True).fill("new-interop-password-value")
            submit(page, "Confirm new password", "new-interop-password-value", "Change password")


def check_oidc(context, issuer, pki):
    # Exercise the generic greeter client shape with a different origin and a nonce.
    tls = ssl.create_default_context(cafile=str(pki / "ca.pem"))

    def request(url, data=None, bearer=None):
        headers = {"Authorization": "Bearer " + bearer} if bearer else {}
        req = Request(url, data=urlencode(data).encode() if data else None, headers=headers)
        with urlopen(req, context=tls, timeout=10) as response:
            return json.load(response)

    metadata = request(issuer + "/.well-known/openid-configuration")
    verifier = secrets.token_urlsafe(32)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    nonce, state = secrets.token_urlsafe(20), secrets.token_urlsafe(20)
    callback = "http://localhost:8765/callback"
    url = with_query(metadata["authorization_endpoint"], client_id="ci", redirect_uri=callback,
                     response_type="code", scope="openid profile email offline_access", nonce=nonce,
                     state=state, code_challenge=challenge, code_challenge_method="S256", login_hint=USER)
    page = context.new_page()
    page.goto(url)
    with capture_callback(page, callback) as navigation:
        submit(page, "Password", PASSWORD, "Sign in")
    params = parse_qs(urlsplit(navigation.value.url).query)
    assert params["state"] == [state]
    token = request(metadata["token_endpoint"], {
        "grant_type": "authorization_code", "client_id": "ci", "redirect_uri": callback,
        "code": params["code"][0], "code_verifier": verifier,
    })
    keys = jwt.PyJWKSet.from_dict(request(metadata["jwks_uri"]))
    key = keys[jwt.get_unverified_header(token["id_token"])["kid"]]
    claims = jwt.decode(token["id_token"], key, algorithms=["RS256"], issuer=issuer, audience="ci",
                        options={"require": ["exp", "iat", "sub"]})
    assert claims["nonce"] == nonce
    user = request(metadata["userinfo_endpoint"], bearer=token["access_token"])
    assert user["sub"] == claims["sub"] and user["preferred_username"] == USER
    page.close()


def main():
    binary, directory, scenario = sys.argv[1:]
    pki = Path(directory)
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=os.environ["CHROME_BIN"], args=[
            "--no-proxy-server", "--ignore-certificate-errors-spki-list=" + ca_pin(pki),
        ])
        context = browser.new_context(viewport={"width": 640, "height": 480})
        client = subprocess.Popen([binary, "browser-client", directory, scenario],
                                  text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  env={**os.environ, "RUST_LOG": "off"})
        try:
            url = client.stdout.readline().strip()
            assert url.startswith(AUTHORITY + "/"), "SDK failed to start authorization"
            page = context.new_page()
            page_errors = []
            page.on("pageerror", lambda error: page_errors.append(type(error).__name__))
            # Capture the outbound navigation even when the client owns no HTTP listener.
            with capture_callback(page, CALLBACK) as navigation:
                drive(page, url, scenario, pki)
            callback = navigation.value.url
            params = parse_qs(urlsplit(callback).query)
            assert params["state"] == parse_qs(urlsplit(url).query)["state"]
            assert len(params["code"]) == 1 and params["code"][0]
            assert not page_errors, "Browser reported an uncaught exception"
            client.communicate(callback + "\n", timeout=20)
            assert client.returncode == 0, "SDK rejected the browser callback"
            if scenario == "password":
                issuer = url.split("/oauth2/")[0] + "/v2.0"
                check_oidc(context, issuer, pki)
        finally:
            if client.poll() is None:
                client.kill()
                client.wait()
            browser.close()
    print(f"PASS Chromium and libhimmelblau: {scenario}")


if __name__ == "__main__":
    main()
