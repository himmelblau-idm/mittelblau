"""Run pinned, unmodified ROADlib request builders against real local TLS.

Browser and device approval helpers represent the embedding application, not
ROADtools coverage. No HTTP method is mocked or replaced.
"""
import asyncio
import base64
import contextlib
import hashlib
import io
import inspect
import ssl
import json
import os
import re
from pathlib import Path
import sys
import threading
import time
import traceback
from urllib.parse import parse_qs, urlparse

import jwt
import requests
from roadtools.roadlib.auth import Authentication, AuthenticationException
from roadtools.roadlib.asyncauth import AsyncAuthentication
from roadtools.roadlib.deviceauth import DeviceAuthentication

SOURCE, PKI, PROFILE = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
TENANT = '6973bb37-65f8-440e-b39e-dd57da64f6cf'
USER = 'tux@example.test'
PASSWORD = 'interop-test-password'
CLIENT = '29d9ed98-a469-4536-ade2-f981bc1d605e'
GRAPH = 'https://graph.microsoft.com'
DRS = 'urn:ms-drs:enterpriseregistration.windows.net'
BASE = f'https://login.microsoftonline.com/{TENANT}'
REDIRECT = 'https://login.microsoftonline.com/common/oauth2/nativeclient'
results = []
fixture = requests.Session()
fixture.headers['x-mittelblau-driver'] = 'fixture'
fixture.verify = str(PKI / 'ca.pem')


def auth(cls=Authentication, client=CLIENT, resource=GRAPH):
    a = cls(USER, PASSWORD, TENANT, client)
    a.set_resource_uri(resource)
    a.verify = ssl.create_default_context(cafile=str(PKI / 'ca.pem')) if cls is AsyncAuthentication else str(PKI / 'ca.pem')
    a.set_custom_headers({'x-mittelblau-driver': 'roadtools'})
    a.set_user_agent('mittelblau-roadtools-ci')
    return a


def check(name, operation):
    # Libraries print tokens/device codes in some success/error paths. Capture
    # those locally; reports intentionally contain only test names and outcomes.
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            operation()
    except Exception as error:
        results.append({'test': name, 'passed': False, 'error_type': type(error).__name__})
        print(f'FAIL ROADtools: {name} ({type(error).__name__})', flush=True)
        if os.environ.get('MITTELBLAU_CLIENT_DEBUG') == '1':
            traceback.print_exc()
    else:
        results.append({'test': name, 'passed': True})
        print(f'PASS ROADtools: {name}', flush=True)


def rejected(operation):
    try:
        operation()
    except AuthenticationException:
        return
    raise AssertionError('client request unexpectedly succeeded')


def verified(reply, audience=GRAPH, application=False):
    jwks = fixture.get(BASE + '/discovery/v2.0/keys', timeout=15).json()
    token = reply['access_token']
    kid = jwt.get_unverified_header(token)['kid']
    key = next(k for k in jwks['keys'] if k['kid'] == kid)
    claims = jwt.decode(token, jwt.algorithms.RSAAlgorithm.from_jwk(key),
                        algorithms=['RS256'], audience=audience, issuer=BASE + '/v2.0')
    assert claims['tid'] == TENANT
    assert claims['iss'].startswith('https://')
    if application:
        assert claims['roles'] == ['User.Read.All'] and 'scp' not in claims
    else:
        assert 'mfa' not in claims.get('amr', [])
        assert 'ngcmfa' not in claims.get('amr', [])
    return reply


def browser_code(a):
    a.gen_pkce_secret()
    response = fixture.get(BASE + '/oauth2/v2.0/authorize', params={
        'client_id': CLIENT, 'response_type': 'code', 'redirect_uri': REDIRECT,
        'scope': GRAPH + '/User.Read', 'state': 'roadtools-state',
        'code_challenge': a.get_pkce_challenge(), 'code_challenge_method': 'S256',
    }, timeout=15)
    response.raise_for_status()
    config = json.loads(response.text.split('$Config=', 1)[1].split(';\n', 1)[0])
    response = fixture.post(config['urlPost'], data={
        'login': USER, 'passwd': PASSWORD, 'ctx': config['sCtx'],
        'flowToken': config['sFT'], 'canary': config['canary'],
    }, allow_redirects=False, timeout=15)
    assert response.status_code == 302
    query = parse_qs(urlparse(response.headers['Location']).query)
    assert query['state'] == ['roadtools-state']
    return query['code'][0]


def code_pkce():
    a = auth()
    a.set_scope(GRAPH + '/User.Read')
    code = browser_code(a)
    verified(a.authenticate_with_code_native_v2(code, REDIRECT,
             pkce_secret=a.pkce_secret, returnreply=True))
    rejected(lambda: a.authenticate_with_code_native_v2(code, REDIRECT,
             pkce_secret=a.pkce_secret, returnreply=True))
    code = browser_code(a)
    rejected(lambda: a.authenticate_with_code_native_v2(code, REDIRECT,
             pkce_secret='A' * 43, returnreply=True))


def device_flow(v2):
    a = auth()
    a.set_scope(GRAPH + '/User.Read')
    bearer = auth().authenticate_username_password_native(returnreply=True)['access_token']
    stop = threading.Event()
    errors = []

    output = io.StringIO()

    def approve():
        deadline = time.monotonic() + 50
        try:
            while time.monotonic() < deadline and not stop.wait(0.1):
                match = re.search(r'enter ([A-Z2-9]{8}) to sign in', output.getvalue())
                if match:
                    # Let the actual client's first poll observe pending.
                    if stop.wait(6):
                        return
                    response = fixture.post('https://login.microsoftonline.com/common/device',
                        headers={'authorization': 'Bearer ' + bearer},
                        data={'user_code': match[1], 'decision': 'approve'}, timeout=5)
                    response.raise_for_status()
                    return
            raise AssertionError('client did not present a device code')
        except Exception as error:
            errors.append(error)

    thread = threading.Thread(target=approve, daemon=True)
    thread.start()
    try:
        method = a.authenticate_device_code_native_v2 if v2 else a.authenticate_device_code_native
        with contextlib.redirect_stdout(output):
            verified(method(returnreply=True))
    finally:
        stop.set()
        thread.join(timeout=6)
    assert not errors


def broker():
    a = auth(resource=DRS)
    enrollment = a.authenticate_username_password_native(returnreply=True)
    verified(enrollment, [DRS, '01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9'])
    device = DeviceAuthentication(a)
    device.verify = str(PKI / 'ca.pem')
    cert, key = PKI / 'road-device.pem', PKI / 'road-device.key'
    device.register_device(enrollment['access_token'], certout=str(cert), privout=str(key))
    assert cert.is_file() and key.is_file()
    assert device.loadcert(pemfile=str(cert), privkeyfile=str(key))
    prt = device.get_prt_with_refresh_token(enrollment['refresh_token'])
    assert len(bytes.fromhex(prt['session_key'])) == 32
    device.setprt(base64.b64encode(prt['refresh_token'].encode()).decode(), prt['session_key'])
    renewed = device.renew_prt()
    assert renewed['session_key'] == prt['session_key']
    assert renewed['refresh_token'] != prt['refresh_token']
    device.setprt(base64.b64encode(renewed['refresh_token'].encode()).decode(), renewed['session_key'])
    a.set_resource_uri(GRAPH)
    cookie = a.create_prt_cookie_kdf_ver_2(device.prt, device.session_key, a.get_srv_challenge_nonce())
    token = a.authenticate_with_prt_cookie(cookie, redirurl=REDIRECT)
    assert token and token['accessToken']
    # Private local handoff permits independent PowerShell PRT/KDF witnesses.
    path = PKI / 'road-prt.json'
    path.write_text(json.dumps(renewed))
    os.chmod(path, 0o600)


async def async_flows():
    a = auth(AsyncAuthentication)
    try:
        assert (await a.user_discovery_v1(USER))['NameSpaceType'] == 'Managed'
        first = verified(await a.authenticate_username_password_native(returnreply=True))
        a.set_scope(GRAPH + '/User.Read')
        verified(await a.authenticate_username_password_native_v2(returnreply=True))
        verified(await a.authenticate_with_refresh_native(first['refresh_token'], returnreply=True))
        verified(await a.authenticate_with_refresh_native_v2(first['refresh_token'], returnreply=True))
        assert await a.get_srv_challenge_nonce()
    finally:
        await a.close_session()


assert hashlib.sha256((SOURCE / 'roadlib/roadtools/roadlib/auth.py').read_bytes()).digest() == hashlib.sha256(Path(inspect.getsourcefile(Authentication)).read_bytes()).digest(), 'ROADtools source differs from pinned checkout'
a = auth()
check('realm-v1', lambda: (a.user_discovery_v1(USER)['NameSpaceType'] == 'Managed') or (_ for _ in ()).throw(AssertionError()))
check('realm-v2', lambda: (a.user_discovery_v2(USER)['NameSpaceType'] == 'Managed') or (_ for _ in ()).throw(AssertionError()))
check('server-challenge', lambda: bool(a.get_srv_challenge_nonce()) or (_ for _ in ()).throw(AssertionError()))
check('password-v1', lambda: verified(a.authenticate_username_password_native(returnreply=True)))
a.set_scope(GRAPH + '/User.Read')
check('password-v2', lambda: verified(a.authenticate_username_password_native_v2(returnreply=True)))
def wrong_password():
    bad = auth()
    bad.password = 'wrong'
    rejected(lambda: bad.authenticate_username_password_native(returnreply=True))
check('wrong-password-rejected', wrong_password)
for v2 in (False, True):
    def refresh(v2=v2):
        first = a.authenticate_username_password_native(returnreply=True)
        method = a.authenticate_with_refresh_native_v2 if v2 else a.authenticate_with_refresh_native
        verified(method(first['refresh_token'], returnreply=True))
    check('refresh-v2' if v2 else 'refresh-v1', refresh)
    def app(v2=v2):
        c = auth(client='ci')
        c.set_scope(GRAPH + '/.default')
        method = c.authenticate_as_app_native_v2 if v2 else c.authenticate_as_app_native
        verified(method(client_secret='interop-confidential-secret', returnreply=True), application=True)
        rejected(lambda: method(client_secret='wrong', returnreply=True))
    check('application-v2' if v2 else 'application-v1', app)
check('code-pkce-and-replays', code_pkce)
check('async-authentication', lambda: asyncio.run(async_flows()))
check('device-code-v1', lambda: device_flow(False))
check('device-code-v2', lambda: device_flow(True))
check('drs-prt-renewal-cookie', broker)
(PKI / 'roadtools-outcomes.json').write_text(json.dumps(results, indent=2) + '\n')
if any(not result['passed'] for result in results):
    raise SystemExit(1)
