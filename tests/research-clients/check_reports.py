"""Require real request witnesses and sanitized, complete external-client results."""
import json
from pathlib import Path
import re
import sys

reports = Path(sys.argv[1])
road_cases = {'realm-v1', 'realm-v2', 'server-challenge', 'password-v1', 'password-v2',
              'wrong-password-rejected', 'refresh-v1', 'refresh-v2', 'application-v1',
              'application-v2', 'code-pkce-and-replays', 'async-authentication',
              'device-code-v1', 'device-code-v2', 'drs-prt-renewal-cookie'}
aad_common = {'discovery', 'managed-user-realm', 'credential-type', 'rfc6238-vector',
              'kdf-independent-vector'}
expected = {
    'rejections/roadtools-outcomes.json': road_cases,
    'rejections/aadinternals-outcomes.json': aad_common | {'password-ropc', 'refresh-token', 'invalid-refresh-rejected', 'prt-kdf-v2-cookie'},
    'totp/aadinternals-outcomes.json': aad_common | {'password-totp-authorization-code'},
}
summary = []
for path, names in expected.items():
    rows = json.loads((reports / path).read_text())
    assert isinstance(rows, list) and len(rows) == len(names), f'{path}: incomplete/duplicate cases'
    assert {r['test'] for r in rows} == names, f'{path}: test inventory changed'
    for row in rows:
        assert set(row) <= {'test', 'passed', 'error_type'}, f'{path}: unsafe outcome fields'
        assert row['passed'] is True and 'error_type' not in row, f'{path}: client case failed: {row["test"]}'
    summary.append({'report': path, 'passed': len(rows)})

requests = []
allowed = {'scenario', 'driver', 'method', 'path', 'grant_type', 'signed_grant', 'token_type', 'prt_protocol_version', 'status'}
for path in (reports / 'rejections/rejections.jsonl', reports / 'totp/totp.jsonl'):
    for line in path.read_text().splitlines():
        row = json.loads(line)
        assert set(row) <= allowed, 'unsafe request capture fields'
        assert '?' not in row['path'] and '#' not in row['path'], 'query/fragment captured'
        assert not any(len(part) > 256 or (part.startswith('eyJ') and '.' in part) for part in row['path'].split('/')), 'possible credential in path'
        requests.append(row)

def witness(driver, method, path, status, **fields):
    assert any(r['driver'] == driver and r['method'] == method
               and re.fullmatch(path, r['path']) and r['status'] == status
               and all(r.get(k) == v for k, v in fields.items()) for r in requests), f'missing {driver} {method} {path} {fields}'

for version in ('', '/v2.0'):
    token = r'/[^/]+/oauth2' + version + '/token'
    for grant in ('password', 'refresh_token', 'client_credentials', 'urn:ietf:params:oauth:grant-type:device_code'):
        witness('roadtools', 'POST', token, 200, grant_type=grant)
    witness('roadtools', 'POST', r'/[^/]+/oauth2' + version + '/devicecode', 200)
witness('roadtools', 'POST', r'/[^/]+/oauth2/v2.0/token', 200, grant_type='authorization_code')
witness('roadtools', 'POST', '/EnrollmentServer/device/', 200)
witness('roadtools', 'POST', r'/[^/]+/oauth2/token', 200, grant_type='urn:ietf:params:oauth:grant-type:jwt-bearer', signed_grant='refresh_token')
witness('roadtools', 'GET', r'/[^/]+/oauth2/authorize', 302)
witness('aadinternals', 'POST', r'/[^/]+/oauth2/token', 200, grant_type='password')
witness('aadinternals', 'POST', r'/[^/]+/oauth2/token', 200, grant_type='refresh_token')
witness('aadinternals', 'GET', r'/[^/]+/oauth2/authorize', 302)
for operation in ('BeginAuth', 'EndAuth'):
    witness('aadinternals', 'POST', '/common/SAS/' + operation, 200)
witness('aadinternals', 'POST', '/common/SAS/ProcessAuth', 302)
(reports / 'summary.json').write_text(json.dumps({'outcomes': summary, 'requests': len(requests), 'request_witnesses': 'passed'}, indent=2) + '\n')
print('All ROADtools and AADInternals cases passed with actual TLS request witnesses')
