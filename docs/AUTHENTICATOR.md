# Authenticator number matching

Enroll `DeliveryMethod { id: "PhoneAppNotification", display: ... }` in the
principal policy and install a `DeliveryProvider`. Set `remote_ngc: true` to
also enable passwordless credential negotiation. The default is false.

The provider receives the transaction and displayed two-digit number in `send`.
It must authenticate the enrolled device/user and verify number matching out of
band before returning `Approved` from `poll`. Returning Pending keeps the browser
polling; Denied terminates the attempt. Never treat possession of the displayed
number alone as authentication. This library implements the HTTP interactions,
state binding, polling limits and token issuance, not a mobile app or push service.
Transactions expire with their browser login and are consumed on completion.

Password + entropy uses SAS BeginAuth/EndAuth/ProcessAuth. Passwordless uses
GetCredentialType/GetOneTimeCode/GetSessionState and the Remote NGC login form.
Passwordless NGC still passes through the configured password-change policy:
`password_change_required` presents the password-change flow after approval,
even though the user has not supplied a password during this sign-in.
The login config may include the NGC endpoint URLs when the feature is disabled;
`HasRemoteNGC` remains false and no Remote NGC challenge can be started.

Tokens record `ngcmfa` and `mfa`; password authentication additionally records `pwd`.

## Disposable test service

`TestServer::with_authenticator(policy)` installs a deliberately fake delivery
adapter. A test driver relays Himmelblau's displayed number using
`POST /__authenticator` with JSON `{"session_id":"...","entropy":42}`.
The fake checks the session and number, then marks its provider transaction
approved. Poll at least once before relaying the number to exercise waiting.
This shortcut is owned by the tests/test-server consumer and has no library route.
It must run only in the isolated disposable test environment.

The interop scenarios `authenticator` and `ngc` use the published libhimmelblau
client, wait for a pending response, relay the displayed number, then complete
and refresh the token. They run in the existing loopback-only CI job.
