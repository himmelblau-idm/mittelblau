use super::authentication::*;
use super::*;
use crate::test_support::{HOSTS, USER, fixture, make_pki};
use openssl::{
    ec::{EcGroup, EcKey},
    nid::Nid,
    sign::Signer,
};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};

fn backend() -> Result<(tempfile::TempDir, EntraServer, Arc<AtomicU64>)> {
    let directory = tempfile::tempdir()?;
    make_pki(directory.path())?;
    let clock = Arc::new(AtomicU64::new(1_800_000_000));
    let time = clock.clone();
    let server = EntraServer::with_clock(directory.path(), fixture(), move || {
        Ok(time.load(Ordering::SeqCst))
    })?;
    Ok((directory, server, clock))
}
fn request(method: &str, target: &str, data: Value) -> Request {
    Request {
        method: method.into(),
        target: target.into(),
        headers: HashMap::from([
            ("host".into(), HOSTS[0].into()),
            ("content-type".into(), "application/json".into()),
        ]),
        body: serde_json::to_vec(&data).unwrap(),
    }
}
fn form(target: &str, values: &[(&str, &str)]) -> Request {
    let mut r = request("POST", target, Value::Null);
    r.headers.insert(
        "content-type".into(),
        "application/x-www-form-urlencoded".into(),
    );
    r.body = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(values.iter().copied())
        .finish()
        .into_bytes();
    r
}
fn json_reply(reply: Reply) -> Result<Value> {
    ensure!(
        reply.status == 200,
        "unexpected HTTP {}: {}",
        reply.status,
        String::from_utf8_lossy(&reply.body)
    );
    Ok(serde_json::from_slice(&reply.body)?)
}
fn config(reply: Reply) -> Result<Value> {
    ensure!(
        reply.status == 200,
        "config status {}: {}",
        reply.status,
        String::from_utf8_lossy(&reply.body)
    );
    let body = String::from_utf8(reply.body)?;
    Ok(serde_json::from_str(
        body.split_once("$Config=")
            .context("missing config")?
            .1
            .split_once(";\n")
            .context("missing terminator")?
            .0,
    )?)
}
fn authorize(server: &mut EntraServer) -> Result<Value> {
    config(server.dispatch(&request("GET","/common/oauth2/authorize?client_id=ci&redirect_uri=https://example.test/callback&scope=openid%20https://graph.microsoft.com/User.Read",Value::Null))?)
}
fn password_login(server: &mut EntraServer) -> Result<Value> {
    let page = authorize(server)?;
    config(server.dispatch(&form(
        "/common/login",
        &[
            ("login", USER),
            ("passwd", "correct horse battery staple"),
            ("ctx", field(&page, "sCtx")?),
            ("flowToken", field(&page, "sFT")?),
            ("canary", field(&page, "canary")?),
            ("client_id", "ci"),
        ],
    ))?)
}
fn begin(server: &mut EntraServer, page: &Value, method: &str) -> Result<Value> {
    let mut req = request(
        "POST",
        "/common/SAS/BeginAuth",
        json!({"AuthMethodId":method,"Method":"BeginAuth","ctx":page["sCtx"],"flowToken":page["sFT"]}),
    );
    req.headers
        .insert("canary".into(), field(page, "canary")?.into());
    json_reply(server.dispatch(&req)?)
}
fn end(
    server: &mut EntraServer,
    page: &Value,
    challenge: &Value,
    method: &str,
    code: &str,
) -> Result<Value> {
    let mut req = request(
        "POST",
        "/common/SAS/EndAuth",
        json!({"AuthMethodId":method,"Method":"EndAuth","SessionId":challenge["SessionId"],"FlowToken":challenge["FlowToken"],"Ctx":challenge["Ctx"],"AdditionalAuthData":code}),
    );
    req.headers
        .insert("canary".into(), field(page, "canary")?.into());
    json_reply(server.dispatch(&req)?)
}
fn process(
    server: &mut EntraServer,
    page: &Value,
    challenge: &Value,
    method: &str,
) -> Result<Reply> {
    server.dispatch(&form(
        "/common/SAS/ProcessAuth",
        &[
            ("login", USER),
            ("request", field(challenge, "Ctx")?),
            ("flowToken", field(challenge, "FlowToken")?),
            ("canary", field(page, "canary")?),
            ("mfaAuthMethod", method),
        ],
    ))
}
fn redeem(server: &mut EntraServer, reply: Reply) -> Result<Value> {
    ensure!(
        reply.status == 302,
        "expected redirect, got {}: {}",
        reply.status,
        String::from_utf8_lossy(&reply.body)
    );
    let location = reply
        .headers
        .iter()
        .find(|(k, _)| k == "Location")
        .context("missing redirect")?;
    let url = Url::parse(&location.1)?;
    let query: HashMap<_, _> = url.query_pairs().into_owned().collect();
    json_reply(server.dispatch(&form(
        "/common/oauth2/token",
        &[
            ("grant_type", "authorization_code"),
            ("client_id", "ci"),
            ("redirect_uri", "https://example.test/callback"),
            ("code", parameter(&query, "code")?),
        ],
    ))?)
}
fn policy() -> Result<AuthenticationPolicy> {
    Ok(AuthenticationPolicy {
        password: Some(Password::new("correct horse battery staple")?),
        totp: Some(Totp::new(b"12345678901234567890")?),
        legacy_tap: false,
        require_mfa: true,
        ..Default::default()
    })
}

#[test]
fn totp_matches_rfc6238_and_rejects_replayed_steps() -> Result<()> {
    // Independently published RFC 6238 SHA-1 vectors, reduced to six digits.
    for (time, code) in [
        (59, "287082"),
        (1_111_111_109, "081804"),
        (1_111_111_111, "050471"),
        (1_234_567_890, "005924"),
        (2_000_000_000, "279037"),
    ] {
        let mut totp = Totp::new(b"12345678901234567890")?;
        assert!(totp.verify(code, time)?);
        assert!(!totp.verify(code, time)?);
    }
    Ok(())
}
#[test]
fn sas_totp_wire_flow_preserves_assurance_and_requires_completed_proof() -> Result<()> {
    let (_dir, mut server, _time) = backend()?;
    server.set_authentication(policy()?)?;
    let page = password_login(&mut server)?;
    assert_eq!(page["pgid"], "ConvergedTFA");
    let begun = begin(&mut server, &page, "PhoneAppOTP")?;
    assert_eq!(begun["SessionId"], page["sessionId"]);
    assert_ne!(begun["FlowToken"], page["sFT"]);
    assert_eq!(
        process(&mut server, &page, &begun, "PhoneAppOTP")?.status,
        400
    );
    let wrong = end(&mut server, &page, &begun, "PhoneAppOTP", "bad")?;
    assert_eq!(wrong["Success"], false);
    // Independently compute the RFC HMAC/truncation value for the injected time.
    let code = independent_totp(1_800_000_000)?;
    let done = end(
        &mut server,
        &page,
        &begun,
        "PhoneAppOTP",
        &format!(" {code} "),
    )?;
    assert_eq!(done["Success"], true);
    let redirect = process(&mut server, &page, &done, "PhoneAppOTP")?;
    let token = redeem(&mut server, redirect)?;
    let (_, claims) = inspect_jwt(field(&token, "access_token")?)?;
    assert_eq!(claims["amr"], json!(["pwd", "otp", "mfa"]));
    let refresh = json_reply(server.dispatch(&form(
        "/common/oauth2/token",
        &[
            ("grant_type", "refresh_token"),
            ("client_id", "ci"),
            ("refresh_token", field(&token, "refresh_token")?),
        ],
    ))?)?;
    assert_eq!(
        inspect_jwt(field(&refresh, "access_token")?)?.1["amr"],
        claims["amr"]
    );
    assert_eq!(
        process(&mut server, &page, &done, "PhoneAppOTP")?.status,
        400
    );
    // A fresh challenge cannot reuse a TOTP already consumed by another login.
    let page = password_login(&mut server)?;
    let begun = begin(&mut server, &page, "PhoneAppOTP")?;
    assert_eq!(
        end(&mut server, &page, &begun, "PhoneAppOTP", &code)?["Success"],
        false
    );
    Ok(())
}
fn independent_totp(time: u64) -> Result<String> {
    let key = PKey::hmac(b"12345678901234567890")?;
    let mut signer = Signer::new(MessageDigest::sha1(), &key)?;
    let digest = signer.sign_oneshot_to_vec(&(time / 30).to_be_bytes())?;
    let off = (digest[19] & 15) as usize;
    Ok(format!(
        "{:06}",
        (u32::from_be_bytes(digest[off..off + 4].try_into()?) & 0x7fff_ffff) % 1_000_000
    ))
}
#[derive(Default)]
struct Delivery {
    code: Mutex<String>,
    status: AtomicU64,
    sends: AtomicU64,
}
impl DeliveryProvider for Delivery {
    fn send(&self, _user: &str, _method: &str, _transaction: &str, code: &str) -> Result<()> {
        *self.code.lock().unwrap() = code.into();
        self.sends.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn poll(&self, _transaction: &str) -> Result<DeliveryStatus> {
        Ok(match self.status.load(Ordering::SeqCst) {
            1 => DeliveryStatus::Approved,
            2 => DeliveryStatus::Denied,
            _ => DeliveryStatus::Pending,
        })
    }
}
#[test]
fn sms_telephony_alias_voice_poll_headers_and_terminal_denial() -> Result<()> {
    let (_dir, mut server, time) = backend()?;
    let mut policy = policy()?;
    policy.totp = None;
    policy.delivery_methods = vec![
        DeliveryMethod {
            id: "ConsolidatedTelephony".into(),
            display: "***1234".into(),
        },
        DeliveryMethod {
            id: "TwoWayVoiceOffice".into(),
            display: "***4567".into(),
        },
    ];
    server.set_authentication(policy)?;
    let provider = Arc::new(Delivery::default());
    server.set_delivery_provider(provider.clone());
    let page = password_login(&mut server)?;
    let begun = begin(&mut server, &page, "ConsolidatedTelephony")?;
    let duplicate = begin(&mut server, &page, "ConsolidatedTelephony");
    assert!(duplicate.is_err());
    assert_eq!(provider.sends.load(Ordering::SeqCst), 1);
    let done = end(
        &mut server,
        &page,
        &begun,
        "ConsolidatedTelephony",
        &provider.code.lock().unwrap(),
    )?;
    assert_eq!(
        process(&mut server, &page, &done, "ConsolidatedTelephony")?.status,
        400
    );
    let redirect = process(&mut server, &page, &done, "OneWaySMS")?;
    assert_eq!(redirect.status, 302);
    for decision in [1, 2] {
        let page = password_login(&mut server)?;
        let begun = begin(&mut server, &page, "TwoWayVoiceOffice")?;
        let mut req = request(
            "GET",
            "/common/SAS/EndAuth?authMethodId=TwoWayVoiceOffice&pollCount=1",
            Value::Null,
        );
        for (header, key) in [
            ("x-ms-sessionid", "SessionId"),
            ("x-ms-flowtoken", "FlowToken"),
            ("x-ms-ctx", "Ctx"),
        ] {
            req.headers
                .insert(header.into(), field(&begun, key)?.into());
        }
        let pending = json_reply(server.dispatch(&req)?)?;
        assert_eq!(pending["Retry"], true);
        assert_eq!(pending["Success"], false);
        time.fetch_add(5, Ordering::SeqCst);
        provider.status.store(decision, Ordering::SeqCst);
        let done = json_reply(server.dispatch(&req)?)?;
        assert_eq!(done["Success"], decision == 1);
        assert_eq!(done["Retry"], false);
        if decision == 2 {
            assert_eq!(
                process(&mut server, &page, &done, "TwoWayVoiceOffice")?.status,
                400
            );
        }
        provider.status.store(0, Ordering::SeqCst);
    }
    Ok(())
}
#[test]
fn otp_attempt_limit_and_expiration_do_not_advance_authentication() -> Result<()> {
    let (_dir, mut server, time) = backend()?;
    server.set_authentication(policy()?)?;
    let page = password_login(&mut server)?;
    let begun = begin(&mut server, &page, "PhoneAppOTP")?;
    for _ in 0..5 {
        assert_eq!(
            end(&mut server, &page, &begun, "PhoneAppOTP", "bad")?["Success"],
            false
        );
    }
    assert!(
        end(
            &mut server,
            &page,
            &begun,
            "PhoneAppOTP",
            &independent_totp(time.load(Ordering::SeqCst))?
        )
        .is_err()
    );
    time.fetch_add(301, Ordering::SeqCst);
    assert_eq!(
        process(&mut server, &page, &begun, "PhoneAppOTP")?.status,
        400
    );
    assert!(server.codes.is_empty());
    Ok(())
}
#[test]
fn tap_lifecycle_and_graph_management_require_permission() -> Result<()> {
    let (_dir, mut server, time) = backend()?;
    let clock = time.load(Ordering::SeqCst);
    server.replace_tap(Some(TemporaryAccessPass::new(
        "new-secret-pass",
        clock + 10,
        clock + 70,
        true,
    )?));
    assert!(!server.tap_available()?);
    time.fetch_add(10, Ordering::SeqCst);
    assert!(server.verify_tap("new-secret-pass")?);
    assert!(!server.verify_tap("new-secret-pass")?);
    let token = server.token(&Selection {
        client: "ci".into(),
        resource: GRAPH.into(),
        ..Default::default()
    })?;
    let mut req = request(
        "GET",
        "/v1.0/me/authentication/temporaryAccessPassMethods",
        Value::Null,
    );
    req.headers.insert(
        "authorization".into(),
        format!("Bearer {}", field(&token, "access_token")?),
    );
    assert_eq!(server.dispatch(&req)?.status, 403);
    server.config.clients[0]
        .permissions
        .get_mut(GRAPH)
        .unwrap()
        .push("UserAuthenticationMethod.ReadWrite.All".into());
    let token = server.token(&Selection {
        client: "ci".into(),
        resource: GRAPH.into(),
        scope: "UserAuthenticationMethod.ReadWrite.All".into(),
        amr: vec!["mfa".into()],
        ..Default::default()
    })?;
    req.headers.insert(
        "authorization".into(),
        format!("Bearer {}", field(&token, "access_token")?),
    );
    req.method = "POST".into();
    req.body = serde_json::to_vec(&json!({"lifetimeInMinutes":10,"isUsableOnce":true}))?;
    let password_only = server.token(&Selection {
        client: "ci".into(),
        resource: GRAPH.into(),
        scope: "UserAuthenticationMethod.ReadWrite.All".into(),
        amr: vec!["pwd".into()],
        ..Default::default()
    })?;
    let mut weak = request("POST", &req.target, serde_json::from_slice(&req.body)?);
    weak.headers.insert(
        "authorization".into(),
        format!("Bearer {}", field(&password_only, "access_token")?),
    );
    assert_eq!(server.dispatch(&weak)?.status, 403);
    let reply = server.dispatch(&req)?;
    assert_eq!(reply.status, 201);
    let created: Value = serde_json::from_slice(&reply.body)?;
    assert_eq!(created["methodUsabilityReason"], "EnabledByPolicy");
    assert!(created["startDateTime"].as_str().unwrap().ends_with('Z'));
    req.method = "GET".into();
    req.body.clear();
    let listed = json_reply(server.dispatch(&req)?)?;
    assert!(listed["value"][0]["temporaryAccessPass"].is_null());
    let mut single = request(
        "GET",
        &format!("{}/{}", req.target, field(&created, "id")?),
        Value::Null,
    );
    single
        .headers
        .insert("authorization".into(), req.headers["authorization"].clone());
    let read = json_reply(server.dispatch(&single)?)?;
    assert!(read["temporaryAccessPass"].is_null());
    assert!(server.verify_tap(field(&created, "temporaryAccessPass")?)?);
    req.method = "DELETE".into();
    req.target.push('/');
    req.target.push_str(field(&created, "id")?);
    assert_eq!(server.dispatch(&req)?.status, 204);
    assert!(!server.tap_available()?);
    req.method = "POST".into();
    req.target = "/v1.0/me/authentication/temporaryAccessPassMethods".into();
    let starts =
        time::OffsetDateTime::from_unix_timestamp((time.load(Ordering::SeqCst) + 60) as i64)?
            .format(&time::format_description::well_known::Rfc3339)?;
    req.body = serde_json::to_vec(&json!({"lifetimeInMinutes":10,"startDateTime":starts}))?;
    let scheduled = server.dispatch(&req)?;
    assert_eq!(scheduled.status, 201);
    let scheduled: Value = serde_json::from_slice(&scheduled.body)?;
    assert_eq!(scheduled["methodUsabilityReason"], "NotYetValid");
    assert!(!server.tap_available()?);
    time.fetch_add(60, Ordering::SeqCst);
    assert!(server.verify_tap(field(&scheduled, "temporaryAccessPass")?)?);
    Ok(())
}
#[test]
fn real_webauthn_signatures_bind_origin_challenge_rp_flags_and_counter() -> Result<()> {
    let (_dir, mut server, _time) = backend()?;
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let private = PKey::from_ec_key(EcKey::generate(&group)?)?;
    server.set_authentication(AuthenticationPolicy {
        legacy_tap: false,
        security_keys: vec![SecurityKey {
            credential_id: url64(b"credential-1"),
            public_key_der: private.public_key_to_der()?,
            rp_id: HOSTS[0].into(),
            origins: vec![format!("https://{}", HOSTS[0])],
            user_handle: None,
            sign_count: 0,
            require_user_verification: true,
        }],
        ..Default::default()
    })?;
    for scenario in [
        "wrong-origin",
        "wrong-rp",
        "no-up",
        "no-uv",
        "wrong-challenge",
        "valid",
        "stale-counter",
    ] {
        let page = authorize(&mut server)?;
        let boot = config(server.dispatch(&form(
            "/common/fido",
            &[
                ("flow", "mfa"),
                ("allowedIdentities", "2"),
                ("canary", field(&page, "sFT")?),
                ("serverChallenge", field(&page, "sFT")?),
                ("ctx", field(&page, "sCtx")?),
                ("loginCanary", field(&page, "canary")?),
            ],
        ))?)?;
        let challenge = if scenario == "wrong-challenge" {
            "bad".into()
        } else {
            url64(field(&boot, "sFidoChallenge")?.as_bytes())
        };
        let origin = if scenario == "wrong-origin" {
            "https://attacker.example".into()
        } else {
            format!("https://{}", HOSTS[0])
        };
        let client = serde_json::to_vec(
            &json!({"type":"webauthn.get","challenge":challenge,"origin":origin,"crossOrigin":false}),
        )?;
        let rp = if scenario == "wrong-rp" {
            "attacker.example"
        } else {
            HOSTS[0]
        };
        let mut auth = openssl::sha::sha256(rp.as_bytes()).to_vec();
        auth.push(match scenario {
            "no-up" => 4,
            "no-uv" => 1,
            _ => 5,
        });
        auth.extend(1u32.to_be_bytes());
        let mut signer = Signer::new(MessageDigest::sha256(), &private)?;
        signer.update(&auth)?;
        signer.update(&openssl::sha::sha256(&client))?;
        let assertion=json!({"id":url64(b"credential-1"),"clientDataJSON":url64(&client),"authenticatorData":url64(&auth),"signature":url64(&signer.sign_to_vec()?)}).to_string();
        let reply = server.dispatch(&form(
            "/common/login",
            &[
                ("type", "23"),
                ("ps", "23"),
                ("assertion", &assertion),
                ("hpgrequestid", field(&boot, "sessionId")?),
                ("lmcCanary", field(&boot, "sCrossDomainCanary")?),
                ("flowToken", field(&page, "sFT")?),
                ("ctx", field(&page, "sCtx")?),
                ("canary", field(&page, "canary")?),
            ],
        ))?;
        assert_eq!(
            reply.status,
            if scenario == "valid" { 302 } else { 400 },
            "{scenario}"
        );
        if scenario == "valid" {
            let token = redeem(&mut server, reply)?;
            assert_eq!(
                inspect_jwt(field(&token, "access_token")?)?.1["amr"],
                json!(["fido", "mfa"])
            );
        }
        // Negative assertions have independent sessions. Reset account cooldown
        // via injected time after five expected failures.
        if scenario == "wrong-challenge" {
            _time.fetch_add(301, Ordering::SeqCst);
        }
    }
    Ok(())
}
#[test]
fn encrypted_snapshot_restores_keys_grants_counters_and_rejects_wrong_key_or_config() -> Result<()>
{
    let (dir, mut server, _time) = backend()?;
    server.set_authentication(policy()?)?;
    let path = dir.path().join("state.bin");
    let key = [42; 32];
    server.enable_persistence(&path, key)?;
    let before = json_reply(server.dispatch(&request(
        "GET",
        "/common/discovery/v2.0/keys",
        Value::Null,
    ))?)?;
    let page = password_login(&mut server)?;
    let begun = begin(&mut server, &page, "PhoneAppOTP")?;
    let done = end(
        &mut server,
        &page,
        &begun,
        "PhoneAppOTP",
        &independent_totp(1_800_000_000)?,
    )?;
    let mut restored = EntraServer::with_clock(dir.path(), fixture(), || Ok(1_800_000_000))?;
    restored.enable_persistence(&path, key)?;
    assert_eq!(
        before,
        json_reply(restored.dispatch(&request(
            "GET",
            "/common/discovery/v2.0/keys",
            Value::Null
        ))?)?
    );
    let redirect = process(&mut restored, &page, &done, "PhoneAppOTP")?;
    assert_eq!(redirect.status, 302);
    restored.rotate_signing_key()?;
    let keys = json_reply(restored.dispatch(&request(
        "GET",
        "/common/discovery/v2.0/keys",
        Value::Null,
    ))?)?;
    assert_eq!(keys["keys"].as_array().unwrap().len(), 2);
    let bytes = fs::read(&path)?;
    let mut wrong = EntraServer::new(dir.path(), fixture())?;
    assert!(wrong.enable_persistence(&path, [43; 32]).is_err());
    let mut other = fixture();
    other.oid = "another-principal".into();
    let mut wrong = EntraServer::new(dir.path(), other)?;
    assert!(wrong.enable_persistence(&path, key).is_err());
    for offset in [0, 12, 28, bytes.len() - 1] {
        let mut damaged = bytes.clone();
        damaged[offset] ^= 1;
        fs::write(&path, damaged)?;
        let mut wrong = EntraServer::new(dir.path(), fixture())?;
        assert!(wrong.enable_persistence(&path, key).is_err());
    }
    Ok(())
}
#[test]
fn device_code_pending_slowdown_binding_approval_denial_expiry_and_replay() -> Result<()> {
    let (_dir, mut server, time) = backend()?;
    let user = server.token(&Selection {
        client: "ci".into(),
        resource: GRAPH.into(),
        amr: vec!["pwd".into()],
        ..Default::default()
    })?;
    let start = json_reply(server.dispatch(&form(
        "/common/oauth2/v2.0/devicecode",
        &[
            ("client_id", "ci"),
            ("scope", "https://graph.microsoft.com/User.Read"),
        ],
    ))?)?;
    let poll = |client: &str| {
        form(
            "/common/oauth2/v2.0/token",
            &[
                ("client_id", client),
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                ("device_code", start["device_code"].as_str().unwrap()),
            ],
        )
    };
    assert_eq!(server.dispatch(&poll("client"))?.status, 400);
    let legacy = |client: &str, extra: bool| {
        let mut values = vec![
            ("client_id", client),
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("code", start["device_code"].as_str().unwrap()),
        ];
        if extra {
            values.push(("device_code", "conflicting-code"));
        }
        form("/Common/oauth2/token", &values)
    };
    assert_eq!(server.dispatch(&legacy("client", false))?.status, 400);
    assert_eq!(server.dispatch(&legacy("ci", true))?.status, 400);
    let pending: Value = serde_json::from_slice(&server.dispatch(&legacy("ci", false))?.body)?;
    assert_eq!(pending["error"], "authorization_pending");
    let fast: Value = serde_json::from_slice(&server.dispatch(&poll("ci"))?.body)?;
    assert_eq!(fast["error"], "slow_down");
    assert!(
        server
            .decide_device_authorization(field(&start, "user_code")?, "unissued", true)
            .is_err()
    );
    server.decide_device_authorization(
        field(&start, "user_code")?,
        field(&user, "access_token")?,
        true,
    )?;
    time.fetch_add(10, Ordering::SeqCst);
    let token = json_reply(server.dispatch(&poll("ci"))?)?;
    assert_eq!(
        inspect_jwt(field(&token, "access_token")?)?.1["amr"],
        json!(["pwd"])
    );
    assert_eq!(server.dispatch(&poll("ci"))?.status, 400);
    for approve in [Some(false), None] {
        let start = json_reply(server.dispatch(&form(
            "/common/oauth2/v2.0/devicecode",
            &[("client_id", "ci")],
        ))?)?;
        if let Some(approve) = approve {
            server.decide_device_authorization(
                field(&start, "user_code")?,
                field(&user, "access_token")?,
                approve,
            )?;
        } else {
            time.fetch_add(901, Ordering::SeqCst);
        }
        let reply = server.dispatch(&form(
            "/common/oauth2/token",
            &[
                ("client_id", "ci"),
                ("grant_type", "device_code"),
                ("device_code", field(&start, "device_code")?),
            ],
        ))?;
        let result: Value = serde_json::from_slice(&reply.body)?;
        assert_eq!(
            result["error"],
            if approve.is_some() {
                "access_denied"
            } else {
                "expired_token"
            }
        );
    }
    Ok(())
}
#[test]
fn password_grant_cannot_bypass_mfa_and_application_tokens_have_only_roles() -> Result<()> {
    let (_dir, mut server, _time) = backend()?;
    let mut settings = policy()?;
    settings.require_mfa = false;
    server.set_authentication(settings)?;
    let req = form(
        "/common/oauth2/token",
        &[
            ("grant_type", "password"),
            ("client_id", "ci"),
            ("username", USER),
            ("password", "correct horse battery staple"),
            ("scope", "https://graph.microsoft.com/User.Read"),
        ],
    );
    let token = json_reply(server.dispatch(&req)?)?;
    let claims = inspect_jwt(field(&token, "access_token")?)?.1;
    assert_eq!(claims["amr"], json!(["pwd"]));
    let mut settings = policy()?;
    settings.require_mfa = true;
    server.set_authentication(settings)?;
    assert_eq!(
        serde_json::from_slice::<Value>(&server.dispatch(&req)?.body)?["error"],
        "interaction_required"
    );
    server.register_confidential_client(
        "ci",
        "a-long-application-secret",
        HashMap::from([(GRAPH.into(), vec!["User.Read.All".into()])]),
    )?;
    let req = form(
        "/common/oauth2/token",
        &[
            ("grant_type", "client_credentials"),
            ("client_id", "ci"),
            ("client_secret", "a-long-application-secret"),
            ("scope", "https://graph.microsoft.com/.default"),
        ],
    );
    let reply = json_reply(server.dispatch(&req)?)?;
    let claims = inspect_jwt(field(&reply, "access_token")?)?.1;
    assert_eq!(claims["roles"], json!(["User.Read.All"]));
    assert!(claims.get("scp").is_none());
    assert!(claims.get("amr").is_none());
    assert!(reply.get("refresh_token").is_none());
    Ok(())
}

fn session_proof_v2(secret: &[u8], payload: &Value) -> Result<String> {
    let context = [19u8; 24];
    let bytes = serde_json::to_vec(payload)?;
    let mut bound = context.to_vec();
    bound.extend(&bytes);
    // Independent MS-OAPXBC SP800-108 construction using OpenSSL HMAC.
    let mut kdf = 1u32.to_be_bytes().to_vec();
    kdf.extend(b"AzureAD-SecureConversation\0");
    kdf.extend(openssl::sha::sha256(&bound));
    kdf.extend(256u32.to_be_bytes());
    let key = PKey::hmac(secret)?;
    let mut mac = Signer::new(MessageDigest::sha256(), &key)?;
    let derived = mac.sign_oneshot_to_vec(&kdf)?;
    let header = serde_json::to_vec(&json!({"alg":"HS256","kdf_ver":2,"ctx":b64(&context)}))?;
    let input = format!("{}.{}", url64(&header), url64(&bytes));
    let key = PKey::hmac(&derived)?;
    let mut mac = Signer::new(MessageDigest::sha256(), &key)?;
    Ok(format!(
        "{input}.{}",
        url64(&mac.sign_oneshot_to_vec(input.as_bytes())?)
    ))
}
#[test]
fn legacy_prt_renewal_preserves_the_session_key_and_authentication_assurance() -> Result<()> {
    let (_dir, mut server, _time) = backend()?;
    let transport = certificate_key()?;
    server.transport = Some(PKey::public_key_from_der(&transport.public_key_to_der()?)?);
    let secret = [91u8; 32];
    server.prts.insert(
        "old-prt".into(),
        Prt {
            secret: secret.to_vec(),
            expires: 1_800_003_600,
            amr: vec!["pwd".into(), "otp".into(), "mfa".into()],
        },
    );
    let challenge = json_reply(server.dispatch(&form(
        "/common/oauth2/token",
        &[("grant_type", "srv_challenge")],
    ))?)?;
    // ROADtools renew_prt deliberately has no aud but correlates the previous PRT.
    let payload = json!({"client_id":"38aa3b87-a06d-4817-b275-7a316988d93b","iss":"aad:brokerplugin","grant_type":"refresh_token","scope":"openid aza ugs","refresh_token":"old-prt","previous_refresh_token":"old-prt","request_nonce":challenge["Nonce"]});
    let signed = session_proof_v2(&secret, &payload)?;
    let req = form(
        "/common/oauth2/token",
        &[
            ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
            ("request", &signed),
        ],
    );
    let reply = server.dispatch(&req)?;
    assert_eq!(reply.status, 200);
    let compact = String::from_utf8(reply.body)?;
    let parts: Vec<_> = compact.split('.').collect();
    let header: Value = serde_json::from_slice(&unurl64(parts[0])?)?;
    let context = unb64(field(&header, "ctx")?)?;
    assert!(parts[4].is_empty());
    let clear = openssl::symm::decrypt(
        openssl::symm::Cipher::aes_256_cbc(),
        &derive(&secret, &context)?,
        Some(&unurl64(parts[2])?),
        &unurl64(parts[3])?,
    )?;
    let value: Value = serde_json::from_slice(&clear)?;
    let token = field(&value, "refresh_token")?;
    assert_ne!(token, "old-prt");
    assert_eq!(server.prts[token].secret, secret);
    assert_eq!(
        server.prts[token].amr,
        json!(["pwd", "otp", "mfa"])
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect::<Vec<_>>()
    );
    assert_eq!(server.dispatch(&req)?.status, 400);
    Ok(())
}
#[test]
fn password_change_requires_the_current_password_and_rotated_confirmation_state() -> Result<()> {
    let (_dir, mut server, _time) = backend()?;
    let mut settings = policy()?;
    settings.password_change_required = true;
    server.set_authentication(settings)?;
    let mfa_page = password_login(&mut server)?;
    assert_eq!(mfa_page["pgid"], "ConvergedTFA");
    assert!(server.authentication.password_changes.is_empty());
    let bypass = server.dispatch(&request(
        "POST",
        "/common/sspr/begin",
        json!({
        "Ctx":mfa_page["sCtx"],"FlowToken":mfa_page["sFT"],
        "OldPassword":"correct horse battery staple","NewPassword":"new distinct password value"}),
    ))?;
    assert!(bypass.status >= 400);
    assert!(server.verify_password(USER, "correct horse battery staple")?);
    let challenge = begin(&mut server, &mfa_page, "PhoneAppOTP")?;
    let done = end(
        &mut server,
        &mfa_page,
        &challenge,
        "PhoneAppOTP",
        &independent_totp(1_800_000_000)?,
    )?;
    let page = config(process(&mut server, &mfa_page, &done, "PhoneAppOTP")?)?;
    assert_eq!(page["pgid"], "ConvergedChangePassword");
    let begun=json_reply(server.dispatch(&request("POST","/common/sspr/begin",json!({"Ctx":page["sCtx"],"FlowToken":page["sFT"],"OldPassword":"correct horse battery staple","NewPassword":"new distinct password value"})))?)?;
    assert_eq!(begun["IsJobPending"], true);
    assert_ne!(begun["FlowToken"], page["sFT"]);
    let mut payload = json!({"Ctx":begun["Ctx"],"FlowToken":begun["FlowToken"],"currentpasswd":"wrong","confirmnewpasswd":"new distinct password value","canary":page["canary"]});
    assert_eq!(
        server
            .dispatch(&request("POST", "/common/sspr/confirm", payload.clone()))?
            .status,
        400
    );
    payload["currentpasswd"] = json!("correct horse battery staple");
    assert_eq!(
        server
            .dispatch(&request("POST", "/common/sspr/confirm", payload.clone()))?
            .status,
        200
    );
    assert_eq!(
        server
            .dispatch(&request("POST", "/common/sspr/confirm", payload))?
            .status,
        400
    );
    assert!(!server.verify_password(USER, "correct horse battery staple")?);
    assert!(server.verify_password(USER, "new distinct password value")?);
    assert!(server.refresh.is_empty());
    Ok(())
}
#[test]
fn directory_partitions_never_share_tokens_or_login_state() -> Result<()> {
    let (dir, mut first, _time) = backend()?;
    let token = first.token(&Selection {
        client: "ci".into(),
        resource: GRAPH.into(),
        ..Default::default()
    })?;
    let mut second_config = fixture();
    second_config.oid = "other-user".into();
    second_config.user = "other@example.test".into();
    let second = EntraServer::new(dir.path(), second_config)?;
    let mut directory = super::directory::DirectoryServer::default();
    let a = directory.insert(first)?;
    let b = directory.insert(second)?;
    let keys: Value = serde_json::from_slice(
        &directory
            .dispatch(
                &a,
                &request("GET", "/common/discovery/v2.0/keys", Value::Null),
            )?
            .body,
    )?;
    assert_eq!(keys["keys"].as_array().unwrap().len(), 2);
    let mut req = request("GET", "/v1.0/me", Value::Null);
    req.headers.insert(
        "authorization".into(),
        format!("Bearer {}", field(&token, "access_token")?),
    );
    assert_eq!(directory.dispatch(&a, &req)?.status, 200);
    assert_eq!(directory.dispatch(&b, &req)?.status, 401);
    Ok(())
}

#[test]
fn authorization_session_state_is_returned_without_inventing_client_state() -> Result<()> {
    let (_directory, mut server, _time) = backend()?;
    let selection = Selection {
        client: "ci".into(),
        redirect: "https://example.test/callback".into(),
        resource: GRAPH.into(),
        ..Default::default()
    };
    let url = Url::parse(&server.code(selection.clone())?)?;
    let query: HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert!(query.contains_key("code"));
    assert!(!query.contains_key("state"));
    let session = &query["session_state"];
    assert_eq!(session.len(), 36);
    assert_eq!(&session[14..15], "4");
    assert!(matches!(&session[19..20], "8" | "9" | "a" | "b"));
    assert_eq!(session.chars().filter(|c| *c == '-').count(), 4);
    let code = server.codes.get(&query["code"]).unwrap();
    assert_eq!(
        code.selection.session_state.as_deref(),
        Some(session.as_str())
    );
    let mut selection = selection;
    selection.state = Some("client state & reserved=characters".into());
    let url = Url::parse(&server.code(selection)?)?;
    let next: HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(next["state"], "client state & reserved=characters");
    assert_ne!(next["session_state"], *session);
    Ok(())
}

#[test]
fn browser_prt_cookies_cannot_be_ignored_or_conflict_with_headers() -> Result<()> {
    let (_directory, mut server, _time) = backend()?;
    let mut url = Url::parse("https://login.microsoftonline.com/common/oauth2/authorize")?;
    url.query_pairs_mut().extend_pairs([
        ("client_id", "ci"),
        ("response_type", "code"),
        ("redirect_uri", "https://example.test/callback"),
    ]);
    let mut req = request("GET", &url[url::Position::BeforePath..], Value::Null);
    req.headers.insert(
        "cookie".into(),
        "x-ms-RefreshTokenCredential=invalid".into(),
    );
    let reply = server.dispatch(&req)?;
    assert!(reply.status >= 400, "invalid browser proof was ignored");
    req.headers
        .insert("x-ms-refreshtokencredential".into(), "conflicting".into());
    assert_eq!(server.dispatch(&req)?.status, 400);
    req.headers.remove("x-ms-refreshtokencredential");
    req.headers.insert(
        "cookie".into(),
        "x-ms-RefreshTokenCredential=a; x-ms-RefreshTokenCredential=b".into(),
    );
    assert_eq!(server.dispatch(&req)?.status, 400);
    Ok(())
}

struct RejectingDirectory;
impl super::directory::CredentialProvider for RejectingDirectory {
    fn verify_password(&self, _principal: &str, _password: &str) -> Result<bool> {
        Ok(false)
    }
}
struct TestFederation;
impl super::directory::FederationProvider for TestFederation {
    fn verify(
        &self,
        _response: &str,
        _context: &str,
        _audience: &str,
    ) -> Result<super::directory::FederatedIdentity> {
        Ok(super::directory::FederatedIdentity {
            principal: USER.into(),
            mfa: true,
        })
    }
}
#[test]
fn restore_keeps_current_policy_adapters_and_matching_replay_counters() -> Result<()> {
    let (directory, mut server, _time) = backend()?;
    let mut original = policy()?;
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let key = PKey::from_ec_key(EcKey::generate(&group)?)?;
    let enrolled = SecurityKey {
        credential_id: url64(b"retained-key"),
        public_key_der: key.public_key_to_der()?,
        rp_id: HOSTS[0].into(),
        origins: vec![format!("https://{}", HOSTS[0])],
        user_handle: None,
        sign_count: 9,
        require_user_verification: true,
    };
    let mut removed = enrolled.clone();
    removed.credential_id = url64(b"removed-key");
    original.security_keys = vec![enrolled.clone(), removed];
    original.tap = Some(TemporaryAccessPass::new(
        "revoked-test-only-tap",
        1_799_999_900,
        1_800_000_900,
        true,
    )?);
    assert!(
        original
            .totp
            .as_mut()
            .unwrap()
            .verify(&independent_totp(1_800_000_000)?, 1_800_000_000)?
    );
    server.set_authentication(original)?;
    let issued = server.token(&Selection {
        client: "ci".into(),
        resource: GRAPH.into(),
        amr: vec!["mfa".into()],
        ..Default::default()
    })?;
    let pending = json_reply(server.dispatch(&form(
        "/common/oauth2/devicecode",
        &[("client_id", "ci"), ("resource", GRAPH)],
    ))?)?;
    server.decide_device_authorization(
        field(&pending, "user_code")?,
        field(&issued, "access_token")?,
        true,
    )?;
    server.register_confidential_client("ci", "stored-test-client-secret", HashMap::new())?;
    let path = directory.path().join("configured-state.bin");
    server.enable_persistence(&path, [11; 32])?;
    let mut live = EntraServer::with_clock(directory.path(), fixture(), || Ok(1_800_000_000))?;
    let mut current = policy()?;
    current.password = Some(Password::new("new trusted policy password")?);
    let mut retained = enrolled;
    retained.sign_count = 0;
    current.security_keys = vec![retained];
    live.set_authentication(current)?;
    let delivery: Arc<dyn DeliveryProvider> = Arc::new(Delivery {
        code: Mutex::new(String::new()),
        status: AtomicU64::new(0),
        sends: AtomicU64::new(0),
    });
    let credentials: Arc<dyn super::directory::CredentialProvider> = Arc::new(RejectingDirectory);
    let federation: Arc<dyn super::directory::FederationProvider> = Arc::new(TestFederation);
    live.set_delivery_provider(delivery.clone());
    live.set_credential_provider(credentials.clone());
    live.set_federation_provider("https://directory.example.test/adfs/ls", federation.clone())?;
    live.register_confidential_client("client", "current-test-client-secret", HashMap::new())?;
    live.enable_persistence(&path, [11; 32])?;
    assert!(
        !live.is_confidential("ci"),
        "removed registration resurrected"
    );
    assert!(live.is_confidential("client"));
    assert_eq!(
        live.dispatch(&form(
            "/common/oauth2/token",
            &[
                ("client_id", "ci"),
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                ("device_code", field(&pending, "device_code")?),
            ],
        ))?
        .status,
        400,
        "old device approval resurrected"
    );
    assert!(Arc::ptr_eq(
        live.authentication.provider.as_ref().unwrap(),
        &delivery
    ));
    assert!(Arc::ptr_eq(
        live.authentication.credentials.as_ref().unwrap(),
        &credentials
    ));
    assert!(Arc::ptr_eq(
        &live.authentication.federation.as_ref().unwrap().1,
        &federation
    ));
    assert!(!live.tap_available()?);
    assert_eq!(live.authentication.policy.security_keys.len(), 1);
    assert_eq!(live.authentication.policy.security_keys[0].sign_count, 9);
    assert!(
        live.authentication
            .policy
            .password
            .as_ref()
            .unwrap()
            .verify("new trusted policy password")?
    );
    assert!(
        !live
            .authentication
            .policy
            .password
            .as_ref()
            .unwrap()
            .verify("correct horse battery staple")?
    );
    assert!(
        !live
            .authentication
            .policy
            .totp
            .as_mut()
            .unwrap()
            .verify(&independent_totp(1_800_000_000)?, 1_800_000_000)?
    );
    assert!(
        !live.verify_password(USER, "new trusted policy password")?,
        "directory verifier was replaced with local fallback"
    );
    let mut req = request("GET", "/v1.0/me", Value::Null);
    req.headers.insert(
        "authorization".into(),
        format!("Bearer {}", field(&issued, "access_token")?),
    );
    assert_eq!(
        live.dispatch(&req)?.status,
        401,
        "old policy bearer resurrected"
    );
    Ok(())
}
struct FailingDelivery {
    attempts: AtomicU64,
}
impl DeliveryProvider for FailingDelivery {
    fn send(&self, _principal: &str, _method: &str, _transaction: &str, _code: &str) -> Result<()> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        anyhow::bail!("test gateway unavailable")
    }
}
#[test]
fn failed_delivery_and_delivery_limit_preserve_retryable_mfa_session() -> Result<()> {
    let (_directory, mut server, _time) = backend()?;
    let mut settings = policy()?;
    settings.delivery_methods = vec![DeliveryMethod {
        id: "OneWaySMS".into(),
        display: "***1234".into(),
    }];
    server.set_authentication(settings)?;
    let failing = Arc::new(FailingDelivery {
        attempts: AtomicU64::new(0),
    });
    server.set_delivery_provider(failing.clone());
    let page = password_login(&mut server)?;
    let mut req = request(
        "POST",
        "/common/SAS/BeginAuth",
        json!({"Method":"BeginAuth","AuthMethodId":"OneWaySMS","flowToken":page["sFT"],"ctx":page["sCtx"]}),
    );
    req.headers
        .insert("canary".into(), field(&page, "canary")?.into());
    assert!(server.dispatch(&req)?.status >= 400);
    assert_eq!(failing.attempts.load(Ordering::SeqCst), 1);
    // Retry with the SAME original page and a different enrolled method.
    let retry = begin(&mut server, &page, "PhoneAppOTP")?;
    let done = end(
        &mut server,
        &page,
        &retry,
        "PhoneAppOTP",
        &independent_totp(1_800_000_000)?,
    )?;
    assert_eq!(
        process(&mut server, &page, &done, "PhoneAppOTP")?.status,
        302
    );
    // A successful delivery after the failure still has all five delivery slots.
    let provider = Arc::new(Delivery {
        code: Mutex::new(String::new()),
        status: AtomicU64::new(0),
        sends: AtomicU64::new(0),
    });
    server.set_delivery_provider(provider.clone());
    for _ in 0..5 {
        let page = password_login(&mut server)?;
        begin(&mut server, &page, "OneWaySMS")?;
    }
    assert_eq!(provider.sends.load(Ordering::SeqCst), 5);
    let page = password_login(&mut server)?;
    assert!(begin(&mut server, &page, "OneWaySMS").is_err());
    assert!(
        begin(&mut server, &page, "PhoneAppOTP").is_ok(),
        "rate-limited delivery bricked the original page"
    );
    Ok(())
}
#[test]
fn confidential_clients_are_throttled_before_repeated_key_derivation() -> Result<()> {
    let (_directory, mut server, time) = backend()?;
    server.register_confidential_client(
        "ci",
        "test-only-confidential-secret",
        HashMap::from([(GRAPH.into(), vec!["User.Read.All".into()])]),
    )?;
    let token = |secret: &str| {
        form(
            "/common/oauth2/token",
            &[
                ("grant_type", "client_credentials"),
                ("client_id", "ci"),
                ("client_secret", secret),
                ("resource", GRAPH),
            ],
        )
    };
    for _ in 0..5 {
        assert!(server.dispatch(&token("wrong"))?.status >= 400);
    }
    let state = serde_json::to_value(&server.oauth)?;
    assert!(
        state["clients"]["ci"]["blocked_until"].as_u64().unwrap() > time.load(Ordering::SeqCst)
    );
    assert!(
        server
            .dispatch(&token("test-only-confidential-secret"))?
            .status
            >= 400
    );
    time.fetch_add(301, Ordering::SeqCst);
    assert_eq!(
        server
            .dispatch(&token("test-only-confidential-secret"))?
            .status,
        200
    );
    Ok(())
}
#[test]
fn read_only_requests_do_not_rewrite_encrypted_snapshot() -> Result<()> {
    let (directory, mut server, _time) = backend()?;
    let path = directory.path().join("read-only.bin");
    server.enable_persistence(&path, [13; 32])?;
    let initial = fs::read(&path)?;
    assert_eq!(
        server
            .dispatch(&request("GET", "/common/discovery/v2.0/keys", Value::Null))?
            .status,
        200
    );
    assert_eq!(
        server
            .dispatch(&request("GET", "/v1.0/me", Value::Null))?
            .status,
        401
    );
    server.checkpoint()?;
    assert_eq!(initial, fs::read(&path)?);
    // Unknown/new routes fail toward a checkpoint, rather than silently losing
    // future mutations because they were omitted from a path-pattern list.
    assert_eq!(
        server
            .dispatch(&request("POST", "/future-route", Value::Null))?
            .status,
        404
    );
    assert_ne!(initial, fs::read(&path)?);
    assert_eq!(
        server
            .dispatch(&form(
                "/common/oauth2/token",
                &[("grant_type", "srv_challenge")]
            ))?
            .status,
        200
    );
    assert_ne!(initial, fs::read(&path)?);
    Ok(())
}
#[test]
fn tenant_and_user_realm_matching_accept_canonical_case_variants() -> Result<()> {
    let (_directory, mut server, _time) = backend()?;
    for tenant in [
        "COMMON".to_string(),
        "ORGANIZATIONS".into(),
        server.config.tenant.to_ascii_uppercase(),
        server.config.domain.to_ascii_uppercase(),
    ] {
        assert_eq!(
            server
                .dispatch(&form(
                    &format!("/{tenant}/oauth2/token"),
                    &[("grant_type", "srv_challenge")]
                ))?
                .status,
            200
        );
    }
    for path in [
        "/common/userrealm",
        "/common/USERREALM",
        "/common/UserRealm/tux@example.test",
    ] {
        assert_eq!(
            server.dispatch(&request("GET", path, Value::Null))?.status,
            200
        );
    }
    Ok(())
}
#[test]
fn ngcmfa_is_accepted_as_mfa_for_device_approval() -> Result<()> {
    let (_directory, mut server, _time) = backend()?;
    server.set_authentication(policy()?)?;
    let user = server.token(&Selection {
        client: "ci".into(),
        resource: GRAPH.into(),
        amr: vec!["ngcmfa".into()],
        ..Default::default()
    })?;
    let flow =
        json_reply(server.dispatch(&form("/common/oauth2/devicecode", &[("client_id", "ci")]))?)?;
    server.decide_device_authorization(
        field(&flow, "user_code")?,
        field(&user, "access_token")?,
        true,
    )?;
    let reply = json_reply(server.dispatch(&form(
        "/common/oauth2/token",
        &[
            ("client_id", "ci"),
            ("grant_type", "device_code"),
            ("code", field(&flow, "device_code")?),
        ],
    ))?)?;
    assert_eq!(
        inspect_jwt(field(&reply, "access_token")?)?.1["amr"],
        json!(["ngcmfa"])
    );
    Ok(())
}

#[test]
fn provider_backed_snapshot_cannot_silently_fall_back_to_local_passwords() -> Result<()> {
    let (directory, mut server, _time) = backend()?;
    server.set_authentication(policy()?)?;
    server.set_credential_provider(Arc::new(RejectingDirectory));
    let path = directory.path().join("directory-state.bin");
    server.enable_persistence(&path, [21; 32])?;
    let mut missing = EntraServer::with_clock(directory.path(), fixture(), || Ok(1_800_000_000))?;
    assert!(missing.enable_persistence(&path, [21; 32]).is_err());
    let mut restored = EntraServer::with_clock(directory.path(), fixture(), || Ok(1_800_000_000))?;
    restored.set_credential_provider(Arc::new(RejectingDirectory));
    restored.enable_persistence(&path, [21; 32])?;
    assert!(!restored.verify_password(USER, "correct horse battery staple")?);
    Ok(())
}

#[test]
fn tap_only_startup_update_preserves_stored_mfa_and_password_policy() -> Result<()> {
    let (directory, mut server, _time) = backend()?;
    let mut settings = policy()?;
    settings.password_change_required = true;
    settings.tap_passwordless = false;
    server.set_authentication(settings)?;
    let path = directory.path().join("tap-only.bin");
    server.enable_persistence(&path, [17; 32])?;
    let mut live = EntraServer::with_clock(directory.path(), fixture(), || Ok(1_800_000_000))?;
    live.replace_tap(Some(TemporaryAccessPass::new(
        "new-test-only-tap",
        1_799_999_900,
        1_800_000_900,
        true,
    )?));
    live.enable_persistence(&path, [17; 32])?;
    assert!(live.authentication.policy.require_mfa);
    assert!(live.authentication.policy.password_change_required);
    assert!(!live.authentication.policy.tap_passwordless);
    assert!(live.authentication.policy.totp.is_some());
    assert!(
        live.authentication
            .policy
            .password
            .as_ref()
            .unwrap()
            .verify("correct horse battery staple")?
    );
    assert!(live.tap_available()?);
    assert!(!live.authentication.policy.legacy_tap);
    assert_eq!(password_login(&mut live)?["pgid"], "ConvergedTFA");
    assert!(live.authentication.password_changes.is_empty());
    Ok(())
}

#[test]
fn explicitly_empty_confidential_registry_is_not_restored_from_snapshot() -> Result<()> {
    let (directory, mut server, _time) = backend()?;
    server.register_confidential_client("ci", "test-only-application-secret", HashMap::new())?;
    let path = directory.path().join("empty-clients.bin");
    server.enable_persistence(&path, [18; 32])?;
    let mut live = EntraServer::with_clock(directory.path(), fixture(), || Ok(1_800_000_000))?;
    live.clear_confidential_clients();
    live.enable_persistence(&path, [18; 32])?;
    assert!(!live.is_confidential("ci"));
    // Without a confidential registration this client cannot mint app roles.
    assert_eq!(
        live.dispatch(&form(
            "/common/oauth2/token",
            &[
                ("client_id", "ci"),
                ("client_secret", "test-only-application-secret"),
                ("grant_type", "client_credentials"),
                ("resource", GRAPH),
            ]
        ))?
        .status,
        400
    );
    Ok(())
}

#[test]
fn uncertain_delivery_failures_are_bounded_without_bricking_totp_retry() -> Result<()> {
    let (directory, mut server, _time) = backend()?;
    let mut settings = policy()?;
    settings.delivery_methods = vec![DeliveryMethod {
        id: "OneWaySMS".into(),
        display: "***1234".into(),
    }];
    server.set_authentication(settings.clone())?;
    let gateway = Arc::new(FailingDelivery {
        attempts: AtomicU64::new(0),
    });
    server.set_delivery_provider(gateway.clone());
    let page = password_login(&mut server)?;
    for _ in 0..10 {
        assert!(begin(&mut server, &page, "OneWaySMS").is_err());
    }
    assert!(begin(&mut server, &page, "OneWaySMS").is_err());
    assert_eq!(gateway.attempts.load(Ordering::SeqCst), 10);
    let events = server.take_protocol_events();
    assert_eq!(
        events
            .iter()
            .filter(|e| e["event"] == "mfa_delivery_failed")
            .count(),
        10
    );
    assert!(!serde_json::to_string(&events)?.contains(USER));
    let path = directory.path().join("failed-delivery-attempts.bin");
    server.enable_persistence(&path, [19; 32])?;
    let mut live = EntraServer::with_clock(directory.path(), fixture(), || Ok(1_800_000_000))?;
    live.set_authentication(settings)?;
    live.set_delivery_provider(gateway.clone());
    live.enable_persistence(&path, [19; 32])?;
    let restored_page = password_login(&mut live)?;
    assert!(begin(&mut live, &restored_page, "OneWaySMS").is_err());
    assert_eq!(
        gateway.attempts.load(Ordering::SeqCst),
        10,
        "restart reset attempt quota"
    );
    assert!(begin(&mut live, &restored_page, "PhoneAppOTP").is_ok());
    let challenge = begin(&mut server, &page, "PhoneAppOTP")?;
    assert_eq!(
        end(
            &mut server,
            &page,
            &challenge,
            "PhoneAppOTP",
            &independent_totp(1_800_000_000)?
        )?["Success"],
        true
    );
    Ok(())
}

#[test]
fn authenticator_password_and_remote_ngc_require_callback_approval() -> Result<()> {
    for remote in [false, true] {
        let (_dir, mut server, clock) = backend()?;
        let delivery = Arc::new(Delivery::default());
        let mut configured = policy()?;
        configured.totp = None;
        configured.remote_ngc = remote;
        configured.delivery_methods = vec![DeliveryMethod {
            id: "PhoneAppNotification".into(),
            display: "Authenticator".into(),
        }];
        server.set_authentication(configured)?;
        server.set_delivery_provider(delivery.clone());
        let page = if remote {
            authorize(&mut server)?
        } else {
            password_login(&mut server)?
        };
        let challenge = if remote {
            let credentials = json_reply(server.dispatch(&request("POST", "/common/GetCredentialType", json!({"username":USER,"flowToken":page["sFT"],"originalRequest":page["sCtx"],"isRemoteNGCSupported":true})))?)?;
            assert_eq!(credentials["Credentials"]["HasRemoteNGC"], true);
            let mut req = request(
                "POST",
                "/common/GetOneTimeCode",
                json!({"Channel":"Authenticator","OldDeviceCode":credentials["Credentials"]["RemoteNgcParams"]["SessionIdentifier"],"FlowToken":page["sFT"],"OriginalRequest":page["sCtx"]}),
            );
            req.headers
                .insert("canary".into(), field(&page, "canary")?.into());
            let result = json_reply(server.dispatch(&req)?)?;
            json!({"SessionId":result["RemoteNgcParams"]["SessionIdentifier"],"Entropy":result["RemoteNgcParams"]["Entropy"],"FlowToken":page["sFT"],"Ctx":page["sCtx"]})
        } else {
            begin(&mut server, &page, "PhoneAppNotification")?
        };
        assert_eq!(
            delivery.code.lock().unwrap().as_str(),
            challenge["Entropy"].to_string()
        );
        if !remote {
            // The displayed number is not accepted as an OTP on the browser channel.
            let mut req = request(
                "POST",
                "/common/SAS/EndAuth",
                json!({"Method":"EndAuth","SessionId":challenge["SessionId"],"AuthMethodId":"PhoneAppNotification","FlowToken":challenge["FlowToken"],"Ctx":challenge["Ctx"],"AdditionalAuthData":challenge["Entropy"].to_string()}),
            );
            req.headers
                .insert("canary".into(), field(&page, "canary")?.into());
            assert_eq!(server.dispatch(&req)?.status, 400);
        }
        let poll = |server: &mut EntraServer| -> Result<Value> {
            if remote {
                let mut req = request(
                    "POST",
                    &format!(
                        "/common/GetSessionState?code={}",
                        field(&challenge, "SessionId")?
                    ),
                    json!({"DeviceCode":challenge["SessionId"]}),
                );
                req.headers
                    .insert("canary".into(), field(&page, "canary")?.into());
                json_reply(server.dispatch(&req)?)
            } else {
                let mut req = request(
                    "GET",
                    "/common/SAS/EndAuth?authMethodId=PhoneAppNotification&pollCount=1",
                    Value::Null,
                );
                for (header, key) in [
                    ("x-ms-sessionid", "SessionId"),
                    ("x-ms-flowtoken", "FlowToken"),
                    ("x-ms-ctx", "Ctx"),
                ] {
                    req.headers
                        .insert(header.into(), field(&challenge, key)?.into());
                }
                json_reply(server.dispatch(&req)?)
            }
        };
        let pending = poll(&mut server)?;
        assert_eq!(
            if remote {
                pending["AuthorizationState"].clone()
            } else {
                pending["Success"].clone()
            },
            if remote { json!(0) } else { json!(false) }
        );
        delivery.status.store(1, Ordering::SeqCst);
        clock.fetch_add(5, Ordering::SeqCst);
        let approved = poll(&mut server)?;
        let finished = if remote {
            assert_eq!(approved["AuthorizationState"], 2);
            let completion = form(
                "/common/login",
                &[
                    ("code", field(&challenge, "SessionId")?),
                    ("psRNGCSLK", field(&challenge, "SessionId")?),
                    ("psRNGCEntropy", &challenge["Entropy"].to_string()),
                    ("login", USER),
                    ("loginfmt", USER),
                    ("flowToken", field(&page, "sFT")?),
                    ("ctx", field(&page, "sCtx")?),
                    ("canary", field(&page, "canary")?),
                ],
            );
            let reply = server.dispatch(&completion)?;
            assert_eq!(server.dispatch(&completion)?.status, 400);
            reply
        } else {
            process(&mut server, &page, &approved, "PhoneAppNotification")?
        };
        let token = redeem(&mut server, finished)?;
        let claims = inspect_jwt(field(&token, "access_token")?)?.1;
        assert!(claims["amr"].as_array().unwrap().contains(&json!("ngcmfa")));
        assert_eq!(
            claims["amr"].as_array().unwrap().contains(&json!("pwd")),
            !remote
        );
    }
    Ok(())
}

fn ngc_start_request(page: &Value) -> Result<Request> {
    let mut req = request(
        "POST",
        "/common/GetOneTimeCode",
        json!({
            "Channel":"Authenticator", "OldDeviceCode":page["sessionId"],
            "FlowToken":page["sFT"], "OriginalRequest":page["sCtx"]
        }),
    );
    req.headers
        .insert("canary".into(), field(page, "canary")?.into());
    Ok(req)
}
fn ngc_poll_request(page: &Value, challenge: &Value) -> Result<Request> {
    let id = field(&challenge["RemoteNgcParams"], "SessionIdentifier")?;
    let mut req = request(
        "POST",
        &format!("/common/GetSessionState?code={id}"),
        json!({"DeviceCode":id}),
    );
    req.headers
        .insert("canary".into(), field(page, "canary")?.into());
    Ok(req)
}
fn ngc_completion(page: &Value, challenge: &Value) -> Result<Request> {
    let id = field(&challenge["RemoteNgcParams"], "SessionIdentifier")?;
    Ok(form(
        "/common/login",
        &[
            ("code", id),
            ("psRNGCSLK", id),
            (
                "psRNGCEntropy",
                &challenge["RemoteNgcParams"]["Entropy"].to_string(),
            ),
            ("login", USER),
            ("loginfmt", USER),
            ("flowToken", field(page, "sFT")?),
            ("ctx", field(page, "sCtx")?),
            ("canary", field(page, "canary")?),
        ],
    ))
}
fn ngc_policy() -> Result<AuthenticationPolicy> {
    let mut settings = policy()?;
    settings.remote_ngc = true;
    settings.delivery_methods = vec![DeliveryMethod {
        id: "PhoneAppNotification".into(),
        display: "Authenticator".into(),
    }];
    Ok(settings)
}
#[test]
fn ngc_review_failed_start_preserves_retry_fallback_and_delivery_limits() -> Result<()> {
    let (_directory, mut server, clock) = backend()?;
    server.set_authentication(ngc_policy()?)?;
    let failing = Arc::new(FailingDelivery {
        attempts: AtomicU64::new(0),
    });
    server.set_delivery_provider(failing.clone());
    let page = authorize(&mut server)?;
    let start = ngc_start_request(&page)?;
    for _ in 0..10 {
        assert_eq!(server.dispatch(&start)?.status, 400);
        assert!(
            serde_json::to_value(&server.authentication)?["pending"]
                .as_object()
                .unwrap()
                .is_empty()
        );
        assert!(server.sessions.contains_key(field(&page, "sessionId")?));
    }
    // Rolling back the provisional challenge must not roll back send limits.
    assert_eq!(server.dispatch(&start)?.status, 400);
    assert_eq!(failing.attempts.load(Ordering::SeqCst), 10);
    let fallback = server.dispatch(&form(
        "/common/login",
        &[
            ("login", USER),
            ("passwd", "correct horse battery staple"),
            ("ctx", field(&page, "sCtx")?),
            ("flowToken", field(&page, "sFT")?),
            ("canary", field(&page, "canary")?),
            ("client_id", "ci"),
        ],
    ))?;
    assert_eq!(config(fallback)?["pgid"], "ConvergedTFA");

    // Failure before BeginAuth (capacity exhaustion) also preserves browser state.
    server.set_authentication(ngc_policy()?)?;
    let page = authorize(&mut server)?;
    let login = server.sessions[field(&page, "sessionId")?].clone();
    for index in 0..MAX_PENDING_ANONYMOUS {
        server.start_mfa(format!("occupied-{index}"), login.clone())?;
    }
    assert_eq!(server.dispatch(&ngc_start_request(&page)?)?.status, 400);
    assert!(server.sessions.contains_key(field(&page, "sessionId")?));
    assert_eq!(
        serde_json::to_value(&server.authentication)?["pending"]
            .as_object()
            .unwrap()
            .len(),
        MAX_PENDING_ANONYMOUS
    );

    // A transient provider error followed by a successful retry on the same page.
    clock.fetch_add(301, Ordering::SeqCst);
    server.set_authentication(ngc_policy()?)?;
    let page = authorize(&mut server)?;
    let start = ngc_start_request(&page)?;
    assert_eq!(server.dispatch(&start)?.status, 400);
    assert!(
        serde_json::to_value(&server.authentication)?["pending"]
            .as_object()
            .unwrap()
            .is_empty()
    );
    server.set_delivery_provider(Arc::new(Delivery::default()));
    assert!(
        json_reply(server.dispatch(&start)?)?["RemoteNgcParams"]["Entropy"]
            .as_u64()
            .unwrap()
            >= 10
    );
    assert!(!server.sessions.contains_key(field(&page, "sessionId")?));
    Ok(())
}
#[test]
fn ngc_review_rejects_disabled_state_mismatches_fast_polls_denial_and_expiry() -> Result<()> {
    let (_directory, mut server, clock) = backend()?;
    let mut settings = ngc_policy()?;
    settings.remote_ngc = false;
    server.set_authentication(settings)?;
    let delivery = Arc::new(Delivery::default());
    server.set_delivery_provider(delivery.clone());
    let page = authorize(&mut server)?;
    let fake = json!({"RemoteNgcParams":{"SessionIdentifier":page["sessionId"],"Entropy":42}});
    let credentials = json_reply(server.dispatch(&request("POST","/common/GetCredentialType",json!({"username":USER,"flowToken":page["sFT"],"originalRequest":page["sCtx"],"isRemoteNGCSupported":true})))?)?;
    assert_eq!(credentials["Credentials"]["HasRemoteNGC"], false);
    assert_eq!(server.dispatch(&ngc_start_request(&page)?)?.status, 400);
    assert_eq!(
        server.dispatch(&ngc_poll_request(&page, &fake)?)?.status,
        400
    );
    assert_eq!(server.dispatch(&ngc_completion(&page, &fake)?)?.status, 400);
    assert_eq!(delivery.sends.load(Ordering::SeqCst), 0);

    server.set_authentication(ngc_policy()?)?;
    let page = authorize(&mut server)?;
    for key in ["FlowToken", "OriginalRequest"] {
        let mut req = ngc_start_request(&page)?;
        let mut body: Value = serde_json::from_slice(&req.body)?;
        body[key] = json!("wrong");
        req.body = serde_json::to_vec(&body)?;
        assert_eq!(server.dispatch(&req)?.status, 400);
    }
    let mut req = ngc_start_request(&page)?;
    req.headers.insert("canary".into(), "wrong".into());
    assert_eq!(server.dispatch(&req)?.status, 400);
    assert_eq!(delivery.sends.load(Ordering::SeqCst), 0);
    let challenge = json_reply(server.dispatch(&ngc_start_request(&page)?)?)?;
    let completion = ngc_completion(&page, &challenge)?;
    assert_eq!(server.dispatch(&completion)?.status, 400);
    let mut wrong = ngc_poll_request(&page, &challenge)?;
    wrong.headers.insert("canary".into(), "wrong".into());
    assert_eq!(server.dispatch(&wrong)?.status, 400);
    wrong = ngc_poll_request(&page, &challenge)?;
    wrong.target = "/common/GetSessionState?code=wrong".into();
    assert_eq!(server.dispatch(&wrong)?.status, 400);
    wrong = ngc_poll_request(&page, &challenge)?;
    wrong.body = serde_json::to_vec(&json!({"DeviceCode":"wrong"}))?;
    assert_eq!(server.dispatch(&wrong)?.status, 400);
    let poll = ngc_poll_request(&page, &challenge)?;
    assert_eq!(
        json_reply(server.dispatch(&poll)?)?["AuthorizationState"],
        0
    );
    assert_eq!(server.dispatch(&poll)?.status, 400);
    delivery.status.store(2, Ordering::SeqCst);
    clock.fetch_add(5, Ordering::SeqCst);
    assert_eq!(
        json_reply(server.dispatch(&poll)?)?["AuthorizationState"],
        1
    );
    assert_eq!(server.dispatch(&completion)?.status, 400);
    delivery.status.store(1, Ordering::SeqCst);
    clock.fetch_add(5, Ordering::SeqCst);
    assert_eq!(server.dispatch(&poll)?.status, 400);
    assert_eq!(server.dispatch(&completion)?.status, 400);
    // A fresh pending challenge expires even if its provider subsequently approves.
    let page = authorize(&mut server)?;
    let challenge = json_reply(server.dispatch(&ngc_start_request(&page)?)?)?;
    clock.fetch_add(301, Ordering::SeqCst);
    assert_eq!(
        server
            .dispatch(&ngc_poll_request(&page, &challenge)?)?
            .status,
        400
    );
    assert_eq!(
        server.dispatch(&ngc_completion(&page, &challenge)?)?.status,
        400
    );
    Ok(())
}
#[test]
fn ngc_review_other_mfa_methods_keep_zero_entropy() -> Result<()> {
    let (_directory, mut server, _clock) = backend()?;
    let mut settings = policy()?;
    let methods = [
        "OneWaySMS",
        "ConsolidatedTelephony",
        "EmailOTP",
        "TwoWayVoiceOffice",
    ];
    settings.delivery_methods = methods
        .iter()
        .map(|id| DeliveryMethod {
            id: (*id).into(),
            display: "test destination".into(),
        })
        .collect();
    server.set_authentication(settings)?;
    let delivery = Arc::new(Delivery::default());
    server.set_delivery_provider(delivery.clone());
    for method in methods.into_iter().chain(["PhoneAppOTP"]) {
        let page = password_login(&mut server)?;
        let challenge = begin(&mut server, &page, method)?;
        assert_eq!(challenge["Entropy"], 0, "{method}");
        if method == "TwoWayVoiceOffice" {
            let mut poll = request(
                "GET",
                "/common/SAS/EndAuth?authMethodId=TwoWayVoiceOffice&pollCount=1",
                Value::Null,
            );
            for (header, key) in [
                ("x-ms-sessionid", "SessionId"),
                ("x-ms-flowtoken", "FlowToken"),
                ("x-ms-ctx", "Ctx"),
            ] {
                poll.headers
                    .insert(header.into(), field(&challenge, key)?.into());
            }
            assert_eq!(json_reply(server.dispatch(&poll)?)?["Entropy"], 0);
        } else {
            let code = if method == "PhoneAppOTP" {
                independent_totp(1_800_000_000)?
            } else {
                delivery.code.lock().unwrap().clone()
            };
            assert_eq!(
                end(&mut server, &page, &challenge, method, &code)?["Entropy"],
                0
            );
        }
    }
    Ok(())
}

#[test]
fn legacy_tap_rejects_invalid_lengths_without_panicking_or_poisoning_logins() -> Result<()> {
    let (_directory, mut server, _clock) = backend()?;
    let expected = server.config.tap.clone();
    assert!(!expected.is_empty());
    for candidate in [
        String::new(),
        expected[..expected.len() - 1].to_string(),
        format!("{expected}x"),
        "é".repeat(expected.len()),
        "x".repeat(expected.len()),
    ] {
        assert!(!server.verify_tap(&candidate)?, "invalid TAP was accepted");
        assert!(
            server.verify_tap(&expected)?,
            "valid TAP failed after rejection"
        );
    }
    Ok(())
}

#[test]
fn malformed_restored_credential_digests_are_rejected() -> Result<()> {
    let password = Password::new("correct-password")?;
    let tap = TemporaryAccessPass::new("correct-tap", 1, u64::MAX, true)?;
    for length in [0, 1, 31, 33] {
        let mut stored = serde_json::to_value(&password)?;
        stored["digest"] = json!(vec![0u8; length]);
        let restored: Password = serde_json::from_value(stored)?;
        assert!(!restored.verify("correct-password")?);

        let mut stored = serde_json::to_value(&tap)?;
        stored["digest"] = json!(vec![0u8; length]);
        let restored: TemporaryAccessPass = serde_json::from_value(stored)?;
        let (_dir, mut server, _) = backend()?;
        server.replace_tap(Some(restored));
        assert!(!server.verify_tap("correct-tap")?);
    }
    assert!(password.verify("correct-password")?);
    Ok(())
}

#[test]
fn malformed_restored_mfa_code_hash_is_rejected() -> Result<()> {
    for length in [0, 1, 31, 33] {
        let (_dir, mut server, _) = backend()?;
        let mut settings = policy()?;
        settings.delivery_methods = vec![DeliveryMethod {
            id: "OneWaySMS".into(),
            display: "***1234".into(),
        }];
        server.set_authentication(settings)?;
        server.set_delivery_provider(Arc::new(Delivery::default()));
        let page = password_login(&mut server)?;
        let begun = begin(&mut server, &page, "OneWaySMS")?;
        let mut stored = serde_json::to_value(&server.authentication)?;
        for session in stored["pending"].as_object_mut().unwrap().values_mut() {
            session["code_hash"] = json!(vec![0u8; length]);
        }
        server.authentication = serde_json::from_value(stored)?;
        assert_eq!(
            end(&mut server, &page, &begun, "OneWaySMS", "123456")?["Success"],
            false
        );
        assert!(server.codes.is_empty());
    }
    Ok(())
}

#[test]
fn browser_cancel_requires_a_live_matching_flow_and_preserves_oauth_state() -> Result<()> {
    let (_directory, mut server, clock) = backend()?;
    let mut req = request(
        "GET",
        "/common/oauth2/v2.0/authorize?client_id=ci&response_type=code&redirect_uri=http://localhost:8765/callback&state=opaque%2Bstate",
        Value::Null,
    );
    req.headers.insert("accept".into(), "text/html".into());
    let first = config(server.dispatch(&req)?)?;
    let second = config(server.dispatch(&req)?)?;

    let cancel = |page: &Value, canary: &Value| {
        form(
            "/common/browser/cancel",
            &[
                ("hpgrequestid", page["sessionId"].as_str().unwrap()),
                ("flowToken", page["sFT"].as_str().unwrap()),
                ("ctx", page["sCtx"].as_str().unwrap()),
                ("canary", canary.as_str().unwrap()),
            ],
        )
    };
    assert_eq!(
        server.dispatch(&cancel(&first, &second["canary"]))?.status,
        400
    );
    let valid = cancel(&first, &first["canary"]);
    let reply = server.dispatch(&valid)?;
    assert_eq!(reply.status, 302);
    assert!(reply.headers.iter().any(|(k, v)| k == "Location"
        && v == "http://localhost:8765/callback?error=access_denied&state=opaque%2Bstate"));
    assert_eq!(server.dispatch(&valid)?.status, 400);
    assert_eq!(server.sessions.len(), 1);
    clock.fetch_add(301, Ordering::SeqCst);
    assert_eq!(
        server.dispatch(&cancel(&second, &second["canary"]))?.status,
        400
    );
    assert!(server.sessions.is_empty() && server.codes.is_empty());
    Ok(())
}

#[test]
fn browser_silent_sign_in_validates_callback_without_creating_a_session() -> Result<()> {
    let (_directory, mut server, _) = backend()?;
    let mut req = request(
        "GET",
        "/common/oauth2/v2.0/authorize?client_id=ci&response_type=code&redirect_uri=http://localhost:8765/callback&prompt=none&state=ci",
        Value::Null,
    );
    req.headers.insert("accept".into(), "text/html".into());
    req.headers
        .insert("sec-fetch-mode".into(), "navigate".into());
    let reply = server.dispatch(&req)?;
    assert_eq!(reply.status, 302);
    assert!(reply.headers.iter().any(|(k, v)| k == "Location"
        && v == "http://localhost:8765/callback?error=login_required&state=ci"));

    req.target = req.target.replace("/callback", "/unregistered");
    let reply = server.dispatch(&req)?;
    assert_eq!(reply.status, 400);
    assert!(!reply.headers.iter().any(|(k, _)| k == "Location"));
    assert!(String::from_utf8(reply.body)?.contains("Sign-in ended"));
    assert!(server.sessions.is_empty() && server.codes.is_empty());
    Ok(())
}
