use super::*;
use crate::test_support::{HOSTS, USER, fixture, make_pki};
use openssl::sign::Signer;

#[test]
fn configured_identity_drives_the_normal_server() -> Result<()> {
    let (directory, _) = backend();
    let mut config = fixture();
    config.user = "alice@another.example".into();
    config.domain = "another.example".into();
    let mut server = EntraServer::new(directory.path(), config)?;
    for (username, expected) in [("alice@another.example", 0), ("tux@example.test", 1)] {
        let reply = server.dispatch(&request(
            "POST",
            "/common/GetCredentialType",
            json!({"username":username}),
        ))?;
        let value: Value = serde_json::from_slice(&reply.body)?;
        assert_eq!(value["IfExistsResult"], expected);
    }
    Ok(())
}

#[test]
fn graph_lookup_does_not_substitute_the_configured_user_for_an_unknown_identity() -> Result<()> {
    let (_directory, mut server) = backend();
    let token = server.token(&Selection {
        client: "client".into(),
        resource: GRAPH.into(),
        ..Default::default()
    })?;
    for (target, expected) in [
        ("/v1.0/users/tux%40example.test", 200),
        ("/v1.0/users/other%40example.test", 404),
    ] {
        let mut req = request("GET", target, Value::Null);
        req.headers.insert(
            "authorization".into(),
            format!("Bearer {}", field(&token, "access_token")?),
        );
        let reply = server.dispatch(&req)?;
        assert_eq!(reply.status, expected);
    }
    Ok(())
}

#[test]
fn normal_server_does_not_expose_test_controls() {
    let (_directory, mut server) = backend();
    for (method, path) in [
        ("POST", "/__control"),
        ("GET", "/__events"),
        ("POST", "/__cookie"),
    ] {
        let reply = server.dispatch(&request(method, path, json!({}))).unwrap();
        assert_eq!(reply.status, 404);
        assert!(
            server
                .events
                .iter()
                .all(|e| e["event"] == "unexpected_request")
        );
        assert!(server.sessions.is_empty() && server.codes.is_empty());
        assert!(server.access.is_empty() && server.refresh.is_empty());
        assert!(server.nonces.is_empty() && server.prts.is_empty());
        assert!(server.device.is_none() && server.hello.is_none());
    }
}

#[test]
fn token_audience_follows_the_requested_scope_and_rejects_mixed_resources() -> Result<()> {
    let mut selection = Selection {
        scope: "openid profile 01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9/.default".into(),
        resource: GRAPH.into(),
        ..Default::default()
    };
    assert_eq!(
        selection.audience()?,
        "01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9"
    );
    selection.scope = "https://graph.microsoft.com/.default api://other/read".into();
    assert!(selection.audience().is_err());
    Ok(())
}

fn request(method: &str, target: &str, body: Value) -> Request {
    Request {
        method: method.into(),
        target: target.into(),
        body: serde_json::to_vec(&body).unwrap(),
        headers: HashMap::from([
            ("host".into(), HOSTS[0].into()),
            ("content-type".into(), "application/json".into()),
        ]),
    }
}
fn backend() -> (tempfile::TempDir, EntraServer) {
    let dir = tempfile::tempdir().unwrap();
    make_pki(dir.path()).unwrap();
    let state = EntraServer::new(dir.path(), fixture()).unwrap();
    (dir, state)
}
fn session_proof(secret: &[u8], payload: Value) -> Result<String> {
    // The fixture verifies the same MS-OAPXBC derived-key signature used
    // by clients. Build a JWS with an explicit context for mutation tests.
    let context = [7; 24];
    let key = derive(secret, &context)?;
    let input = format!(
        "{}.{}",
        url64(&serde_json::to_vec(
            &json!({"alg":"HS256","ctx":b64(&context)})
        )?),
        url64(&serde_json::to_vec(&payload)?)
    );
    let hmac = PKey::hmac(&key)?;
    let mut signer = Signer::new(MessageDigest::sha256(), &hmac)?;
    Ok(format!(
        "{input}.{}",
        url64(&signer.sign_oneshot_to_vec(input.as_bytes())?)
    ))
}
#[test]
fn unsupported_routes_and_password_authentication_fail() {
    let (_dir, mut backend) = backend();
    assert_eq!(
        backend
            .dispatch(&request("GET", "/unsupported", Value::Null))
            .unwrap()
            .status,
        404
    );
    assert!(
        backend
            .token_request(&HashMap::from([("grant_type".into(), "password".into())]))
            .is_err()
    );
    assert_eq!(
        backend
            .dispatch(&request("POST", "/EnrollmentServer/device/", json!({})))
            .unwrap()
            .status,
        401
    );
}
#[test]
fn session_proofs_cannot_substitute_for_registered_device_or_hello_signatures() -> Result<()> {
    let (_dir, mut backend) = backend();
    let secret = random::<32>()?.to_vec();
    backend.prts.insert(
        "ci-prt".into(),
        Prt {
            amr: vec!["ngcmfa".into()],
            secret: secret.clone(),
            expires: now()? + 300,
        },
    );
    let proof = session_proof(&secret, json!({"refresh_token":"ci-prt","iat":now()?}))?;
    assert!(backend.proof(&proof, Proof::Session).is_ok());
    let private = certificate_key()?;
    let public = PKey::public_key_from_der(&private.public_key_to_der()?)?;
    assert!(backend.proof(&proof, Proof::Rsa(&public)).is_err());
    let mut parts: Vec<String> = proof.split('.').map(str::to_string).collect();
    parts[2] = url64(&[0; 32]);
    assert!(backend.proof(&parts.join("."), Proof::Session).is_err());
    Ok(())
}
#[test]
fn cookie_signature_verification_never_trusts_unverified_claims() -> Result<()> {
    let (_dir, mut backend) = backend();
    let secret = random::<32>()?.to_vec();
    backend.prts.insert(
        "ci-prt".into(),
        Prt {
            amr: vec!["mfa".into()],
            secret: secret.clone(),
            expires: now()? + 300,
        },
    );
    let proof = session_proof(
        &secret,
        json!({"refresh_token":"ci-prt","request_nonce":"bound-nonce"}),
    )?;
    assert_eq!(
        backend.proof(&proof, Proof::Session)?["request_nonce"],
        "bound-nonce"
    );
    let bad = session_proof(
        &random::<32>()?,
        json!({"refresh_token":"ci-prt","request_nonce":"bound-nonce"}),
    )?;
    assert!(backend.proof(&bad, Proof::Session).is_err());
    Ok(())
}

#[test]
fn nonce_and_authorization_code_are_single_use() -> Result<()> {
    let (_dir, mut backend) = backend();
    backend.nonces.insert("ci-nonce".into(), now()? + 300);
    backend.nonce("ci-nonce")?;
    assert!(backend.nonce("ci-nonce").is_err());
    let redirect = backend.code(Selection {
        redirect: "https://example.test/callback".into(),
        client: "ci".into(),
        resource: GRAPH.into(),
        ..Default::default()
    })?;
    let code = Url::parse(&redirect)?
        .query_pairs()
        .find(|(k, _)| k == "code")
        .context("missing code")?
        .1
        .into_owned();
    let form = HashMap::from([
        ("grant_type".into(), "authorization_code".into()),
        ("client_id".into(), "ci".into()),
        (
            "redirect_uri".into(),
            "https://example.test/callback".into(),
        ),
        ("code".into(), code),
    ]);
    backend.token_request(&form)?;
    assert!(backend.token_request(&form).is_err());
    Ok(())
}
fn form_request(target: &str, fields: &[(&str, &str)]) -> Request {
    Request {
        method: "POST".into(),
        target: target.into(),
        headers: HashMap::from([
            ("host".into(), HOSTS[0].into()),
            (
                "content-type".into(),
                "application/x-www-form-urlencoded".into(),
            ),
        ]),
        body: form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields.iter().copied())
            .finish()
            .into_bytes(),
    }
}
#[test]
fn pkce_state_and_oidc_nonce_survive_code_redemption() -> Result<()> {
    let (_dir, mut server) = backend();
    let verifier = "independent-code-verifier-for-the-client-with-entropy";
    for supplied in [None, Some("wrong"), Some(verifier)] {
        let redirect = server.code(Selection {
            client: "ci".into(),
            resource: GRAPH.into(),
            redirect: "https://example.test/callback".into(),
            state: Some("escaped+state/value".into()),
            nonce: Some("oidc-nonce".into()),
            challenge: Some(url64(&openssl::sha::sha256(verifier.as_bytes()))),
            challenge_method: Some("S256".into()),
            ..Default::default()
        })?;
        let url = Url::parse(&redirect)?;
        let query: HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(
            query.get("state").map(String::as_str),
            Some("escaped+state/value")
        );
        let mut fields = vec![
            ("grant_type", "authorization_code"),
            ("client_id", "ci"),
            ("redirect_uri", "https://example.test/callback"),
            ("code", query["code"].as_str()),
        ];
        if let Some(value) = supplied {
            fields.push(("code_verifier", value));
        }
        let reply = server.dispatch(&form_request("/common/oauth2/v2.0/token", &fields))?;
        if supplied == Some(verifier) {
            assert_eq!(reply.status, 200);
            let response: Value = serde_json::from_slice(&reply.body)?;
            let (_, identity) = inspect_jwt(field(&response, "id_token")?)?;
            assert_eq!(identity["nonce"], "oidc-nonce");
            assert_eq!(
                server
                    .dispatch(&form_request("/common/oauth2/v2.0/token", &fields))?
                    .status,
                400
            );
        } else {
            assert_eq!(reply.status, 400);
        }
    }
    Ok(())
}
#[test]
fn expiry_uses_injected_time_for_codes_challenges_tokens_and_prts() -> Result<()> {
    use std::sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    };
    let (dir, _) = backend();
    let time = Arc::new(AtomicU64::new(now()?));
    let clock = time.clone();
    let mut server = EntraServer::with_clock(dir.path(), fixture(), move || {
        Ok(clock.load(Ordering::SeqCst))
    })?;
    let selection = Selection {
        client: "ci".into(),
        resource: GRAPH.into(),
        redirect: "https://example.test/callback".into(),
        ..Default::default()
    };
    server.code(selection.clone())?;
    let authorize = request(
        "GET",
        "/common/oauth2/authorize?client_id=ci&redirect_uri=https://example.test/callback",
        Value::Null,
    );
    assert_eq!(server.dispatch(&authorize)?.status, 200);
    assert_eq!(server.sessions.len(), 1);
    server
        .nonces
        .insert("challenge".into(), server.time()? + 300);
    let tokens = server.token(&selection)?;
    server.prts.insert(
        "prt".into(),
        Prt {
            amr: vec!["ngcmfa".into()],
            secret: vec![1; 32],
            expires: server.time()? + 86400,
        },
    );
    time.fetch_add(300, Ordering::SeqCst);
    server.expire()?;
    assert!(server.codes.is_empty());
    assert!(server.sessions.is_empty());
    assert!(server.nonces.is_empty());
    assert_eq!(server.access.len(), 1);
    time.fetch_add(3300, Ordering::SeqCst);
    let mut req = request("GET", "/v1.0/me", Value::Null);
    req.headers.insert(
        "authorization".into(),
        format!("Bearer {}", field(&tokens, "access_token")?),
    );
    assert_eq!(server.dispatch(&req)?.status, 401);
    time.fetch_add(86400, Ordering::SeqCst);
    server.expire()?;
    assert!(server.access.is_empty() && server.refresh.is_empty() && server.prts.is_empty());
    Ok(())
}
#[test]
fn bearer_is_bound_to_the_service_and_graph_membership_is_paginated() -> Result<()> {
    let (_dir, mut server) = backend();
    for (resource, expected) in [(GRAPH, 200), ("01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9", 401)] {
        let token = server.token(&Selection {
            client: "ci".into(),
            resource: resource.into(),
            ..Default::default()
        })?;
        let mut req = request("GET", "/v1.0/me/memberOf", Value::Null);
        req.headers.insert(
            "authorization".into(),
            format!("Bearer {}", field(&token, "access_token")?),
        );
        let reply = server.dispatch(&req)?;
        assert_eq!(reply.status, expected);
        if expected == 200 {
            let first: Value = serde_json::from_slice(&reply.body)?;
            assert_ne!(first["value"][0]["id"], server.config.group);
            let next = Url::parse(field(&first, "@odata.nextLink")?)?;
            req.target = format!("{}?{}", next.path(), next.query().unwrap());
            let second: Value = serde_json::from_slice(&server.dispatch(&req)?.body)?;
            assert_eq!(second["value"][0]["id"], server.config.group);
            assert!(second.get("@odata.nextLink").is_none());
        }
    }
    Ok(())
}
#[test]
fn refresh_is_client_bound_but_reuse_does_not_revoke_it() -> Result<()> {
    let (_dir, mut server) = backend();
    let token = server.token(&Selection {
        client: "ci".into(),
        resource: GRAPH.into(),
        ..Default::default()
    })?;
    let refresh = field(&token, "refresh_token")?;
    for (client, expected) in [("other", 400), ("ci", 200), ("ci", 200)] {
        let reply = server.dispatch(&form_request(
            "/common/oauth2/token",
            &[
                ("grant_type", "refresh_token"),
                ("client_id", client),
                ("refresh_token", refresh),
            ],
        ))?;
        assert_eq!(reply.status, expected);
    }
    Ok(())
}
#[test]
fn unregistered_hello_cannot_be_replaced_with_a_prt_session_proof() -> Result<()> {
    let (_dir, mut server) = backend();
    let secret = vec![1; 32];
    server.prts.insert(
        "prt".into(),
        Prt {
            amr: vec!["ngcmfa".into()],
            secret: secret.clone(),
            expires: now()? + 300,
        },
    );
    server.nonces.insert("outer".into(), now()? + 300);
    let assertion = session_proof(
        &secret,
        json!({"refresh_token":"prt","iss":USER,"aud":"common","exp":now()?+300,"request_nonce":"inner"}),
    )?;
    let proof = session_proof(
        &secret,
        json!({"refresh_token":"prt","request_nonce":"outer","assertion":assertion}),
    )?;
    let reply = server.dispatch(&form_request(
        "/common/oauth2/token",
        &[
            ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
            ("prt_protocol_version", "3.0"),
            ("request", &proof),
        ],
    ))?;
    assert_eq!(reply.status, 400);
    assert!(
        !server
            .events
            .iter()
            .any(|e| e["event"] == "hello_authenticated")
    );
    Ok(())
}
#[test]
fn generated_chain_passes_strict_x509_validation() -> Result<()> {
    use openssl::{
        stack::Stack,
        x509::{X509StoreContext, store::X509StoreBuilder, verify::X509VerifyFlags},
    };
    let (dir, _) = backend();
    let mut trust = X509StoreBuilder::new()?;
    trust.add_cert(X509::from_pem(&fs::read(dir.path().join("ca.pem"))?)?)?;
    trust.set_flags(X509VerifyFlags::X509_STRICT)?;
    let leaf = X509::from_pem(&fs::read(dir.path().join("server.pem"))?)?;
    let mut context = X509StoreContext::new()?;
    let chain = Stack::<X509>::new()?;
    assert!(context.init(&trust.build(), &leaf, &chain, |ctx| ctx.verify_cert())?);
    Ok(())
}
#[test]
fn prt_v3_preserves_the_signed_resource_for_key_provisioning() -> Result<()> {
    use openssl::symm::{Cipher, decrypt_aead};
    let (_dir, mut server) = backend();
    let secret = vec![1; 32];
    server.prts.insert(
        "prt".into(),
        Prt {
            amr: vec!["ngcmfa".into()],
            secret: secret.clone(),
            expires: now()? + 300,
        },
    );
    server.nonces.insert("nonce".into(), now()? + 300);
    let proof = session_proof(
        &secret,
        json!({
            "refresh_token":"prt", "request_nonce":"nonce",
            "iss":"29d9ed98-a469-4536-ade2-f981bc1d605e",
            "aud":format!("https://{}/{}/oauth2/v2.0/token", HOSTS[0], server.config.tenant),
            "grant_type":"refresh_token", "nbf":now()?, "exp":now()?+300,
            "client_id":"ci", "scope":"openid",
            "resource":"urn:ms-drs:enterpriseregistration.windows.net"
        }),
    )?;
    let reply = server.dispatch(&form_request(
        "/common/oauth2/v2.0/token",
        &[
            ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
            ("prt_protocol_version", "3.0"),
            ("request", &proof),
        ],
    ))?;
    assert_eq!(reply.status, 200);
    let compact = String::from_utf8(reply.body)?;
    let parts: Vec<_> = compact.split('.').collect();
    let header: Value = serde_json::from_slice(&unurl64(parts[0])?)?;
    let key = derive(&secret, &unb64(field(&header, "ctx")?)?)?;
    let plaintext = decrypt_aead(
        Cipher::aes_256_gcm(),
        &key,
        Some(&unurl64(parts[2])?),
        parts[0].as_bytes(),
        &unurl64(parts[3])?,
        &unurl64(parts[4])?,
    )?;
    let token: Value = serde_json::from_slice(&plaintext)?;
    let (_, claims) = inspect_jwt(field(&token, "access_token")?)?;
    assert_eq!(claims["aud"], DRS_AUDIENCES[1]);
    Ok(())
}
#[test]
fn authorize_enforces_registered_clients_redirects_and_consent() -> Result<()> {
    let (_dir, mut server) = backend();
    for query in [
        "client_id=unknown&redirect_uri=https://example.test/callback",
        "client_id=ci&redirect_uri=https://attacker.invalid/callback",
        "client_id=ci&redirect_uri=https://example.test/callback&scope=Directory.ReadWrite.All",
        "client_id=ci&redirect_uri=https://example.test/callback&resource=https://unconsented.invalid",
        "client_id=ci&redirect_uri=https://example.test/callback&code_challenge=abc&code_challenge_method=plain",
        "client_id=ci&redirect_uri=https://example.test/callback&code_challenge=abc&code_challenge_method=S256",
        "client_id=ci&redirect_uri=https://example.test/callback&code_challenge_method=S256",
    ] {
        let reply = server.dispatch(&request(
            "GET",
            &format!("/common/oauth2/v2.0/authorize?{query}"),
            Value::Null,
        ))?;
        assert!(reply.status >= 400);
        assert!(!reply.headers.iter().any(|(name, _)| name == "Location"));
        assert!(server.sessions.is_empty());
    }
    Ok(())
}
#[test]
fn tap_flow_preserves_pkce_state_and_nonce_on_the_wire() -> Result<()> {
    let (_dir, mut server) = backend();
    let verifier = "a-valid-code-verifier-with-more-than-forty-three-characters";
    let query = form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("client_id", "ci"),
            ("redirect_uri", "https://example.test/callback"),
            ("state", "state+/value"),
            ("nonce", "id-token-nonce"),
            (
                "code_challenge",
                &url64(&openssl::sha::sha256(verifier.as_bytes())),
            ),
            ("code_challenge_method", "S256"),
        ])
        .finish();
    let authorize = server.dispatch(&request(
        "GET",
        &format!("/common/oauth2/v2.0/authorize?{query}"),
        Value::Null,
    ))?;
    assert_eq!(authorize.status, 200);
    let html = String::from_utf8(authorize.body)?;
    let bootstrap: Value = serde_json::from_str(
        html.split_once("$Config=")
            .unwrap()
            .1
            .split_once(";\n")
            .unwrap()
            .0,
    )?;
    let login = server.dispatch(&form_request(
        "/common/login",
        &[
            ("hpgrequestid", field(&bootstrap, "sessionId")?),
            ("flowToken", field(&bootstrap, "sFT")?),
            ("ctx", field(&bootstrap, "sCtx")?),
            ("canary", field(&bootstrap, "canary")?),
            ("login", USER),
            ("loginfmt", USER),
            ("accesspass", crate::test_support::TAP),
        ],
    ))?;
    assert_eq!(login.status, 302);
    let redirect = Url::parse(
        &login
            .headers
            .iter()
            .find(|(k, _)| k == "Location")
            .unwrap()
            .1,
    )?;
    let params: HashMap<_, _> = redirect.query_pairs().into_owned().collect();
    assert_eq!(params["state"], "state+/value");
    let response = server.dispatch(&form_request(
        "/common/oauth2/v2.0/token",
        &[
            ("grant_type", "authorization_code"),
            ("client_id", "ci"),
            ("code", &params["code"]),
            ("redirect_uri", "https://example.test/callback"),
            ("code_verifier", verifier),
        ],
    ))?;
    assert_eq!(response.status, 200);
    let tokens: Value = serde_json::from_slice(&response.body)?;
    let (_, identity) = inspect_jwt(field(&tokens, "id_token")?)?;
    assert_eq!(identity["nonce"], "id-token-nonce");
    Ok(())
}
#[test]
fn refresh_permissions_follow_consent_and_graph_checks_scopes() -> Result<()> {
    let (_dir, mut server) = backend();
    server.config.clients[0]
        .permissions
        .insert(GRAPH.into(), vec!["User.Read".into()]);
    let token = server.token(&Selection {
        client: "ci".into(),
        resource: GRAPH.into(),
        ..Default::default()
    })?;
    let refresh = field(&token, "refresh_token")?;
    let mut req = request("GET", "/v1.0/me/memberOf", Value::Null);
    req.headers.insert(
        "authorization".into(),
        format!("Bearer {}", field(&token, "access_token")?),
    );
    assert_eq!(server.dispatch(&req)?.status, 403);
    for (scope, expected) in [
        ("User.Read", 200),
        ("Directory.ReadWrite.All", 400),
        ("01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9/.default", 200),
    ] {
        let reply = server.dispatch(&form_request(
            "/common/oauth2/v2.0/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh),
                ("client_id", "ci"),
                ("scope", scope),
            ],
        ))?;
        assert_eq!(reply.status, expected);
    }
    Ok(())
}
#[test]
fn enrollment_refresh_requires_the_original_client_and_drs_grant() -> Result<()> {
    let (_dir, mut server) = backend();
    let private = certificate_key()?;
    let public = PKey::public_key_from_der(&private.public_key_to_der()?)?;
    server.device = Some(public.clone());
    server.transport = Some(public);
    for (resource, client, allowed, expected) in [
        (GRAPH, "ci", true, 400),
        (DRS_AUDIENCES[0], "client", true, 400),
        (DRS_AUDIENCES[0], "ci", false, 400),
        (DRS_AUDIENCES[0], "ci", true, 200),
    ] {
        server.config.clients[0].allow_prt = allowed;
        let token = server.token(&Selection {
            client: "ci".into(),
            resource: resource.into(),
            ..Default::default()
        })?;
        server.nonces.insert("enroll".into(), now()? + 300);
        let input = format!(
            "{}.{}",
            url64(br#"{"alg":"RS256"}"#),
            url64(&serde_json::to_vec(
                &json!({"client_id":client,"request_nonce":"enroll","refresh_token":field(&token,"refresh_token")?})
            )?),
        );
        let mut signer = Signer::new(MessageDigest::sha256(), &private)?;
        let proof = format!(
            "{input}.{}",
            url64(&signer.sign_oneshot_to_vec(input.as_bytes())?)
        );
        let reply = server.dispatch(&form_request(
            "/common/oauth2/token",
            &[
                ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                ("request", &proof),
            ],
        ))?;
        assert_eq!(reply.status, expected);
    }
    Ok(())
}
#[test]
fn stalled_and_disconnected_body_does_not_block_other_clients() -> Result<()> {
    use std::{io::Write, net::TcpStream, sync::Arc, time::Duration};
    let (_dir, backend) = backend();
    let server = Arc::new(Server::http(("127.0.0.1", 0)).unwrap());
    let address = server.server_addr().to_ip().unwrap();
    let worker_server = server.clone();
    let worker = std::thread::spawn(move || serve_requests(worker_server, backend));
    let result = (|| -> Result<()> {
        let mut stalled = TcpStream::connect(address)?;
        stalled.write_all(b"POST /common/login HTTP/1.1\r\nHost: login.microsoftonline.com\r\nContent-Length: 1048576\r\n\r\nx")?;
        let mut healthy = TcpStream::connect(address)?;
        healthy.set_read_timeout(Some(Duration::from_secs(5)))?;
        healthy.write_all(
            b"GET / HTTP/1.1\r\nHost: login.microsoftonline.com\r\nConnection: close\r\n\r\n",
        )?;
        let mut response = String::new();
        healthy.read_to_string(&mut response)?;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        drop(stalled);
        Ok(())
    })();
    for _ in 0..4 {
        server.unblock();
    }
    worker.join().unwrap();
    result
}
#[test]
fn protocol_events_are_bounded_and_never_write_fixture_files() -> Result<()> {
    let (dir, mut server) = backend();
    fs::create_dir(dir.path().join("events.json"))?;
    server.events = (0..4096).map(|_| json!({"event":"previous"})).collect();
    server.event("current")?;
    assert_eq!(server.events.len(), 4096);
    assert_eq!(server.events.last().unwrap()["event"], "current");
    Ok(())
}
#[test]
fn normal_build_has_no_observation_file() -> Result<()> {
    let (dir, mut server) = backend();
    server.event("current")?;
    assert!(!dir.path().join("events.json").exists());
    Ok(())
}
fn oauth_error(reply: &Reply) -> String {
    serde_json::from_slice::<Value>(&reply.body).unwrap()["error"]
        .as_str()
        .unwrap()
        .to_string()
}
#[test]
fn protocol_failures_keep_their_status_when_messages_change_shape() -> Result<()> {
    let (_dir, mut server) = backend();
    let cases = [
        ("GET", "/unsupported", 404, "invalid_grant"),
        (
            "GET",
            "/common/oauth2/v2.0/authorize?redirect_uri=https://example.test/callback",
            400,
            "invalid_request",
        ),
        (
            "GET",
            "/common/oauth2/v2.0/authorize?client_id=unknown&redirect_uri=https://example.test/callback",
            400,
            "invalid_client",
        ),
        (
            "GET",
            "/common/oauth2/v2.0/authorize?client_id=ci&redirect_uri=https://example.test/callback&scope=Directory.ReadWrite.All",
            400,
            "invalid_scope",
        ),
    ];
    for (method, target, status, error) in cases {
        let reply = server.dispatch(&request(method, target, Value::Null))?;
        assert_eq!(reply.status, status, "{target}");
        assert_eq!(oauth_error(&reply), error, "{target}");
    }
    let password = server.dispatch(&form_request(
        "/common/oauth2/token",
        &[("grant_type", "unknown_grant")],
    ))?;
    assert_eq!(password.status, 400);
    assert_eq!(oauth_error(&password), "unsupported_grant_type");
    let missing = server.dispatch(&request("POST", "/EnrollmentServer/device/", Value::Null))?;
    assert_eq!(missing.status, 401);
    assert_eq!(oauth_error(&missing), "invalid_request");
    assert!(
        missing
            .headers
            .iter()
            .any(|(name, value)| name == "WWW-Authenticate" && value == "Bearer")
    );
    let token = server.token(&Selection {
        client: "ci".into(),
        resource: GRAPH.into(),
        ..Default::default()
    })?;
    let mut bad_graph = request("GET", "/v1.0/applications", Value::Null);
    assert_eq!(server.dispatch(&bad_graph)?.status, 401);
    bad_graph.headers.insert(
        "authorization".into(),
        format!("Bearer {}", field(&token, "access_token")?),
    );
    let unknown = server.dispatch(&bad_graph)?;
    assert_eq!(unknown.status, 404);
    let graph_body: Value = serde_json::from_slice(&unknown.body)?;
    assert_eq!(graph_body["error"]["code"], "BadRequest");
    Ok(())
}
#[test]
fn refresh_resource_override_follows_consent_instead_of_the_old_scope() -> Result<()> {
    let (_dir, mut server) = backend();
    let token = server.token(&Selection {
        client: "ci".into(),
        resource: GRAPH.into(),
        scope: "openid https://graph.microsoft.com/User.Read".into(),
        ..Default::default()
    })?;
    assert_eq!(token["scope"], "openid User.Read");
    let refresh = field(&token, "refresh_token")?;
    let switched = server.dispatch(&form_request(
        "/common/oauth2/token",
        &[
            ("grant_type", "refresh_token"),
            ("client_id", "ci"),
            ("refresh_token", refresh),
            ("resource", "01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9"),
        ],
    ))?;
    assert_eq!(switched.status, 200);
    let switched: Value = serde_json::from_slice(&switched.body)?;
    let (_, claims) = inspect_jwt(field(&switched, "access_token")?)?;
    assert_eq!(claims["aud"], DRS_AUDIENCES[0]);
    assert_eq!(claims["scp"], "user_impersonation");
    assert_eq!(switched["scope"], "user_impersonation");
    let conflict = server.dispatch(&form_request(
        "/common/oauth2/token",
        &[
            ("grant_type", "refresh_token"),
            ("client_id", "ci"),
            ("refresh_token", refresh),
            ("resource", "01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9"),
            ("scope", "https://graph.microsoft.com/User.Read"),
        ],
    ))?;
    assert_eq!(conflict.status, 400);
    assert_eq!(oauth_error(&conflict), "invalid_grant");
    let kept = server.dispatch(&form_request(
        "/common/oauth2/token",
        &[
            ("grant_type", "refresh_token"),
            ("client_id", "ci"),
            ("refresh_token", refresh),
        ],
    ))?;
    assert_eq!(kept.status, 200);
    let kept: Value = serde_json::from_slice(&kept.body)?;
    let (_, claims) = inspect_jwt(field(&kept, "access_token")?)?;
    assert_eq!(claims["aud"], GRAPH);
    assert_eq!(claims["scp"], "User.Read");
    Ok(())
}
#[test]
fn anonymous_sessions_and_challenges_are_capped() -> Result<()> {
    let (_dir, mut server) = backend();
    let expires = now()? + 300;
    for index in 0..MAX_PENDING_ANONYMOUS {
        server.sessions.insert(
            format!("session-{index}"),
            LoginSession {
                browser: false,
                flow: "flow".into(),
                context: "context".into(),
                canary: "canary".into(),
                selection: Selection::default(),
                expires,
            },
        );
        server.nonces.insert(format!("nonce-{index}"), expires);
    }
    let authorize = server.dispatch(&request(
        "GET",
        "/common/oauth2/authorize?client_id=ci&redirect_uri=https://example.test/callback",
        Value::Null,
    ))?;
    assert_eq!(authorize.status, 400);
    assert_eq!(oauth_error(&authorize), "invalid_grant");
    assert_eq!(server.sessions.len(), MAX_PENDING_ANONYMOUS);
    let challenge = server.dispatch(&form_request(
        "/common/oauth2/token",
        &[("grant_type", "srv_challenge")],
    ))?;
    assert_eq!(challenge.status, 400);
    assert_eq!(server.nonces.len(), MAX_PENDING_ANONYMOUS);
    Ok(())
}
