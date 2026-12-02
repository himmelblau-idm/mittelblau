//! External-consumer tests for storage and current-directory ownership.
#[path = "support/mod.rs"]
mod support;
use anyhow::{Result, bail};
use mittelblau::{
    crypto::{certificate_key, verify_rsa},
    server::{
        EntraServer, Request, ServerConfig,
        authentication::AuthenticationPolicy,
        directory::{CredentialProvider, DirectoryProfile},
        storage::SnapshotStore,
    },
};
use openssl::{
    pkey::{PKey, Public},
    x509::X509,
};
use serde_json::Value;
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

#[derive(Clone, Default)]
struct Store {
    bytes: Arc<Mutex<Option<Vec<u8>>>>,
    fail: Arc<AtomicBool>,
}
impl SnapshotStore for Store {
    fn load(&self) -> Result<Option<Vec<u8>>> {
        if self.fail.load(Ordering::SeqCst) {
            bail!("read unavailable");
        }
        Ok(self.bytes.lock().unwrap().clone())
    }
    fn store(&self, bytes: &[u8]) -> Result<()> {
        if self.fail.load(Ordering::SeqCst) {
            bail!("write unavailable");
        }
        *self.bytes.lock().unwrap() = Some(bytes.to_vec());
        Ok(())
    }
}
struct Directory;
impl CredentialProvider for Directory {
    fn verify_password(&self, _: &str, password: &str) -> Result<bool> {
        Ok(password == "disposable-directory-password")
    }
}
fn config() -> ServerConfig {
    let mut config = support::fixture();
    config.tap.clear();
    config.hosts = vec!["localhost:8443".into(); 4];
    config
}
fn server(config: ServerConfig) -> Result<EntraServer> {
    let directory = tempfile::tempdir()?;
    support::make_pki(directory.path())?;
    let ca = X509::from_pem(&std::fs::read(directory.path().join("ca.pem"))?)?;
    let key = PKey::private_key_from_pem(&std::fs::read(directory.path().join("ca.key"))?)?;
    let mut server = EntraServer::from_authority(config, ca, key)?;
    server.set_authentication(AuthenticationPolicy {
        legacy_tap: false,
        ..Default::default()
    })?;
    server.set_credential_provider(Arc::new(Directory));
    Ok(server)
}
fn password(user: &str, password: &str) -> Request {
    Request {
        method: "POST".into(),
        target: "/common/oauth2/v2.0/token".into(),
        headers: HashMap::from([("host".into(), "localhost:8443".into())]),
        body: url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("grant_type", "password"),
                ("username", user),
                ("password", password),
                ("client_id", "ci"),
                ("scope", "https://graph.microsoft.com/User.Read"),
            ])
            .finish()
            .into_bytes(),
    }
}
#[test]
fn directory_rename_preserves_key_counters_and_immutable_binding() -> Result<()> {
    let store = Store::default();
    let key = certificate_key()?;
    let public = PKey::<Public>::public_key_from_der(&key.public_key_to_der()?)?;
    let mut first = server(config())?;
    first.set_signing_key(key)?;
    first.enable_directory_snapshot_store(Box::new(store.clone()), [37; 32])?;
    let reply = first.dispatch(&password(support::USER, "disposable-directory-password"))?;
    assert_eq!(reply.status, 200);
    let tokens: Value = serde_json::from_slice(&reply.body)?;
    assert_eq!(
        verify_rsa(tokens["access_token"].as_str().unwrap(), &public)?["oid"],
        support::OID
    );
    for _ in 0..5 {
        assert_eq!(
            first.dispatch(&password(support::USER, "wrong"))?.status,
            400
        );
    }
    drop(first);
    let mut renamed = config();
    renamed.user = "renamed@example.test".into();
    let mut second = server(renamed.clone())?;
    second.enable_directory_snapshot_store(Box::new(store.clone()), [37; 32])?;
    assert_eq!(
        second
            .dispatch(&password(&renamed.user, "disposable-directory-password"))?
            .status,
        400
    );
    let mut other = renamed;
    other.oid = "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee".into();
    assert!(
        server(other)?
            .enable_directory_snapshot_store(Box::new(store.clone()), [37; 32])
            .is_err()
    );
    assert!(
        server(config())?
            .enable_directory_snapshot_store(Box::new(store), [38; 32])
            .is_err()
    );
    Ok(())
}
#[test]
fn profile_change_revokes_grants_and_storage_errors_latch() -> Result<()> {
    let store = Store::default();
    let mut server = server(config())?;
    server.enable_directory_snapshot_store(Box::new(store.clone()), [42; 32])?;
    let tokens: Value = serde_json::from_slice(
        &server
            .dispatch(&password(support::USER, "disposable-directory-password"))?
            .body,
    )?;
    let bearer = Request {
        method: "GET".into(),
        target: "/v1.0/me".into(),
        headers: HashMap::from([
            ("host".into(), "localhost:8443".into()),
            (
                "authorization".into(),
                format!("Bearer {}", tokens["access_token"].as_str().unwrap()),
            ),
        ]),
        body: vec![],
    };
    assert_eq!(server.dispatch(&bearer)?.status, 200);
    server.update_directory_profile(DirectoryProfile {
        user: "new@example.test".into(),
        display_name: "Current directory".into(),
        group: support::GROUP.into(),
        group_name: "Users".into(),
        extra_groups: vec![],
    })?;
    assert_eq!(server.dispatch(&bearer)?.status, 401);
    store.fail.store(true, Ordering::SeqCst);
    assert!(
        server
            .dispatch(&password(
                "new@example.test",
                "disposable-directory-password"
            ))
            .is_err()
    );
    store.fail.store(false, Ordering::SeqCst);
    assert!(
        server
            .dispatch(&password(
                "new@example.test",
                "disposable-directory-password"
            ))
            .is_err()
    );
    Ok(())
}
#[test]
fn authorities_include_ports_and_reject_unconfigured_hosts() -> Result<()> {
    let mut server = server(config())?;
    let mut request = password(support::USER, "disposable-directory-password");
    assert_eq!(server.dispatch(&request)?.status, 200);
    for host in [
        "localhost:9443",
        "evil.test:8443",
        "localhost:8443@evil.test",
        "localhost:8443/path",
    ] {
        request.headers.insert("host".into(), host.into());
        assert_ne!(server.dispatch(&request)?.status, 200);
    }
    Ok(())
}

#[test]
fn directory_restore_never_treats_a_storage_error_as_an_empty_database() -> Result<()> {
    let store = Store::default();
    let mut first = server(config())?;
    first.enable_directory_snapshot_store(Box::new(store.clone()), [19; 32])?;
    let before = store.bytes.lock().unwrap().clone();
    store.fail.store(true, Ordering::SeqCst);
    assert!(
        server(config())?
            .enable_directory_snapshot_store(Box::new(store.clone()), [19; 32])
            .is_err()
    );
    assert_eq!(*store.bytes.lock().unwrap(), before);
    store.fail.store(false, Ordering::SeqCst);
    let bytes = store.bytes.lock().unwrap().as_mut().unwrap().clone();
    let mut corrupt = bytes;
    corrupt[28] ^= 1;
    *store.bytes.lock().unwrap() = Some(corrupt);
    assert!(
        server(config())?
            .enable_directory_snapshot_store(Box::new(store), [19; 32])
            .is_err()
    );
    Ok(())
}
