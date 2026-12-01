//! This is an external crate consumer: no cfg(test) library internals or
//! test-support feature are available to its directory-provider implementation.
#[path = "support/mod.rs"]
mod support;
use anyhow::Result;
use mittelblau::server::{
    EntraServer, Request,
    authentication::{AuthenticationPolicy, Password},
    directory::CredentialProvider,
};
use openssl::{pkey::PKey, x509::X509};
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
struct Directory {
    verifier: Password,
    calls: AtomicUsize,
}
impl CredentialProvider for Directory {
    fn verify_password(&self, principal: &str, password: &str) -> Result<bool> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(principal == support::USER && self.verifier.verify(password)?)
    }
}
#[test]
fn external_directory_consumer_owns_credentials_keys_and_transport() -> Result<()> {
    let directory = tempfile::tempdir()?;
    support::make_pki(directory.path())?;
    let ca = X509::from_pem(&std::fs::read(directory.path().join("ca.pem"))?)?;
    let key = PKey::private_key_from_pem(&std::fs::read(directory.path().join("ca.key"))?)?;
    let mut config = support::fixture();
    config.tap.clear();
    let mut core = EntraServer::from_authority(config, ca, key)?;
    core.set_authentication(AuthenticationPolicy {
        legacy_tap: false,
        ..Default::default()
    })?;
    let provider = Arc::new(Directory {
        verifier: Password::new("directory-only-test-password")?,
        calls: AtomicUsize::new(0),
    });
    core.set_credential_provider(provider.clone());
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("grant_type", "password"),
            ("client_id", "ci"),
            ("username", support::USER),
            ("password", "directory-only-test-password"),
            ("resource", "https://graph.microsoft.com"),
        ])
        .finish();
    let req = Request {
        method: "POST".into(),
        target: "/common/oauth2/token".into(),
        headers: HashMap::from([
            ("host".into(), support::HOSTS[0].into()),
            (
                "content-type".into(),
                "application/x-www-form-urlencoded".into(),
            ),
        ]),
        body: body.into_bytes(),
    };
    assert_eq!(core.dispatch(&req)?.status, 200);
    assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
    let req = Request {
        method: "POST".into(),
        target: "/__control".into(),
        headers: HashMap::from([("host".into(), support::HOSTS[0].into())]),
        body: vec![],
    };
    assert_eq!(core.dispatch(&req)?.status, 404);
    assert!(!directory.path().join("events.json").exists());
    Ok(())
}
