//! Optional fixtures and observation/fault-injection helpers for downstream tests.
//! Entra protocol implementation lives in `server` and is enabled by default.
#[cfg(feature = "test-support")]
use crate::server::{EntraServer, Proof, Reply, Request, field};
use crate::{
    crypto::*,
    server::{self, ClientConfig, ServerConfig, certificate},
};
use anyhow::Result;
#[cfg(feature = "test-support")]
use anyhow::ensure;
use openssl::pkey::PKey;
#[cfg(feature = "test-support")]
use serde_json::Value;
use serde_json::json;
#[cfg(feature = "test-support")]
use std::collections::HashMap;
use std::{fs, os::unix::fs::OpenOptionsExt, path::Path};
pub const DOMAIN: &str = "example.test";
pub const USER: &str = "tux@example.test";
pub const TENANT: &str = "6973bb37-65f8-440e-b39e-dd57da64f6cf";
pub const OID: &str = "d0f8b3a7-1c2e-4f5a-9b6c-7d8e9f0a1b2c";
pub const GROUP: &str = "9921a5b0-a2b7-4fcb-a61e-20525f341d60";
pub const DEVICE: &str = "f1a8af55-bccb-4315-bc61-cd713d950dc1";
pub const TAP: &str = "CI-Temporary-Access-Pass";
pub const HOSTS: [&str; 4] = [
    "login.microsoftonline.com",
    "enterpriseregistration.windows.net",
    "graph.microsoft.com",
    "odc.officeapps.live.com",
];

pub fn fixture() -> ServerConfig {
    ServerConfig {
        domain: DOMAIN.into(),
        user: USER.into(),
        tenant: TENANT.into(),
        oid: OID.into(),
        group: GROUP.into(),
        device: DEVICE.into(),
        tap: TAP.into(),
        display_name: "CI Tux".into(),
        group_name: "ci-users".into(),
        extra_groups: vec![(
            "11111111-2222-4333-8444-555555555555".into(),
            "ci-unrelated".into(),
        )],
        group_page_size: 1,
        hosts: HOSTS.iter().map(|v| v.to_string()).collect(),
        clients: [
            "ci",
            "client",
            "29d9ed98-a469-4536-ade2-f981bc1d605e",
            "b743a22d-6705-4147-8670-d92fa515ee2b",
            "d7b530a4-7680-4c23-a8bf-c52c121d2e87",
        ]
        .into_iter()
        .map(|id| ClientConfig {
            client_id: id.into(),
            redirect_uris: if matches!(id, "ci" | "client") {
                vec!["https://example.test/callback".into()]
            } else {
                vec![
                    "https://login.microsoftonline.com/common/oauth2/nativeclient".into(),
                    "ms-aadj-redir://auth/drs".into(),
                    "msauth://Microsoft.AAD.BrokerPlugin".into(),
                    "companyportal://com.microsoft.CompanyPortal".into(),
                    "himmelblau://Himmelblau.EntraId.BrokerPlugin".into(),
                ]
            },
            permissions: std::collections::HashMap::from([
                (
                    "https://graph.microsoft.com".into(),
                    vec!["User.Read".into(), "GroupMember.Read.All".into()],
                ),
                (
                    "01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9".into(),
                    vec!["user_impersonation".into()],
                ),
            ]),
            allow_prt: matches!(id, "ci" | "29d9ed98-a469-4536-ade2-f981bc1d605e"),
        })
        .collect(),
    }
}
/// Generate fresh CI-only CA/TLS material and the fixture's public configuration.
pub fn make_pki(directory: &Path) -> Result<()> {
    fs::create_dir_all(directory)?;
    let ca_key = certificate_key()?;
    let public = PKey::public_key_from_der(&ca_key.public_key_to_der()?)?;
    let ca = certificate(&public, None, &ca_key, "Himmelblau CI CA", true, &[])?;
    let server_key = certificate_key()?;
    let public = PKey::public_key_from_der(&server_key.public_key_to_der()?)?;
    let server = certificate(
        &public,
        Some(&ca),
        &ca_key,
        HOSTS[0],
        false,
        &fixture().hosts,
    )?;
    fs::write(directory.join("ca.pem"), ca.to_pem()?)?;
    fs::write(directory.join("server.pem"), server.to_pem()?)?;
    for (name, key) in [("ca.key", ca_key), ("server.key", server_key)] {
        use std::io::Write;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(directory.join(name))?;
        file.write_all(&key.private_key_to_pem_pkcs8()?)?;
    }
    fs::write(
        directory.join("fixture.json"),
        serde_json::to_vec_pretty(&json!({
        "domain":DOMAIN, "user":USER, "tenant":TENANT, "oid":OID,
        "group":GROUP, "device":DEVICE, "tap":TAP, "hosts":HOSTS}))?,
    )?;
    Ok(())
}

pub fn serve_fixture(directory: &Path, port: u16) -> Result<()> {
    server::serve(directory, port, fixture())
}

#[cfg(feature = "test-support")]
impl EntraServer {
    pub(crate) fn handle_test_request(
        &mut self,
        request: &Request,
        path: &str,
        form: &HashMap<String, String>,
        data: &Value,
    ) -> Result<Option<Reply>> {
        match (request.method.as_str(), path) {
            ("POST", "/__control") => {
                let failure = data.get("failure").and_then(Value::as_str);
                ensure!(
                    matches!(failure, None | Some("token" | "key" | "post-provision")),
                    "unknown failure scenario"
                );
                self.failure = failure.map(str::to_string);
                return Ok(Some(Reply::json(json!({}))?));
            }
            ("GET", "/__events") => return Ok(Some(Reply::json(json!(self.events))?)),
            ("POST", "/__cookie") => {
                let value = self.proof(field(data, "cookie")?, Proof::Session)?;
                if let Some(nonce) = data.get("nonce").and_then(Value::as_str) {
                    ensure!(
                        value.get("request_nonce").and_then(Value::as_str) == Some(nonce)
                            && value.get("iat").is_none(),
                        "cookie nonce mismatch"
                    );
                } else {
                    let iat = value
                        .get("iat")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| anyhow::anyhow!("missing cookie time"))?;
                    ensure!(
                        self.time()?.abs_diff(iat) < 120 && value.get("request_nonce").is_none(),
                        "cookie time mismatch"
                    );
                }
                self.event("cookie_verified")?;
                return Ok(Some(Reply::json(json!({"verified":true}))?));
            }
            _ => (),
        }
        if request.method == "POST"
            && path == "/EnrollmentServer/key/"
            && self.failure.as_deref() == Some("key")
        {
            self.event("key_rejected")?;
            return Ok(Some(Reply::rejected(90014)?));
        }
        if request.method == "POST"
            && path.to_lowercase().ends_with("/token")
            && form.get("grant_type").map(String::as_str) != Some("srv_challenge")
        {
            if self.failure.as_deref() == Some("token") {
                self.event("token_rejected")?;
                return Ok(Some(Reply::rejected(50173)?));
            }
            if self.failure.as_deref() == Some("post-provision")
                && self.hello.is_some()
                && form.get("prt_protocol_version").map(String::as_str) == Some("3.0")
            {
                self.event("post_provision_prt_rejected")?;
                return Ok(Some(Reply::rejected(90014)?));
            }
        }
        Ok(None)
    }
}
