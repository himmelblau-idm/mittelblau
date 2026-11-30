//! A minimal synthetic backend for TAP, device registration, Hello and PRT CI.
//!
//! The wire operations use real cryptography. Identity data and TAP validation
//! deliberately use a single fixed fixture. This module is not a production IdP.

use crate::crypto::*;
use anyhow::{Context, Result, bail, ensure};
use compact_jwt::crypto::JwsRs256Signer;
use openssl::{
    asn1::Asn1Time,
    bn::{BigNum, MsbOption},
    hash::MessageDigest,
    pkey::{PKey, Private, Public},
    x509::{
        X509, X509NameBuilder, X509Req,
        extension::{BasicConstraints, KeyUsage, SubjectAlternativeName},
    },
};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    fs,
    io::Read,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use tiny_http::{Header, Response, Server, SslConfig, StatusCode};
use url::{Url, form_urlencoded};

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
const LOGIN: &str = "https://login.microsoftonline.com";
const DRS: &str = "https://enterpriseregistration.windows.net";
const GRAPH: &str = "https://graph.microsoft.com";

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}
fn field<'a>(v: &'a Value, name: &str) -> Result<&'a str> {
    v.get(name)
        .and_then(Value::as_str)
        .with_context(|| format!("missing {name}"))
}
fn parameter<'a>(v: &'a HashMap<String, String>, name: &str) -> Result<&'a str> {
    v.get(name)
        .map(String::as_str)
        .with_context(|| format!("missing {name}"))
}

fn certificate(
    key: &PKey<Public>,
    ca: Option<&X509>,
    signer: &PKey<Private>,
    cn: &str,
    root: bool,
    tls: bool,
) -> Result<X509> {
    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_text("CN", cn)?;
    let name = name.build();
    let mut builder = X509::builder()?;
    builder.set_version(2)?;
    let mut serial = BigNum::new()?;
    serial.rand(128, MsbOption::MAYBE_ZERO, false)?;
    let serial = serial.to_asn1_integer()?;
    builder.set_serial_number(&serial)?;
    builder.set_subject_name(&name)?;
    builder.set_issuer_name(ca.map_or(name.as_ref(), |ca| ca.subject_name()))?;
    builder.set_pubkey(key)?;
    let before = Asn1Time::from_unix(now()? as i64 - 300)?;
    builder.set_not_before(&before)?;
    let after = Asn1Time::days_from_now(2)?;
    builder.set_not_after(&after)?;
    if root {
        builder.append_extension(BasicConstraints::new().critical().ca().build()?)?;
        builder.append_extension(
            KeyUsage::new()
                .critical()
                .key_cert_sign()
                .crl_sign()
                .build()?,
        )?;
    } else {
        builder.append_extension(BasicConstraints::new().critical().build()?)?;
        builder.append_extension(
            KeyUsage::new()
                .critical()
                .digital_signature()
                .key_encipherment()
                .build()?,
        )?;
    }
    if tls {
        let mut san = SubjectAlternativeName::new();
        for host in HOSTS {
            san.dns(host);
        }
        let extension = san.build(&builder.x509v3_context(ca.map(|v| v.as_ref()), None))?;
        builder.append_extension(extension)?;
    }
    builder.sign(signer, MessageDigest::sha256())?;
    Ok(builder.build())
}

/// Generate fresh CI-only CA/TLS material and the fixture's public configuration.
pub fn make_pki(directory: &Path) -> Result<()> {
    fs::create_dir_all(directory)?;
    let ca_key = certificate_key()?;
    let public = PKey::public_key_from_der(&ca_key.public_key_to_der()?)?;
    let ca = certificate(&public, None, &ca_key, "Himmelblau CI CA", true, false)?;
    let server_key = certificate_key()?;
    let public = PKey::public_key_from_der(&server_key.public_key_to_der()?)?;
    let server = certificate(&public, Some(&ca), &ca_key, HOSTS[0], false, true)?;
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

struct LoginSession {
    flow: String,
    context: String,
    selection: Selection,
}
#[derive(Clone, Default)]
struct Selection {
    redirect: String,
    resource: String,
    scope: String,
    client: String,
}
impl Selection {
    fn audience(&self) -> Result<String> {
        let mut audience = None;
        for scope in self
            .scope
            .split_whitespace()
            .filter(|scope| !matches!(*scope, "openid" | "profile" | "email" | "offline_access"))
        {
            let resource = scope
                .rsplit_once('/')
                .map_or(self.resource.as_str(), |(resource, _)| resource);
            ensure!(
                audience
                    .as_ref()
                    .is_none_or(|selected: &String| selected == resource),
                "mixed token audiences"
            );
            audience = Some(resource.to_string());
        }
        Ok(audience.unwrap_or_else(|| self.resource.clone()))
    }
    fn from_query(query: &HashMap<String, String>) -> Result<Self> {
        Ok(Self {
            redirect: parameter(query, "redirect_uri")?.to_string(),
            resource: query
                .get("resource")
                .cloned()
                .unwrap_or_else(|| GRAPH.into()),
            scope: query.get("scope").cloned().unwrap_or_default(),
            client: parameter(query, "client_id")?.to_string(),
        })
    }
}

/// A request independent of HTTP transport, for protocol tests.
pub struct Request {
    pub method: String,
    pub target: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}
pub struct Reply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}
impl Reply {
    fn json(value: Value) -> Result<Self> {
        Ok(Self {
            status: 200,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: serde_json::to_vec(&value)?,
        })
    }
    fn text(value: String, content_type: &str) -> Self {
        Self {
            status: 200,
            headers: vec![("Content-Type".into(), content_type.into())],
            body: value.into_bytes(),
        }
    }
    fn redirect(url: String) -> Self {
        Self {
            status: 302,
            headers: vec![
                ("Location".into(), url.clone()),
                ("Content-Type".into(), "text/html".into()),
            ],
            body: format!(
                "<a href=\"{}\">continue</a>",
                url.replace('&', "&amp;").replace('"', "&quot;")
            )
            .into_bytes(),
        }
    }
    fn rejected(code: u32) -> Result<Self> {
        let mut result = Self::json(
            json!({"error":"invalid_grant", "error_description":"CI rejection", "error_codes":[code]}),
        )?;
        result.status = 400;
        Ok(result)
    }
}

/// Synthetic in-memory state. Private keys remain in the server; only public
/// enrollment material crosses the same wire boundaries as real Entra flows.
pub struct Backend {
    directory: PathBuf,
    ca: X509,
    ca_key: PKey<Private>,
    signer: JwsRs256Signer,
    device: Option<PKey<Public>>,
    transport: Option<PKey<Public>>,
    hello: Option<PKey<Public>>,
    sessions: HashMap<String, LoginSession>,
    codes: HashMap<String, Selection>,
    refresh: HashSet<String>,
    access: HashSet<String>,
    nonces: HashSet<String>,
    prts: HashMap<String, Vec<u8>>,
    events: Vec<Value>,
    failure: Option<String>,
}
impl Backend {
    pub fn new(directory: &Path) -> Result<Self> {
        Ok(Self {
            directory: directory.into(),
            ca: X509::from_pem(&fs::read(directory.join("ca.pem"))?)?,
            ca_key: PKey::private_key_from_pem(&fs::read(directory.join("ca.key"))?)?,
            signer: JwsRs256Signer::generate_rs256()?,
            device: None,
            transport: None,
            hello: None,
            sessions: HashMap::new(),
            codes: HashMap::new(),
            refresh: HashSet::new(),
            access: HashSet::new(),
            nonces: HashSet::new(),
            prts: HashMap::new(),
            events: Vec::new(),
            failure: None,
        })
    }
    fn event(&mut self, kind: &str) -> Result<()> {
        self.events.push(json!({"event":kind}));
        fs::write(
            self.directory.join("events.json"),
            serde_json::to_vec_pretty(&self.events)?,
        )?;
        Ok(())
    }
    fn jwt(&self, value: &Value) -> Result<String> {
        sign_jwt(value, &self.signer)
    }
    fn identity(&self, audience: &str) -> Result<Value> {
        Ok(
            json!({"name":"CI Tux","oid":OID,"preferred_username":USER,"tid":TENANT,
            "iss":format!("{LOGIN}/{TENANT}/v2.0"),"sub":OID,"aud":audience,
            "iat":now()?,"exp":now()?+3600}),
        )
    }
    fn token(&mut self, selection: &Selection) -> Result<Value> {
        let refresh = handle()?;
        self.refresh.insert(refresh.clone());
        let access=self.jwt(&json!({"name":"CI Tux","oid":OID,"upn":USER,"tid":TENANT,
            "amr":["ngcmfa"],"aud":selection.audience()?,"appid":selection.client,"scp":selection.scope,
            "iss":format!("{LOGIN}/{TENANT}/v2.0"),"iat":now()?,"exp":now()?+3600}))?;
        self.access.insert(access.clone());
        Ok(
            json!({"token_type":"Bearer","expires_in":3600,"ext_expires_in":3600,
            "scope":selection.scope,"access_token":access,"refresh_token":refresh,
            "id_token":self.jwt(&self.identity(&selection.client)?)?, "client_info":url64(&serde_json::to_vec(&json!({"uid":OID,"utid":TENANT}))?)}),
        )
    }
    fn bearer(&self, request: &Request) -> Result<()> {
        let value = parameter(&request.headers, "authorization")?;
        ensure!(
            self.access
                .contains(value.strip_prefix("Bearer ").context("missing bearer")?),
            "unissued bearer"
        );
        Ok(())
    }
    fn nonce(&mut self, value: &str) -> Result<()> {
        ensure!(self.nonces.remove(value), "unknown or reused nonce");
        Ok(())
    }
    fn proof(&self, compact: &str, rsa: Option<&PKey<Public>>) -> Result<Value> {
        let (header, payload) = inspect_jwt(compact)?;
        match (field(&header, "alg")?, rsa) {
            ("RS256", Some(key)) => verify_rsa(compact, key),
            ("HS256", None) => {
                let secret = self
                    .prts
                    .get(field(&payload, "refresh_token")?)
                    .context("unknown PRT")?;
                verify_session(compact, secret, &unb64(field(&header, "ctx")?)?)
            }
            _ => bail!("unsupported proof algorithm"),
        }
    }
    fn prt(&mut self) -> Result<Value> {
        let transport = self.transport.as_ref().context("missing transport key")?;
        let secret = random::<32>()?.to_vec();
        let handle = handle()?;
        let wrapped = session_jwe(&secret, transport)?;
        self.prts.insert(handle.clone(), secret);
        self.event("prt_issued")?;
        Ok(
            json!({"token_type":"Bearer","expires_in":"86400","ext_expires_in":"0",
            "expires_on":(now()?+86400).to_string(),"refresh_token":handle,"refresh_token_expires_in":86400,
            "session_key_jwe":wrapped,"id_token":self.jwt(&self.identity("29d9ed98-a469-4536-ade2-f981bc1d605e")?)?,"device_tenant_id":TENANT,
            "client_info":url64(&serde_json::to_vec(&json!({"uid":OID,"utid":TENANT}))?)}),
        )
    }
    fn code(&mut self, selection: Selection) -> Result<String> {
        let code = handle()?;
        let mut url = Url::parse(&selection.redirect)?;
        url.query_pairs_mut().append_pair("code", &code);
        self.codes.insert(code, selection);
        Ok(url.into())
    }
    pub fn dispatch(&mut self, request: &Request) -> Result<Reply> {
        let url = Url::parse(&format!("https://ci.invalid{}", request.target))?;
        let path = url.path();
        let query: HashMap<String, String> = url.query_pairs().into_owned().collect();
        let form: HashMap<String, String> =
            form_urlencoded::parse(&request.body).into_owned().collect();
        let data: Value = if request
            .headers
            .get("content-type")
            .is_some_and(|v| v.starts_with("application/json"))
            && !request.body.is_empty()
        {
            serde_json::from_slice(&request.body)?
        } else {
            Value::Null
        };
        match (request.method.as_str(), path) {
            ("POST", "/__control") => {
                let failure = data.get("failure").and_then(Value::as_str);
                ensure!(
                    matches!(failure, None | Some("token" | "key" | "post-provision")),
                    "unknown failure scenario"
                );
                self.failure = failure.map(str::to_string);
                return Reply::json(json!({}));
            }
            ("GET", "/__events") => return Reply::json(json!(self.events)),
            ("POST", "/__cookie") => {
                let value = self.proof(field(&data, "cookie")?, None)?;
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
                        .context("missing cookie time")?;
                    ensure!(
                        now()?.abs_diff(iat) < 120 && value.get("request_nonce").is_none(),
                        "cookie time mismatch"
                    );
                }
                self.event("cookie_verified")?;
                return Reply::json(json!({"verified":true}));
            }
            _ => (),
        }
        ensure!(
            HOSTS.contains(
                &parameter(&request.headers, "host")?
                    .split(':')
                    .next()
                    .unwrap_or("")
            ),
            "unknown host"
        );
        match (request.method.as_str(), path) {
            ("GET", "/") => Reply::json(json!({})),
            ("GET", "/odc/v2.1/federationProvider") => {
                ensure!(parameter(&query, "domain")? == DOMAIN, "unknown domain");
                self.event("discovery")?;
                Reply::json(json!({"tenantId":TENANT,"authority_host":HOSTS[0],"graph":GRAPH}))
            }
            ("GET", p) if p.ends_with("/Discover") => {
                self.bearer(request)?;
                Reply::json(
                    json!({"DeviceJoinService":{"JoinEndpoint":format!("{DRS}/EnrollmentServer/device/"),"ServiceVersion":"2.0"},
                    "KeyProvisioningService":{"KeyProvisionEndpoint":format!("{DRS}/EnrollmentServer/key/"),"ServiceVersion":"1.0"}}),
                )
            }
            ("GET", p) if p.to_lowercase().ends_with("/authorize") => {
                let selection = Selection::from_query(&query)?;
                if let Some(proof) = request.headers.get("x-ms-refreshtokencredential") {
                    let payload = self.proof(proof, None)?;
                    self.nonce(field(&payload, "request_nonce")?)?;
                    if let Some(proof) = request.headers.get("x-ms-devicecredential") {
                        self.proof(proof, self.device.as_ref())?;
                    }
                    return Ok(Reply::redirect(self.code(selection)?));
                }
                let session = handle()?;
                let flow = handle()?;
                let context = handle()?;
                let config = json!({"sessionId":session,"sFT":flow,"sCtx":context,"canary":"ci-canary",
                    "urlPost":format!("{LOGIN}/ci/tap"),"urlGetCredentialType":format!("{LOGIN}/common/GetCredentialType")});
                self.sessions.insert(
                    session,
                    LoginSession {
                        flow,
                        context,
                        selection,
                    },
                );
                Ok(Reply::text(
                    format!("<script>$Config={config};\n//]]></script>"),
                    "text/html",
                ))
            }
            ("POST", p) if p.ends_with("/GetCredentialType") => Reply::json(json!({
                "IfExistsResult":if field(&data,"username")?.eq_ignore_ascii_case(USER) {0} else {1},
                "ThrottleStatus":0,"Credentials":{"PrefCredential":13,"HasPassword":false,"HasAccessPass":true}})),
            ("POST", "/ci/tap") => {
                let session = self
                    .sessions
                    .remove(parameter(&form, "hpgrequestid")?)
                    .context("unknown login session")?;
                ensure!(
                    parameter(&form, "flowToken")? == session.flow
                        && parameter(&form, "ctx")? == session.context
                        && parameter(&form, "canary")? == "ci-canary",
                    "login state mismatch"
                );
                ensure!(
                    parameter(&form, "login")?.eq_ignore_ascii_case(USER)
                        && parameter(&form, "loginfmt")?.eq_ignore_ascii_case(USER),
                    "unknown user"
                );
                if parameter(&form, "accesspass")? != TAP {
                    self.event("tap_rejected")?;
                    let mut url = Url::parse(&session.selection.redirect)?;
                    url.query_pairs_mut()
                        .append_pair("error", "access_denied")
                        .append_pair("error_description", "AADSTS50126: Invalid TAP");
                    return Ok(Reply::redirect(url.into()));
                }
                self.event("tap_accepted")?;
                Ok(Reply::redirect(self.code(session.selection)?))
            }
            ("POST", p) if p.to_lowercase().ends_with("/token") => self.token_request(&form),
            ("POST", "/EnrollmentServer/device/") => {
                self.bearer(request)?;
                let csr = X509Req::from_der(&unb64(field(&data["CertificateRequest"], "Data")?)?)?;
                let public = csr.public_key()?;
                ensure!(csr.verify(&public)?, "invalid CSR");
                self.transport = Some(rsa_blob(field(&data, "TransportKey")?)?);
                let cert =
                    certificate(&public, Some(&self.ca), &self.ca_key, DEVICE, false, false)?;
                self.device = Some(public);
                self.event("device_joined")?;
                Reply::json(json!({"Certificate":{"RawBody":b64(&cert.to_der()?)}}))
            }
            ("POST", "/EnrollmentServer/key/") => {
                self.bearer(request)?;
                if self.failure.as_deref() == Some("key") {
                    self.event("key_rejected")?;
                    return Reply::rejected(90014);
                }
                self.hello = Some(rsa_blob(field(&data, "kngc")?)?);
                self.event("hello_registered")?;
                Reply::json(json!({}))
            }
            ("GET", p) if p.starts_with("/v1.0/") => {
                self.bearer(request)?;
                if p.contains("/memberOf") {
                    self.event("groups_read")?;
                    Reply::json(
                        json!({"value":[{"@odata.type":"#microsoft.graph.group","id":GROUP,"displayName":"ci-users","securityEnabled":true}]}),
                    )
                } else if p.contains("/users/") || p == "/v1.0/me" {
                    Reply::json(
                        json!({"id":OID,"displayName":"CI Tux","userPrincipalName":USER,"onPremisesSamAccountName":null}),
                    )
                } else {
                    bail!("unsupported Graph route")
                }
            }
            _ => bail!("unsupported route"),
        }
    }
    fn token_request(&mut self, form: &HashMap<String, String>) -> Result<Reply> {
        let grant = parameter(form, "grant_type")?;
        if grant == "srv_challenge" {
            let nonce = handle()?;
            self.nonces.insert(nonce.clone());
            return Reply::json(json!({"Nonce":nonce}));
        }
        if self.failure.as_deref() == Some("token") {
            self.event("token_rejected")?;
            return Reply::rejected(50173);
        }
        match grant {
            "authorization_code" => {
                let selection = self
                    .codes
                    .remove(parameter(form, "code")?)
                    .context("unknown or reused code")?;
                ensure!(
                    parameter(form, "client_id")? == selection.client,
                    "code client mismatch"
                );
                if let Some(redirect) = form.get("redirect_uri") {
                    ensure!(*redirect == selection.redirect, "code redirect mismatch");
                }
                Reply::json(self.token(&selection)?)
            }
            "refresh_token" => {
                ensure!(
                    self.refresh.contains(parameter(form, "refresh_token")?),
                    "unknown refresh token"
                );
                let selection = Selection {
                    resource: form
                        .get("resource")
                        .cloned()
                        .unwrap_or_else(|| GRAPH.into()),
                    scope: form.get("scope").cloned().unwrap_or_default(),
                    client: form.get("client_id").cloned().unwrap_or_default(),
                    ..Default::default()
                };
                Reply::json(self.token(&selection)?)
            }
            "urn:ietf:params:oauth:grant-type:jwt-bearer" => {
                if self.failure.as_deref() == Some("post-provision")
                    && self.hello.is_some()
                    && form.get("prt_protocol_version").map(String::as_str) == Some("3.0")
                {
                    self.event("post_provision_prt_rejected")?;
                    return Reply::rejected(90014);
                }
                let v3 = form.get("prt_protocol_version").map(String::as_str) == Some("3.0");
                let key = if v3 {
                    None
                } else {
                    Some(self.device.as_ref().context("unregistered device")?)
                };
                let payload = self.proof(parameter(form, "request")?, key)?;
                self.nonce(field(&payload, "request_nonce")?)?;
                if let Some(assertion) = payload.get("assertion").and_then(Value::as_str) {
                    let assertion = self.proof(assertion, self.hello.as_ref())?;
                    ensure!(
                        field(&assertion, "iss")?.eq_ignore_ascii_case(USER),
                        "Hello identity mismatch"
                    );
                    ensure!(
                        field(&assertion, "aud")? == "common"
                            && assertion["exp"]
                                .as_u64()
                                .is_some_and(|exp| now().is_ok_and(|time| exp > time)),
                        "expired Hello assertion"
                    );
                    self.nonce(field(&assertion, "request_nonce")?)?;
                    self.event("hello_authenticated")?;
                    return Reply::json(self.prt()?);
                }
                let refresh = field(&payload, "refresh_token")?;
                if form.get("prt_protocol_version").map(String::as_str) == Some("3.0") {
                    ensure!(
                        field(&payload, "aud")? == format!("{LOGIN}/{TENANT}/oauth2/v2.0/token")
                            && field(&payload, "iss")? == "29d9ed98-a469-4536-ade2-f981bc1d605e"
                            && field(&payload, "grant_type")? == "refresh_token",
                        "invalid PRT v3 audience, issuer or grant"
                    );
                    ensure!(
                        payload["exp"]
                            .as_u64()
                            .is_some_and(|exp| now().is_ok_and(|time| exp > time))
                            && payload["nbf"]
                                .as_u64()
                                .is_some_and(|nbf| now().is_ok_and(|time| nbf <= time + 300)),
                        "expired or premature PRT v3 proof"
                    );
                    let secret = self.prts.get(refresh).context("unknown PRT")?.clone();
                    let selection = Selection {
                        scope: field(&payload, "scope")?.into(),
                        client: field(&payload, "client_id")?.into(),
                        resource: GRAPH.into(),
                        ..Default::default()
                    };
                    let result = self.token(&selection)?;
                    let context = random::<24>()?;
                    self.event("prt_access_token")?;
                    return Ok(Reply::text(
                        jwe(&serde_json::to_vec(&result)?, &secret, &context)?,
                        "text/plain",
                    ));
                }
                ensure!(
                    self.refresh.contains(refresh),
                    "unknown enrollment refresh token"
                );
                Reply::json(self.prt()?)
            }
            _ => bail!("unsupported grant"),
        }
    }
}

/// Run the CI backend over HTTPS, bounded to one MiB per request.
pub fn serve(directory: &Path, port: u16) -> Result<()> {
    let server = Server::https(
        ("0.0.0.0", port),
        SslConfig {
            certificate: fs::read(directory.join("server.pem"))?,
            private_key: fs::read(directory.join("server.key"))?,
        },
    )
    .map_err(|e| anyhow::anyhow!("TLS listener: {e}"))?;
    let mut backend = Backend::new(directory)?;
    for mut incoming in server.incoming_requests() {
        let mut body = Vec::new();
        incoming
            .as_reader()
            .take(1024 * 1024 + 1)
            .read_to_end(&mut body)?;
        let request = Request {
            method: incoming.method().as_str().into(),
            target: incoming.url().into(),
            headers: incoming
                .headers()
                .iter()
                .map(|h| {
                    (
                        h.field.as_str().to_string().to_lowercase(),
                        h.value.as_str().to_string(),
                    )
                })
                .collect(),
            body,
        };
        let reply = if request.body.len() > 1024 * 1024 {
            Err(anyhow::anyhow!("request too large"))
        } else {
            backend.dispatch(&request)
        };
        let reply = match reply {
            Ok(reply) => reply,
            Err(_) => {
                backend.event("unexpected_request")?;
                Reply::rejected(90014)?
            }
        };
        let mut response =
            Response::from_data(reply.body).with_status_code(StatusCode(reply.status));
        for (name, value) in reply.headers {
            response.add_header(
                Header::from_bytes(name.as_bytes(), value.as_bytes())
                    .map_err(|_| anyhow::anyhow!("invalid response header"))?,
            );
        }
        let _ = incoming.respond(response);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::sign::Signer;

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
    fn backend() -> (tempfile::TempDir, Backend) {
        let dir = tempfile::tempdir().unwrap();
        make_pki(dir.path()).unwrap();
        let state = Backend::new(dir.path()).unwrap();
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
        assert!(
            backend
                .dispatch(&request("GET", "/unsupported", Value::Null))
                .is_err()
        );
        assert!(
            backend
                .token_request(&HashMap::from([("grant_type".into(), "password".into())]))
                .is_err()
        );
        assert!(
            backend
                .dispatch(&request("POST", "/EnrollmentServer/device/", json!({})))
                .is_err()
        );
    }
    #[test]
    fn session_proofs_cannot_substitute_for_registered_device_or_hello_signatures() -> Result<()> {
        let (_dir, mut backend) = backend();
        let secret = random::<32>()?.to_vec();
        backend.prts.insert("ci-prt".into(), secret.clone());
        let proof = session_proof(&secret, json!({"refresh_token":"ci-prt","iat":now()?}))?;
        assert!(backend.proof(&proof, None).is_ok());
        let private = certificate_key()?;
        let public = PKey::public_key_from_der(&private.public_key_to_der()?)?;
        assert!(backend.proof(&proof, Some(&public)).is_err());
        let mut parts: Vec<String> = proof.split('.').map(str::to_string).collect();
        parts[2] = url64(&[0; 32]);
        assert!(backend.proof(&parts.join("."), None).is_err());
        Ok(())
    }
    #[test]
    fn cookie_proof_is_checked_before_nonce_or_time_is_trusted() -> Result<()> {
        let (_dir, mut backend) = backend();
        let secret = random::<32>()?.to_vec();
        backend.prts.insert("ci-prt".into(), secret.clone());
        let proof = session_proof(
            &secret,
            json!({"refresh_token":"ci-prt","request_nonce":"a+/ b"}),
        )?;
        assert!(
            backend
                .dispatch(&request(
                    "POST",
                    "/__cookie",
                    json!({"cookie":proof,"nonce":"a+/ b"})
                ))
                .is_ok()
        );
        assert!(
            backend
                .dispatch(&request(
                    "POST",
                    "/__cookie",
                    json!({"cookie":proof,"nonce":"wrong"})
                ))
                .is_err()
        );
        Ok(())
    }
    #[test]
    fn nonce_and_authorization_code_are_single_use() -> Result<()> {
        let (_dir, mut backend) = backend();
        backend.nonces.insert("ci-nonce".into());
        backend.nonce("ci-nonce")?;
        assert!(backend.nonce("ci-nonce").is_err());
        let redirect = backend.code(Selection {
            redirect: "https://example.test/callback".into(),
            client: "ci".into(),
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
            ("code".into(), code),
        ]);
        backend.token_request(&form)?;
        assert!(backend.token_request(&form).is_err());
        Ok(())
    }
}
