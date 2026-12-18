//! Entra ID-compatible authentication server implementation.
//!
//! Implements local MFA, OAuth/OIDC, device/Hello/PRT exchanges and a Graph subset.
//! Directory adapters, isolated partitions and encrypted snapshots are library
//! APIs; remaining protocol/integration work is tracked in docs/RESEARCH.md.

pub mod authentication;
mod browser;
pub mod directory;
mod graph;
mod oauth;
mod password_change;
pub mod storage;
use crate::crypto::*;
#[cfg(test)]
use anyhow::Context;
use anyhow::{Result, ensure};
use authentication::AuthenticationState;
use compact_jwt::crypto::JwsRs256Signer;
use openssl::{
    asn1::Asn1Time,
    bn::{BigNum, MsbOption},
    hash::MessageDigest,
    pkey::{PKey, Private, Public},
    x509::{
        X509, X509NameBuilder, X509Req,
        extension::{
            AuthorityKeyIdentifier, BasicConstraints, KeyUsage, SubjectAlternativeName,
            SubjectKeyIdentifier,
        },
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs,
    io::Read,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use tiny_http::{Header, Response, Server, SslConfig, StatusCode};
use url::{Url, form_urlencoded};

const GRAPH: &str = "https://graph.microsoft.com";
const GRAPH_AUDIENCES: &[&str] = &[GRAPH, "00000003-0000-0000-c000-000000000000"];
const DRS_AUDIENCES: &[&str] = &[
    "01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9",
    "urn:ms-drs:enterpriseregistration.windows.net",
    "https://enrollment.manage.microsoft.com",
    "https://enrollment.manage.microsoft.com/",
];
/// Unauthenticated authorize sessions and challenge nonces are pruned by TTL.
/// A cap stops a burst inside that window from growing memory without limit.
const MAX_PENDING_ANONYMOUS: usize = 1024;

/// Wire classification for protocol failures. HTTP status and OAuth/Graph error
/// codes come from this enum, not from the text of the diagnostic message.
#[derive(Clone, Copy, Debug)]
enum Failure {
    /// Missing bearer. 401, OAuth `invalid_request`.
    BearerMissing,
    /// Present but unacceptable bearer. 401, OAuth `invalid_grant`.
    Unauthorized,
    /// Bearer is valid for its audience but lacks the route permission.
    /// Graph uses 403; other routes stay 401 so a permission failure is not a 200.
    Forbidden,
    InteractionRequired,
    InvalidScope,
    InvalidClient,
    InvalidRequest,
    InvalidGrant,
    /// Unknown host or unknown Graph route.
    NotFound,
    UnsupportedGrant,
    UnsupportedEndpoint,
}
impl Failure {
    fn status(self, graph: bool) -> u16 {
        match self {
            Self::BearerMissing | Self::Unauthorized => 401,
            Self::Forbidden => {
                if graph {
                    403
                } else {
                    401
                }
            }
            Self::NotFound | Self::UnsupportedEndpoint => 404,
            Self::InteractionRequired
            | Self::InvalidScope
            | Self::InvalidClient
            | Self::InvalidRequest
            | Self::InvalidGrant
            | Self::UnsupportedGrant => 400,
        }
    }
    fn oauth_error(self) -> &'static str {
        match self {
            Self::InteractionRequired => "interaction_required",
            Self::InvalidScope => "invalid_scope",
            Self::InvalidClient => "invalid_client",
            Self::InvalidRequest | Self::BearerMissing => "invalid_request",
            Self::UnsupportedGrant => "unsupported_grant_type",
            _ => "invalid_grant",
        }
    }
    fn graph_code(self) -> &'static str {
        match self {
            Self::BearerMissing | Self::Unauthorized => "InvalidAuthenticationToken",
            Self::Forbidden => "Authorization_RequestDenied",
            _ => "BadRequest",
        }
    }
    fn unexpected(self) -> bool {
        matches!(
            self,
            Self::NotFound | Self::UnsupportedEndpoint | Self::UnsupportedGrant
        )
    }
}
#[derive(Debug)]
struct ProtocolError {
    failure: Failure,
    message: String,
}
impl std::fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for ProtocolError {}
fn reject(failure: Failure, message: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(ProtocolError {
        failure,
        message: message.into(),
    })
}
fn protocol_failure(error: &anyhow::Error) -> Option<Failure> {
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<ProtocolError>())
        .map(|protocol| protocol.failure)
}
fn require(cond: bool, failure: Failure, message: &'static str) -> Result<()> {
    if cond {
        Ok(())
    } else {
        Err(reject(failure, message))
    }
}

fn valid_pkce_challenge(value: &str) -> bool {
    let valid_bytes = value
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c));
    value.len() == 43 && valid_bytes
}
fn valid_pkce_verifier(value: &str) -> bool {
    let valid_bytes = value
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || b"-._~".contains(&c));
    (43..=128).contains(&value.len()) && valid_bytes
}

pub(crate) fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}
pub(crate) fn field<'a>(v: &'a Value, name: &str) -> Result<&'a str> {
    v.get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| reject(Failure::InvalidRequest, format!("missing {name}")))
}
pub(crate) fn parameter<'a>(v: &'a HashMap<String, String>, name: &str) -> Result<&'a str> {
    v.get(name)
        .map(String::as_str)
        .ok_or_else(|| reject(Failure::InvalidRequest, format!("missing {name}")))
}

pub(crate) fn certificate(
    key: &PKey<Public>,
    ca: Option<&X509>,
    signer: &PKey<Private>,
    cn: &str,
    root: bool,
    hosts: &[String],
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
    if !hosts.is_empty() {
        let mut san = SubjectAlternativeName::new();
        for host in hosts {
            san.dns(host);
        }
        let extension = san.build(&builder.x509v3_context(ca.map(|v| v.as_ref()), None))?;
        builder.append_extension(extension)?;
    }
    let ski =
        SubjectKeyIdentifier::new().build(&builder.x509v3_context(ca.map(|v| v.as_ref()), None))?;
    builder.append_extension(ski)?;
    if ca.is_some() {
        let aki = AuthorityKeyIdentifier::new()
            .keyid(true)
            .build(&builder.x509v3_context(ca.map(|v| v.as_ref()), None))?;
        builder.append_extension(aki)?;
    }
    builder.sign(signer, MessageDigest::sha256())?;
    Ok(builder.build())
}

/// Identity, service and client configuration for one principal/device partition.
/// See `directory::DirectoryServer` for isolated multiple-principal embedding.
#[derive(Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub domain: String,
    pub user: String,
    pub tenant: String,
    pub oid: String,
    pub group: String,
    pub device: String,
    pub tap: String,
    pub display_name: String,
    pub group_name: String,
    /// Additional memberships, followed by the primary configured group.
    pub extra_groups: Vec<(String, String)>,
    pub group_page_size: usize,
    /// Authority, registration, Graph and federation discovery hostnames.
    pub hosts: Vec<String>,
    /// Explicit public clients, their exact redirect URIs and consented API permissions.
    pub clients: Vec<ClientConfig>,
}
/// Authorization policy for a registered public client. Resource keys are audience
/// identifiers; the supported Graph/DRS aliases are normalized before lookup.
#[derive(Clone, Serialize, Deserialize)]
pub struct ClientConfig {
    pub client_id: String,
    pub redirect_uris: Vec<String>,
    pub permissions: HashMap<String, Vec<String>>,
    pub allow_prt: bool,
}
fn resource_id(audience: &str) -> &str {
    if DRS_AUDIENCES.contains(&audience) {
        DRS_AUDIENCES[0]
    } else if audience == "00000003-0000-0000-c000-000000000000" {
        GRAPH
    } else {
        audience
    }
}
fn service_authority(value: &str) -> Result<Url> {
    let parsed = Url::parse(&format!("https://{value}"))?;
    ensure!(
        parsed.host_str().is_some()
            && parsed.username().is_empty()
            && parsed.password().is_none()
            && parsed.path() == "/"
            && parsed.query().is_none()
            && parsed.fragment().is_none(),
        "invalid service authority"
    );
    Ok(parsed)
}
impl ServerConfig {
    fn validate(&self) -> Result<()> {
        ensure!(self.group_page_size > 0, "nonzero group page size required");
        ensure!(
            self.hosts.len() == 4 && self.hosts.iter().all(|h| !h.is_empty()),
            "four service hosts required"
        );
        for host in &self.hosts {
            service_authority(host)?;
        }
        ensure!(
            !self.domain.is_empty() && !self.user.is_empty(),
            "identity required"
        );
        for (index, client) in self.clients.iter().enumerate() {
            ensure!(!client.client_id.is_empty(), "empty registered client");
            ensure!(
                !self.clients[..index]
                    .iter()
                    .any(|other| other.client_id == client.client_id),
                "duplicate registered client"
            );
            for redirect in &client.redirect_uris {
                let url = Url::parse(redirect)?;
                ensure!(url.fragment().is_none(), "redirect fragment is not allowed");
            }
        }
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct LoginSession {
    #[serde(default)]
    browser: bool,
    flow: String,
    context: String,
    canary: String,
    selection: Selection,
    expires: u64,
}
#[derive(Clone, Default, Serialize, Deserialize)]
struct Selection {
    redirect: String,
    resource: String,
    scope: String,
    client: String,
    state: Option<String>,
    #[serde(default)]
    session_state: Option<String>,
    nonce: Option<String>,
    challenge: Option<String>,
    challenge_method: Option<String>,
    #[serde(default)]
    amr: Vec<String>,
    #[serde(default)]
    force_mfa: bool,
}
pub(super) fn has_mfa(amr: &[String]) -> bool {
    amr.iter()
        .any(|method| matches!(method.as_str(), "mfa" | "ngcmfa"))
}
fn is_reserved_scope(scope: &str) -> bool {
    matches!(
        scope,
        "openid" | "profile" | "email" | "offline_access" | "aza" | "ugs"
    )
}
impl Selection {
    fn audience(&self) -> Result<String> {
        let mut audience = None;
        for scope in self
            .scope
            .split_whitespace()
            .filter(|scope| !is_reserved_scope(scope))
        {
            let resource = scope
                .rsplit_once('/')
                .map_or(self.resource.as_str(), |(resource, _)| resource);
            require(
                audience
                    .as_ref()
                    .is_none_or(|selected: &String| selected == resource),
                Failure::InvalidGrant,
                "mixed token audiences",
            )?;
            audience = Some(resource.to_string());
        }
        Ok(audience.unwrap_or_else(|| self.resource.clone()))
    }
    /// Fully qualified scopes choose an audience. Unqualified names use `resource`.
    fn pins_audience(&self) -> bool {
        self.scope.split_whitespace().any(|scope| {
            !matches!(scope, "openid" | "profile" | "email" | "offline_access")
                && scope.contains('/')
        })
    }
    fn response_scope(&self, permissions: &[String]) -> String {
        let mut parts: Vec<&str> = self
            .scope
            .split_whitespace()
            .filter(|scope| is_reserved_scope(scope))
            .collect();
        for permission in permissions {
            if !parts.contains(&permission.as_str()) {
                parts.push(permission);
            }
        }
        parts.join(" ")
    }
    fn from_query(query: &HashMap<String, String>) -> Result<Self> {
        Ok(Self {
            amr: vec![],
            force_mfa: query.get("amr_values").is_some_and(|v| v.contains("mfa")),
            redirect: parameter(query, "redirect_uri")?.to_string(),
            state: query.get("state").cloned(),
            session_state: None,
            nonce: query.get("nonce").cloned(),
            challenge: query.get("code_challenge").cloned(),
            challenge_method: query.get("code_challenge_method").cloned(),
            resource: query
                .get("resource")
                .cloned()
                .unwrap_or_else(|| GRAPH.into()),
            scope: query.get("scope").cloned().unwrap_or_default(),
            client: parameter(query, "client_id")?.to_string(),
        })
    }
}

// Keep grant context with opaque artifacts. In particular, refresh tokens are
// multi-resource credentials, not a license to change the authenticated client.
#[derive(Serialize, Deserialize)]
struct Grant {
    selection: Selection,
    expires: u64,
}
#[derive(Serialize, Deserialize)]
pub(crate) struct Prt {
    #[serde(default)]
    pub(crate) amr: Vec<String>,
    pub(crate) secret: Vec<u8>,
    pub(crate) expires: u64,
}

/// An Entra protocol request independent of its HTTP transport.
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
    pub(crate) fn json(value: Value) -> Result<Self> {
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
    pub(crate) fn rejected(code: u32) -> Result<Self> {
        let mut result = Self::json(
            json!({"error":"invalid_grant", "error_description":"Request rejected", "error_codes":[code]}),
        )?;
        result.status = 400;
        Ok(result)
    }
}

/// Entra-compatible protocol state with optional encrypted persistence.
/// A DirectoryServer manages multiple isolated principal/device partitions.
pub struct EntraServer {
    config: ServerConfig,
    authentication: AuthenticationState,
    oauth: oauth::OAuthState,
    persistence: Option<storage::Persistence>,
    storage_faulted: bool,
    dirty: std::cell::Cell<bool>,
    ca: X509,
    ca_key: PKey<Private>,
    signer: JwsRs256Signer,
    device: Option<PKey<Public>>,
    transport: Option<PKey<Public>>,
    pub(crate) hello: Option<PKey<Public>>,
    sessions: HashMap<String, LoginSession>,
    codes: HashMap<String, Grant>,
    refresh: HashMap<String, Grant>,
    access: HashMap<String, Grant>,
    nonces: HashMap<String, u64>,
    prts: HashMap<String, Prt>,
    clock: Box<dyn Fn() -> Result<u64> + Send>,
    pub(crate) events: Vec<Value>,
}
pub(crate) enum Proof<'a> {
    Rsa(&'a PKey<Public>),
    Session,
}
impl EntraServer {
    pub fn new(directory: &Path, config: ServerConfig) -> Result<Self> {
        Self::with_clock(directory, config, now)
    }
    /// Inject time for deterministic artifact-expiry tests; transport deadlines
    /// and X.509 validity continue to use real wall time.
    pub fn with_clock(
        directory: &Path,
        config: ServerConfig,
        clock: impl Fn() -> Result<u64> + Send + 'static,
    ) -> Result<Self> {
        Self::from_authority_with_clock(
            config,
            X509::from_pem(&fs::read(directory.join("ca.pem"))?)?,
            PKey::private_key_from_pem(&fs::read(directory.join("ca.key"))?)?,
            clock,
        )
    }
    /// Construct from caller-owned device-issuance material, without requiring
    /// fixture files or an HTTP listener. Directory embedders own key storage.
    pub fn from_authority(config: ServerConfig, ca: X509, ca_key: PKey<Private>) -> Result<Self> {
        Self::from_authority_with_clock(config, ca, ca_key, now)
    }
    pub fn from_authority_with_clock(
        config: ServerConfig,
        ca: X509,
        ca_key: PKey<Private>,
        clock: impl Fn() -> Result<u64> + Send + 'static,
    ) -> Result<Self> {
        config.validate()?;
        ensure!(
            ca.public_key()?.public_eq(&ca_key),
            "CA certificate/key mismatch"
        );
        Ok(Self {
            config,
            authentication: AuthenticationState::default(),
            oauth: oauth::OAuthState::default(),
            persistence: None,
            storage_faulted: false,
            dirty: std::cell::Cell::new(true),
            ca,
            ca_key,
            signer: JwsRs256Signer::generate_rs256()?,
            device: None,
            transport: None,
            hello: None,
            sessions: HashMap::new(),
            codes: HashMap::new(),
            refresh: HashMap::new(),
            access: HashMap::new(),
            nonces: HashMap::new(),
            prts: HashMap::new(),
            clock: Box::new(clock),
            events: Vec::new(),
        })
    }
    pub(super) fn mark_dirty(&self) {
        self.dirty.set(true);
    }
    /// Drain bounded, secret-free protocol event names for an embedder's own
    /// audit/telemetry sink. No filesystem output or HTTP control route is installed.
    pub fn take_protocol_events(&mut self) -> Vec<Value> {
        std::mem::take(&mut self.events)
    }
    pub(crate) fn time(&self) -> Result<u64> {
        (self.clock)()
    }
    fn expire(&mut self) -> Result<()> {
        let time = self.time()?;
        let child_changed = self.authentication.expire(time) | self.oauth.expire(time);
        let before = self.sessions.len()
            + self.codes.len()
            + self.refresh.len()
            + self.access.len()
            + self.nonces.len()
            + self.prts.len();
        self.sessions.retain(|_, v| v.expires > time);
        self.codes.retain(|_, v| v.expires > time);
        self.refresh.retain(|_, v| v.expires > time);
        self.access.retain(|_, v| v.expires > time);
        self.nonces.retain(|_, expires| *expires > time);
        self.prts.retain(|_, v| v.expires > time);
        let after = self.sessions.len()
            + self.codes.len()
            + self.refresh.len()
            + self.access.len()
            + self.nonces.len()
            + self.prts.len();
        if child_changed || before != after {
            self.mark_dirty();
        }
        Ok(())
    }
    pub(crate) fn event(&mut self, kind: &str) -> Result<()> {
        // Observability must not break authentication or grow without bound.
        if self.events.len() == 4096 {
            self.events.remove(0);
        }
        self.events.push(json!({"event":kind}));
        Ok(())
    }
    fn jwt(&self, value: &Value) -> Result<String> {
        sign_jwt(value, &self.signer)
    }
    fn identity(&self, audience: &str) -> Result<Value> {
        let login = format!("https://{}", self.config.hosts[0]);
        Ok(
            json!({"name":self.config.display_name,"oid":self.config.oid,"preferred_username":self.config.user,"tid":self.config.tenant,
            "iss":format!("{login}/{}/v2.0", self.config.tenant),"sub":self.config.oid,"aud":audience,
            "iat":self.time()?,"exp":self.time()?+3600}),
        )
    }
    fn client(&self, id: &str) -> Result<&ClientConfig> {
        self.config
            .clients
            .iter()
            .find(|c| c.client_id == id)
            .ok_or_else(|| reject(Failure::InvalidClient, "unregistered client"))
    }
    fn permissions(&self, selection: &Selection) -> Result<Vec<String>> {
        let client = self.client(&selection.client)?;
        let audience = selection.audience()?;
        let allowed = client
            .permissions
            .iter()
            .find(|(resource, _)| resource_id(resource) == resource_id(&audience))
            .map(|(_, permissions)| permissions)
            .ok_or_else(|| reject(Failure::InvalidScope, "unconsented resource"))?;
        let mut requested = Vec::new();
        for scope in selection
            .scope
            .split_whitespace()
            .filter(|scope| !is_reserved_scope(scope))
        {
            let name = scope.rsplit_once('/').map_or(scope, |(_, name)| name);
            if name == ".default" {
                requested.extend(allowed.iter().cloned());
            } else {
                require(
                    allowed.iter().any(|value| value == name),
                    Failure::InvalidScope,
                    "unconsented scope",
                )?;
                requested.push(name.to_string());
            }
        }
        // V1 resource requests omit scope and use the client's existing consent.
        if requested.is_empty() {
            requested.clone_from(allowed);
        }
        Ok(requested)
    }
    fn validate_authorization(&self, selection: &Selection) -> Result<()> {
        let client = self.client(&selection.client)?;
        require(
            client.redirect_uris.contains(&selection.redirect),
            Failure::InvalidGrant,
            "unregistered redirect URI",
        )?;
        self.permissions(selection)?;
        Ok(())
    }
    fn token(&mut self, selection: &Selection) -> Result<Value> {
        let login = format!("https://{}", self.config.hosts[0]);
        let permissions = self.permissions(selection)?;
        let issued = self.time()?;
        let audience = selection.audience()?;
        // Sign both tokens before storing grants. A signing failure must not
        // leave a refresh token that was never returned to the client.
        let access = self.jwt(&json!({"name":self.config.display_name,"oid":self.config.oid,"upn":self.config.user,"tid":self.config.tenant,
            "jti":handle()?,"amr":selection.amr,"ver":"2.0","azp":selection.client,"nbf":issued,"aud":audience,"appid":selection.client,"scp":permissions.join(" "),
            "iss":format!("{login}/{}/v2.0", self.config.tenant),"iat":issued,"exp":issued+3600}))?;
        let mut identity = self.identity(&selection.client)?;
        identity["amr"] = json!(selection.amr);
        if let Some(nonce) = &selection.nonce {
            identity["nonce"] = json!(nonce);
        }
        let id_token = self.jwt(&identity)?;
        let client_info = url64(&serde_json::to_vec(
            &json!({"uid":self.config.oid,"utid":self.config.tenant}),
        )?);
        let mut granted = selection.clone();
        granted.resource = audience;
        granted.scope = selection.response_scope(&permissions);
        let refresh = handle()?;
        self.refresh.insert(
            refresh.clone(),
            Grant {
                selection: granted.clone(),
                expires: issued + 86400,
            },
        );
        self.access.insert(
            access.clone(),
            Grant {
                selection: granted.clone(),
                expires: issued + 3600,
            },
        );
        Ok(
            json!({"token_type":"Bearer","expires_in":3600,"ext_expires_in":3600,
            "scope":selection.response_scope(&permissions),"access_token":access,"refresh_token":refresh,
            "id_token":id_token, "client_info":client_info}),
        )
    }
    fn bearer_grant<'a>(&'a self, request: &Request) -> Result<&'a Grant> {
        let value = request
            .headers
            .get("authorization")
            .ok_or_else(|| reject(Failure::BearerMissing, "missing bearer"))?;
        let token = value
            .strip_prefix("Bearer ")
            .ok_or_else(|| reject(Failure::BearerMissing, "missing bearer"))?;
        let grant = self
            .access
            .get(token)
            .ok_or_else(|| reject(Failure::Unauthorized, "unissued bearer"))?;
        require(
            grant.expires > self.time()?,
            Failure::Unauthorized,
            "expired bearer",
        )?;
        Ok(grant)
    }
    fn bearer(&self, request: &Request, audiences: &[&str], permission: &str) -> Result<()> {
        let grant = self.bearer_grant(request)?;
        require(
            audiences.contains(&grant.selection.audience()?.as_str()),
            Failure::Unauthorized,
            "wrong bearer audience",
        )?;
        require(
            self.permissions(&grant.selection)?
                .iter()
                .any(|p| p == permission),
            Failure::Forbidden,
            "insufficient bearer permission",
        )?;
        Ok(())
    }
    fn nonce(&mut self, value: &str) -> Result<()> {
        let expires = self
            .nonces
            .remove(value)
            .ok_or_else(|| reject(Failure::InvalidGrant, "unknown or reused nonce"))?;
        require(
            expires > self.time()?,
            Failure::InvalidGrant,
            "expired nonce",
        )?;
        Ok(())
    }
    pub(crate) fn proof(&self, compact: &str, expected: Proof<'_>) -> Result<Value> {
        let (header, payload) = inspect_jwt(compact)?;
        match (field(&header, "alg")?, expected) {
            ("RS256", Proof::Rsa(key)) => verify_rsa(compact, key),
            ("HS256", Proof::Session) => {
                let secret = self
                    .prts
                    .get(field(&payload, "refresh_token")?)
                    .ok_or_else(|| reject(Failure::InvalidGrant, "unknown PRT"))?;
                {
                    require(
                        secret.expires > self.time()?,
                        Failure::InvalidGrant,
                        "expired PRT",
                    )?;
                    verify_session_proof(compact, &secret.secret)
                }
            }
            _ => Err(reject(Failure::InvalidGrant, "unsupported proof algorithm")),
        }
    }
    fn prt(&mut self) -> Result<Value> {
        self.prt_with_amr(vec!["ngcmfa".into()])
    }
    fn prt_with_amr(&mut self, amr: Vec<String>) -> Result<Value> {
        self.prt_with_session(amr, random::<32>()?.to_vec())
    }
    fn prt_with_session(&mut self, amr: Vec<String>, secret: Vec<u8>) -> Result<Value> {
        let transport = self
            .transport
            .as_ref()
            .ok_or_else(|| reject(Failure::InvalidRequest, "missing transport key"))?;
        let handle = handle()?;
        let wrapped = session_jwe(&secret, transport)?;
        self.prts.insert(
            handle.clone(),
            Prt {
                amr,
                secret,
                expires: self.time()? + 86400,
            },
        );
        self.event("prt_issued")?;
        Ok(
            json!({"token_type":"Bearer","expires_in":"86400","ext_expires_in":"0",
            "expires_on":(self.time()?+86400).to_string(),"refresh_token":handle,"refresh_token_expires_in":86400,
            "session_key_jwe":wrapped,"id_token":self.jwt(&self.identity("29d9ed98-a469-4536-ade2-f981bc1d605e")?)?,"device_tenant_id":self.config.tenant,
            "client_info":url64(&serde_json::to_vec(&json!({"uid":self.config.oid,"utid":self.config.tenant}))?)}),
        )
    }
    fn code(&mut self, mut selection: Selection) -> Result<String> {
        self.validate_authorization(&selection)?;
        let code = handle()?;
        let mut url = Url::parse(&selection.redirect)?;
        url.query_pairs_mut().append_pair("code", &code);
        if let Some(state) = &selection.state {
            url.query_pairs_mut().append_pair("state", state);
        }
        // Entra includes a session_state even when the client omitted state.
        // This identifies this authorization session; check-session/logout
        // endpoints remain separate, unsupported integrations.
        let session_state = if let Some(value) = &selection.session_state {
            value.clone()
        } else {
            let mut bytes = random::<16>()?;
            bytes[6] = (bytes[6] & 0x0f) | 0x40;
            bytes[8] = (bytes[8] & 0x3f) | 0x80;
            let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
            format!(
                "{}-{}-{}-{}-{}",
                &hex[..8],
                &hex[8..12],
                &hex[12..16],
                &hex[16..20],
                &hex[20..]
            )
        };
        url.query_pairs_mut()
            .append_pair("session_state", &session_state);
        selection.session_state = Some(session_state);
        self.codes.insert(
            code,
            Grant {
                selection,
                expires: self.time()? + 300,
            },
        );
        Ok(url.into())
    }
    pub fn dispatch(&mut self, request: &Request) -> Result<Reply> {
        ensure!(
            !self.storage_faulted,
            "persistent storage failed; restart after repairing storage"
        );
        let result = self.dispatch_inner(request);
        if let Err(error) = self.checkpoint() {
            self.storage_faulted = true;
            return Err(error);
        }
        match result {
            Ok(mut reply) => {
                reply
                    .headers
                    .push(("Cache-Control".into(), "no-store".into()));
                reply.headers.push(("Pragma".into(), "no-cache".into()));
                reply
                    .headers
                    .push(("X-Content-Type-Options".into(), "nosniff".into()));
                Ok(reply)
            }
            Err(error) => {
                // Diagnostics stay on the server. Responses use Failure, so
                // rewording a message cannot change the status or OAuth code.
                // Library errors that are not protocol failures stay 400.
                eprintln!("Entra request rejected: {error:#}");
                let failure = protocol_failure(&error);
                let path = request.target.split('?').next().unwrap_or("");
                if failure.is_some_and(Failure::unexpected) {
                    self.event("unexpected_request")?;
                }
                let graph = path.starts_with("/v1.0/") || path.starts_with("/beta/");
                if let Some(reply) = browser::navigation_error(request, path, failure) {
                    return Ok(reply);
                }
                if graph {
                    let status = failure.map(|kind| kind.status(true)).unwrap_or(400);
                    let code = failure
                        .map(|kind| kind.graph_code())
                        .unwrap_or("BadRequest");
                    let mut reply = Reply::json(json!({"error": {
                        "code": code,
                        "message": "Request rejected"
                    }}))?;
                    reply.status = status;
                    if status == 401 {
                        reply
                            .headers
                            .push(("WWW-Authenticate".into(), "Bearer".into()));
                    }
                    return Ok(reply);
                }
                let mut reply = Reply::rejected(90014)?;
                reply.status = failure.map(|kind| kind.status(false)).unwrap_or(400);
                let code = failure
                    .map(|kind| kind.oauth_error())
                    .unwrap_or("invalid_grant");
                let mut body: Value = serde_json::from_slice(&reply.body)?;
                body["error"] = json!(code);
                reply.body = serde_json::to_vec(&body)?;
                if reply.status == 401 {
                    reply
                        .headers
                        .push(("WWW-Authenticate".into(), "Bearer".into()));
                }
                Ok(reply)
            }
        }
    }
    fn dispatch_inner(&mut self, request: &Request) -> Result<Reply> {
        self.expire()?;
        let url = Url::parse(&format!("https://request.invalid{}", request.target))?;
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
        let host = service_authority(parameter(&request.headers, "host")?)?;
        require(
            self.config.hosts.iter().any(|value| {
                service_authority(value).is_ok_and(|expected| {
                    expected.host_str() == host.host_str()
                        && expected.port_or_known_default() == host.port_or_known_default()
                })
            }),
            Failure::NotFound,
            "unknown host",
        )?;
        let login = format!("https://{}", self.config.hosts[0]);
        let drs = format!("https://{}", self.config.hosts[1]);
        let graph_url = format!("https://{}", self.config.hosts[2]);
        let segments: Vec<_> = path.split('/').collect();
        if segments.get(2).is_some_and(|part| {
            matches!(
                part.to_ascii_lowercase().as_str(),
                "oauth2" | "v2.0" | "discovery"
            )
        }) {
            let tenant = segments.get(1).copied().unwrap_or("");
            require(
                (tenant.eq_ignore_ascii_case("common")
                    || tenant.eq_ignore_ascii_case("organizations"))
                    || tenant.eq_ignore_ascii_case(&self.config.tenant)
                    || tenant.eq_ignore_ascii_case(&self.config.domain),
                Failure::NotFound,
                "unknown authority tenant",
            )?;
        }
        let lower = path.to_ascii_lowercase();
        // Read-only exceptions are explicit. New/unrecognized routes default
        // to checkpointing, so forgetting a mutating path cannot lose state.
        let read_only = (request.method == "GET"
            && (lower == "/"
                || matches!(
                    path,
                    "/common/browser/sign-in.js" | "/common/browser/sign-in.css"
                )
                || lower.ends_with("/.well-known/openid-configuration")
                || lower.ends_with("/discovery/v2.0/keys")
                || lower.ends_with("/discovery/keys")
                || lower.ends_with("/openid/userinfo")
                || lower.starts_with("/v1.0/")
                || lower.starts_with("/beta/")
                || lower == "/odc/v2.1/federationprovider"
                || lower.contains("/userrealm/")
                || lower.ends_with("/userrealm")))
            || (request.method == "POST" && lower == "/common/getcredentialtype");
        if !read_only {
            self.mark_dirty();
        }
        if let Some(reply) = self.graph_route(request, path, &query, &data)? {
            return Ok(reply);
        }
        if let Some(reply) = self.oauth_route(request, path, &query, &form)? {
            return Ok(reply);
        }
        match (request.method.as_str(), path) {
            ("GET", "/common/browser/sign-in.js" | "/common/browser/sign-in.css")
                if host == self.config.hosts[0] =>
            {
                Ok(browser::asset(path))
            }
            ("POST", "/common/browser/cancel") if host == self.config.hosts[0] => {
                self.cancel_browser(&form)
            }
            ("GET", "/") => Reply::json(json!({})),
            ("GET", "/odc/v2.1/federationProvider") => {
                require(
                    parameter(&query, "domain")? == self.config.domain,
                    Failure::InvalidGrant,
                    "unknown domain",
                )?;
                self.event("discovery")?;
                Reply::json(
                    json!({"tenantId":self.config.tenant,"authority_host":self.config.hosts[0],"graph":graph_url}),
                )
            }
            ("GET", p) if p.starts_with("/EnrollmentServer/nonce/") => {
                self.bearer(request, DRS_AUDIENCES, "user_impersonation")?;
                require(
                    p == format!("/EnrollmentServer/nonce/{}/", self.config.tenant),
                    Failure::NotFound,
                    "unknown nonce tenant",
                )?;
                require(
                    self.nonces.len() < MAX_PENDING_ANONYMOUS,
                    Failure::InvalidGrant,
                    "too many challenges",
                )?;
                let nonce = handle()?;
                self.nonces.insert(nonce.clone(), self.time()? + 300);
                Reply::json(json!({"Value":nonce}))
            }
            ("GET", p) if p.ends_with("/Discover") => {
                self.bearer(request, DRS_AUDIENCES, "user_impersonation")?;
                Reply::json(
                    json!({"DeviceJoinService":{"JoinEndpoint":format!("{drs}/EnrollmentServer/device/"),"ServiceVersion":"2.0"},
                    "KeyProvisioningService":{"KeyProvisionEndpoint":format!("{drs}/EnrollmentServer/key/"),"ServiceVersion":"1.0"}}),
                )
            }
            ("GET", p) if p.to_lowercase().ends_with("/authorize") => {
                if query.contains_key("fido") {
                    return self.fido_challenge(&query);
                }
                let mut selection = Selection::from_query(&query)?;
                self.validate_authorization(&selection)?;
                require(
                    selection
                        .challenge_method
                        .as_deref()
                        .is_none_or(|v| v == "S256"),
                    Failure::InvalidGrant,
                    "unsupported PKCE method",
                )?;
                require(
                    selection.challenge.is_none()
                        || selection.challenge_method.as_deref() == Some("S256"),
                    Failure::InvalidGrant,
                    "S256 PKCE required",
                )?;
                if let Some(challenge) = &selection.challenge {
                    require(
                        valid_pkce_challenge(challenge),
                        Failure::InvalidGrant,
                        "invalid S256 challenge",
                    )?;
                } else {
                    require(
                        selection.challenge_method.is_none(),
                        Failure::InvalidGrant,
                        "PKCE method requires a challenge",
                    )?;
                }
                let browser = request.headers.get("accept").is_some_and(|accept| {
                    accept
                        .split(',')
                        .any(|part| part.trim().split(';').next() == Some("text/html"))
                });
                if browser {
                    require(
                        host == self.config.hosts[0],
                        Failure::NotFound,
                        "unknown login host",
                    )?;
                    require(
                        query.get("response_type").is_none_or(|v| v == "code")
                            && query.get("response_mode").is_none_or(|v| v == "query"),
                        Failure::InvalidRequest,
                        "browser sign-in requires a query-mode code response",
                    )?;
                }
                let cookie_proofs: Vec<_> = request
                    .headers
                    .get("cookie")
                    .map(String::as_str)
                    .unwrap_or("")
                    .split(';')
                    .filter_map(|cookie| cookie.trim().split_once('='))
                    // RFC 6265 names are case-sensitive. These are the two
                    // explicit Microsoft-documented/client-observed spellings.
                    .filter(|(name, _)| {
                        matches!(
                            *name,
                            "x-ms-refreshtokencredential" | "x-ms-RefreshTokenCredential"
                        )
                    })
                    .map(|(_, value)| value)
                    .collect();
                require(
                    cookie_proofs.len() <= 1,
                    Failure::InvalidRequest,
                    "ambiguous PRT cookies",
                )?;
                let cookie_proof = cookie_proofs.first().copied();
                let header_proof = request
                    .headers
                    .get("x-ms-refreshtokencredential")
                    .map(String::as_str);
                require(
                    !matches!((header_proof, cookie_proof), (Some(header), Some(cookie)) if header != cookie),
                    Failure::InvalidRequest,
                    "conflicting PRT credentials",
                )?;
                let prompt = query.get("prompt").map(String::as_str);
                let interactive = browser && matches!(prompt, Some("login" | "select_account"));
                if let Some(proof) = header_proof.or(cookie_proof).filter(|_| !interactive) {
                    let payload = self.proof(proof, Proof::Session)?;
                    selection.amr = self
                        .prts
                        .get(field(&payload, "refresh_token")?)
                        .ok_or_else(|| reject(Failure::InvalidGrant, "unknown PRT"))?
                        .amr
                        .clone();
                    require(
                        !selection.force_mfa || has_mfa(&selection.amr),
                        Failure::InteractionRequired,
                        "PRT lacks MFA",
                    )?;
                    self.nonce(field(&payload, "request_nonce")?)?;
                    // Browser PRT cookies may arrive without a device header.
                    // If supplied, the header must prove the registered RSA key.
                    if let Some(proof) = request.headers.get("x-ms-devicecredential") {
                        self.proof(
                            proof,
                            Proof::Rsa(self.device.as_ref().ok_or_else(|| {
                                reject(Failure::InvalidGrant, "unregistered device")
                            })?),
                        )?;
                    }
                    return Ok(Reply::redirect(self.code(selection)?));
                }
                if browser && prompt == Some("none") {
                    return browser::error_redirect(&selection, "login_required");
                }
                require(
                    self.sessions.len() < MAX_PENDING_ANONYMOUS,
                    Failure::InvalidGrant,
                    "too many login sessions",
                )?;
                let session = handle()?;
                let login_session = LoginSession {
                    browser,
                    flow: handle()?,
                    context: handle()?,
                    canary: handle()?,
                    selection,
                    expires: self.time()? + 300,
                };
                let hint = query
                    .get("login_hint")
                    .filter(|_| prompt != Some("select_account"));
                let reply =
                    login_session.sign_in_page(&login, &session, hint.map(String::as_str), None)?;
                self.sessions.insert(session, login_session);
                Ok(reply)
            }
            ("POST", p) if p.ends_with("/GetCredentialType") => self.credential_type(&data),
            ("POST", p) if p.starts_with("/common/sspr/") => {
                let payload = if data.is_null() {
                    let mut v = serde_json::to_value(&form)?;
                    v["Ctx"] = json!(form.get("ctx"));
                    v["FlowToken"] = json!(form.get("flowToken"));
                    v
                } else {
                    data
                };
                self.password_change(p, &payload)
            }
            ("POST", "/common/GetOneTimeCode") => self.remote_ngc_begin(request, &data),
            ("POST", "/common/GetSessionState") => self.remote_ngc_poll(request, &data, &query),
            ("POST", "/common/login") if form.contains_key("psRNGCSLK") => {
                self.remote_ngc_login(&form)
            }
            ("POST", "/common/fido") => self.fido_challenge(&form),
            ("POST", "/common/SAS/BeginAuth") => self.begin_auth(request, &data),
            ("POST", "/common/SAS/EndAuth") => self.end_auth(request, &data),
            ("GET", "/common/SAS/EndAuth") => self.poll_auth(request, &query),
            ("POST", "/common/SAS/ProcessAuth") => self.process_auth(&form),
            ("POST", "/common/login") if form.contains_key("wresult") => {
                self.federated_login(&form)
            }
            ("POST", "/common/login") if form.contains_key("assertion") => self.fido_login(&form),
            ("POST", "/common/login") if form.contains_key("passwd") => self.password_login(&form),
            ("POST", "/common/login") => {
                let id = parameter(&form, "hpgrequestid")?.to_string();
                let mut session = self
                    .sessions
                    .remove(&id)
                    .ok_or_else(|| reject(Failure::InvalidGrant, "unknown login session"))?;
                require(
                    parameter(&form, "flowToken")? == session.flow
                        && parameter(&form, "ctx")? == session.context
                        && parameter(&form, "canary")? == session.canary,
                    Failure::InvalidGrant,
                    "login state mismatch",
                )?;
                require(
                    parameter(&form, "login")?.eq_ignore_ascii_case(&self.config.user)
                        && parameter(&form, "loginfmt")?.eq_ignore_ascii_case(&self.config.user),
                    Failure::InvalidGrant,
                    "unknown user",
                )?;
                require(
                    self.authentication.policy.tap_passwordless,
                    Failure::InvalidGrant,
                    "TAP is restricted to post-password step-up",
                )?;
                if !self.verify_tap(parameter(&form, "accesspass")?)? {
                    self.event("tap_rejected")?;
                    if session.browser {
                        return self.retry_browser_login(id, session, &form);
                    }
                    let mut url = Url::parse(&session.selection.redirect)?;
                    url.query_pairs_mut()
                        .append_pair("error", "access_denied")
                        .append_pair("error_description", "AADSTS50126: Invalid TAP");
                    if let Some(state) = &session.selection.state {
                        url.query_pairs_mut().append_pair("state", state);
                    }
                    return Ok(Reply::redirect(url.into()));
                }
                self.event("tap_accepted")?;
                session.selection.amr = vec!["tap".into(), "mfa".into()];
                self.finish_login(id, session)
            }
            ("POST", p) if p.to_lowercase().ends_with("/token") => self.token_request(&form),
            ("POST", "/EnrollmentServer/device/") => {
                self.bearer(request, DRS_AUDIENCES, "user_impersonation")?;
                let csr = X509Req::from_der(&unb64(field(&data["CertificateRequest"], "Data")?)?)?;
                let public = csr.public_key()?;
                require(csr.verify(&public)?, Failure::InvalidGrant, "invalid CSR")?;
                self.transport = Some(rsa_blob(field(&data, "TransportKey")?)?);
                let cert = certificate(
                    &public,
                    Some(&self.ca),
                    &self.ca_key,
                    &self.config.device,
                    false,
                    &[],
                )?;
                self.device = Some(public);
                self.event("device_joined")?;
                Reply::json(json!({"Certificate":{"RawBody":b64(&cert.to_der()?)}}))
            }
            ("POST", "/EnrollmentServer/key/") => {
                self.bearer(request, DRS_AUDIENCES, "user_impersonation")?;
                require(
                    has_mfa(&self.bearer_grant(request)?.selection.amr),
                    Failure::Forbidden,
                    "Hello provisioning requires MFA",
                )?;
                self.hello = Some(rsa_blob(field(&data, "kngc")?)?);
                self.event("hello_registered")?;
                Reply::json(json!({}))
            }
            ("GET", p) if p.starts_with("/v1.0/") => {
                let decoded = percent_encoding::percent_decode_str(p).decode_utf8()?;
                let parts: Vec<_> = decoded.split('/').collect();
                let route = match parts.as_slice() {
                    ["", "v1.0", "me"] => Some((None, false)),
                    ["", "v1.0", "me", "memberOf"] => Some((None, true)),
                    ["", "v1.0", "users", principal] => Some((Some(*principal), false)),
                    ["", "v1.0", "users", principal, "memberOf"] => Some((Some(*principal), true)),
                    // TODO: implement the remaining Graph routes and properties.
                    _ => None,
                };
                let Some((principal, groups)) = route else {
                    // Authenticate before answering 404 so a missing token is
                    // not reported as an unknown route.
                    let grant = self.bearer_grant(request)?;
                    require(
                        GRAPH_AUDIENCES.contains(&grant.selection.audience()?.as_str()),
                        Failure::Unauthorized,
                        "wrong bearer audience",
                    )?;
                    return Err(reject(Failure::NotFound, "TODO: unsupported Graph route"));
                };
                self.bearer(
                    request,
                    GRAPH_AUDIENCES,
                    if groups {
                        "GroupMember.Read.All"
                    } else {
                        "User.Read"
                    },
                )?;
                if principal.is_some_and(|id| {
                    id != self.config.oid && !id.eq_ignore_ascii_case(&self.config.user)
                }) {
                    let mut reply = Reply::json(
                        json!({"error":{"code":"Request_ResourceNotFound","message":"User not found"}}),
                    )?;
                    reply.status = 404;
                    return Ok(reply);
                }
                if groups {
                    self.event("groups_read")?;
                    let mut memberships = self.config.extra_groups.clone();
                    memberships.push((self.config.group.clone(), self.config.group_name.clone()));
                    let start = query
                        .get("$skiptoken")
                        .map(|v| v.parse::<usize>())
                        .transpose()?
                        .unwrap_or(0);
                    require(
                        start <= memberships.len(),
                        Failure::InvalidGrant,
                        "invalid page cursor",
                    )?;
                    let end = start
                        .saturating_add(self.config.group_page_size)
                        .min(memberships.len());
                    let page: Vec<Value> = memberships[start..end].iter().map(|(id, name)| {
                        json!({"@odata.type":"#microsoft.graph.group","id":id,"displayName":name,"securityEnabled":true})
                    }).collect();
                    let mut result = json!({"value":page});
                    if end < memberships.len() {
                        let mut next = Url::parse(&format!("{graph_url}{p}"))?;
                        for (key, value) in &query {
                            if key != "$skiptoken" {
                                next.query_pairs_mut().append_pair(key, value);
                            }
                        }
                        next.query_pairs_mut()
                            .append_pair("$skiptoken", &end.to_string());
                        result["@odata.nextLink"] = json!(next.as_str());
                    }
                    Reply::json(result)
                } else {
                    Reply::json(self.graph_user())
                }
            }
            // TODO: implement the remaining Entra endpoints.
            _ => Err(reject(
                Failure::UnsupportedEndpoint,
                "TODO: unsupported Entra endpoint",
            )),
        }
    }
    fn token_request(&mut self, form: &HashMap<String, String>) -> Result<Reply> {
        let login = format!("https://{}", self.config.hosts[0]);
        // `dispatch_inner` already dropped expired artifacts.
        let grant = parameter(form, "grant_type")?;
        require(
            form.get("token_type").is_none_or(|kind| kind == "Bearer")
                && !form.contains_key("req_cnf")
                && !form.contains_key("requested_token_use"),
            Failure::UnsupportedGrant,
            "unsupported token/proof purpose",
        )?;
        require(
            form.get("prt_protocol_version")
                .is_none_or(|version| version == "3.0"),
            Failure::UnsupportedGrant,
            "unsupported PRT protocol version",
        )?;
        if form
            .get("client_id")
            .is_some_and(|id| self.is_confidential(id))
        {
            self.authenticate_confidential(form)?;
        }
        if grant == "srv_challenge" {
            require(
                self.nonces.len() < MAX_PENDING_ANONYMOUS,
                Failure::InvalidGrant,
                "too many challenges",
            )?;
            let nonce = handle()?;
            self.nonces.insert(nonce.clone(), self.time()? + 300);
            return Reply::json(json!({"Nonce":nonce}));
        }
        match grant {
            "password" => self.password_grant(form),
            "client_credentials" => self.application_token(form),
            "urn:ietf:params:oauth:grant-type:device_code" | "device_code" => {
                self.device_token(form)
            }
            "authorization_code" => {
                let selection = self
                    .codes
                    .remove(parameter(form, "code")?)
                    .ok_or_else(|| reject(Failure::InvalidGrant, "unknown or reused code"))?
                    .selection;
                require(
                    parameter(form, "client_id")? == selection.client,
                    Failure::InvalidGrant,
                    "code client mismatch",
                )?;
                require(
                    parameter(form, "redirect_uri")? == selection.redirect,
                    Failure::InvalidGrant,
                    "code redirect mismatch",
                )?;
                if let Some(challenge) = &selection.challenge {
                    let verifier = parameter(form, "code_verifier")?;
                    require(
                        valid_pkce_verifier(verifier),
                        Failure::InvalidGrant,
                        "invalid PKCE verifier",
                    )?;
                    require(
                        url64(&openssl::sha::sha256(verifier.as_bytes())) == *challenge,
                        Failure::InvalidGrant,
                        "PKCE verification failed",
                    )?;
                }
                Reply::json(self.token(&selection)?)
            }
            "refresh_token" => {
                let original = self
                    .refresh
                    .get(parameter(form, "refresh_token")?)
                    .ok_or_else(|| reject(Failure::InvalidGrant, "unknown refresh token"))?
                    .selection
                    .clone();
                let client = parameter(form, "client_id")?;
                require(
                    !client.is_empty() && client == original.client,
                    Failure::InvalidGrant,
                    "refresh client mismatch",
                )?;
                let selection = refreshed_selection(&original, form, client)?;
                Reply::json(self.token(&selection)?)
            }
            "urn:ietf:params:oauth:grant-type:jwt-bearer" => {
                let v3 = form.get("prt_protocol_version").map(String::as_str) == Some("3.0");
                let (_, unverified) = inspect_jwt(parameter(form, "request")?)?;
                let renewal = unverified
                    .get("refresh_token")
                    .and_then(Value::as_str)
                    .is_some_and(|token| self.prts.contains_key(token));
                let key = if v3 || renewal {
                    Proof::Session
                } else {
                    Proof::Rsa(
                        self.device
                            .as_ref()
                            .ok_or_else(|| reject(Failure::InvalidGrant, "unregistered device"))?,
                    )
                };
                let payload = self.proof(parameter(form, "request")?, key)?;
                require(
                    !payload.as_object().is_some_and(|object| {
                        ["cert_token_use", "csr", "req_cnf", "token_type"]
                            .iter()
                            .any(|field| object.contains_key(*field))
                    }),
                    Failure::UnsupportedGrant,
                    "unsupported signed token/proof purpose",
                )?;
                self.nonce(field(&payload, "request_nonce")?)?;
                if let Some(assertion) = payload.get("assertion").and_then(Value::as_str) {
                    let assertion = self.proof(
                        assertion,
                        Proof::Rsa(self.hello.as_ref().ok_or_else(|| {
                            reject(Failure::InvalidGrant, "unregistered Hello key")
                        })?),
                    )?;
                    require(
                        field(&assertion, "iss")?.eq_ignore_ascii_case(&self.config.user),
                        Failure::InvalidGrant,
                        "Hello identity mismatch",
                    )?;
                    require(
                        field(&assertion, "aud")? == "common"
                            && assertion["exp"]
                                .as_u64()
                                .is_some_and(|exp| self.time().is_ok_and(|time| exp > time)),
                        Failure::InvalidGrant,
                        "expired Hello assertion",
                    )?;
                    self.nonce(field(&assertion, "request_nonce")?)?;
                    self.event("hello_authenticated")?;
                    return Reply::json(self.prt()?);
                }
                let refresh = field(&payload, "refresh_token")?;
                if form.get("prt_protocol_version").map(String::as_str) == Some("3.0") {
                    require(
                        field(&payload, "aud")?
                            == format!("{login}/{}/oauth2/v2.0/token", self.config.tenant)
                            && field(&payload, "iss")? == "29d9ed98-a469-4536-ade2-f981bc1d605e"
                            && field(&payload, "grant_type")? == "refresh_token",
                        Failure::InvalidGrant,
                        "invalid PRT v3 audience, issuer or grant",
                    )?;
                    require(
                        payload["exp"]
                            .as_u64()
                            .is_some_and(|exp| self.time().is_ok_and(|time| exp > time))
                            && payload["nbf"]
                                .as_u64()
                                .is_some_and(|nbf| self.time().is_ok_and(|time| nbf <= time + 300)),
                        Failure::InvalidGrant,
                        "expired or premature PRT v3 proof",
                    )?;
                    let secret = self
                        .prts
                        .get(refresh)
                        .ok_or_else(|| reject(Failure::InvalidGrant, "unknown PRT"))?
                        .secret
                        .clone();
                    let selection = Selection {
                        amr: self
                            .prts
                            .get(refresh)
                            .map(|prt| prt.amr.clone())
                            .unwrap_or_default(),
                        scope: field(&payload, "scope")?.into(),
                        client: field(&payload, "client_id")?.into(),
                        resource: payload
                            .get("resource")
                            .and_then(Value::as_str)
                            .unwrap_or(GRAPH)
                            .into(),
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
                if renewal {
                    require(
                        field(&payload, "iss")? == "aad:brokerplugin"
                            && (payload
                                .get("aud")
                                .and_then(Value::as_str)
                                .is_some_and(|aud| aud == self.config.hosts[0])
                                || (payload.get("aud").is_none()
                                    && payload
                                        .get("previous_refresh_token")
                                        .and_then(Value::as_str)
                                        == Some(refresh)))
                            && field(&payload, "grant_type")? == "refresh_token"
                            && field(&payload, "client_id")?
                                == "38aa3b87-a06d-4817-b275-7a316988d93b",
                        Failure::InvalidGrant,
                        "invalid PRT renewal binding",
                    )?;
                    require(
                        field(&payload, "scope")?
                            .split_whitespace()
                            .any(|scope| scope == "aza"),
                        Failure::InvalidScope,
                        "PRT renewal requires aza scope",
                    )?;
                    let amr = self
                        .prts
                        .get(refresh)
                        .ok_or_else(|| reject(Failure::InvalidGrant, "unknown PRT"))?
                        .amr
                        .clone();
                    let secret = self
                        .prts
                        .get(refresh)
                        .ok_or_else(|| reject(Failure::InvalidGrant, "unknown PRT"))?
                        .secret
                        .clone();
                    let result = self.prt_with_session(amr, secret.clone())?;
                    // Non-v3 broker response is encrypted with the existing session
                    // key, while the replacement preserves the broker session key.
                    let context = random::<24>()?;
                    return Ok(Reply::text(
                        legacy_prt_response(&serde_json::to_vec(&result)?, &secret, &context)?,
                        "text/plain",
                    ));
                }
                let original = self
                    .refresh
                    .get(refresh)
                    .ok_or_else(|| {
                        reject(Failure::InvalidGrant, "unknown enrollment refresh token")
                    })?
                    .selection
                    .clone();
                let client = field(&payload, "client_id")?;
                require(
                    client == original.client,
                    Failure::InvalidGrant,
                    "enrollment refresh client mismatch",
                )?;
                require(
                    self.client(client)?.allow_prt,
                    Failure::InvalidGrant,
                    "client cannot bootstrap a PRT",
                )?;
                require(
                    resource_id(&original.audience()?) == DRS_AUDIENCES[0],
                    Failure::InvalidGrant,
                    "enrollment refresh requires a DRS grant",
                )?;
                Reply::json(self.prt_with_amr(original.amr)?)
            }
            // TODO: implement the remaining OAuth/Entra grant types.
            _ => Err(reject(Failure::UnsupportedGrant, "TODO: unsupported grant")),
        }
    }
}

/// Build the selection for a refresh.
///
/// Omitting both `scope` and `resource` keeps the original grant. A new scope
/// replaces the original scope. A new resource without a scope keeps the
/// original scope when it already targets that resource, and otherwise drops
/// the qualified scope so the audience and consent follow the new resource.
/// Supplying both rejects a qualified scope whose audience is a different resource.
fn refreshed_selection(
    original: &Selection,
    form: &HashMap<String, String>,
    client: &str,
) -> Result<Selection> {
    let resource = form.get("resource");
    let scope = form.get("scope");
    let mut selection = match (resource, scope) {
        (None, None) => Selection {
            resource: original.resource.clone(),
            scope: original.scope.clone(),
            client: client.to_string(),
            ..Default::default()
        },
        (None, Some(scope)) => Selection {
            resource: original.resource.clone(),
            scope: scope.clone(),
            client: client.to_string(),
            ..Default::default()
        },
        (Some(resource), None) => {
            let pinned = if original.pins_audience() {
                original.audience()?
            } else {
                original.resource.clone()
            };
            let scope = if resource_id(&pinned) == resource_id(resource) {
                original.scope.clone()
            } else {
                String::new()
            };
            Selection {
                resource: resource.clone(),
                scope,
                client: client.to_string(),
                ..Default::default()
            }
        }
        (Some(resource), Some(scope)) => {
            let selection = Selection {
                resource: resource.clone(),
                scope: scope.clone(),
                client: client.to_string(),
                ..Default::default()
            };
            if selection.pins_audience() {
                require(
                    resource_id(&selection.audience()?) == resource_id(resource),
                    Failure::InvalidGrant,
                    "refresh resource does not match scope",
                )?;
            }
            selection
        }
    };
    selection.amr = original.amr.clone();
    Ok(selection)
}

/// Serve Entra-compatible HTTPS requests, bounded to one MiB per request.
pub fn serve(directory: &Path, port: u16, config: ServerConfig) -> Result<()> {
    serve_with_backend(directory, port, EntraServer::new(directory, config)?)
}
/// Serve an explicitly configured authentication backend, including attached
/// providers and restored persistence, with the standard HTTPS transport.
pub fn serve_with_backend(directory: &Path, port: u16, backend: EntraServer) -> Result<()> {
    let server = Server::https(
        ("0.0.0.0", port),
        SslConfig {
            certificate: fs::read(directory.join("server.pem"))?,
            private_key: fs::read(directory.join("server.key"))?,
        },
    )
    .map_err(|e| anyhow::anyhow!("TLS listener: {e}"))?;
    serve_requests(std::sync::Arc::new(server), backend);
    Ok(())
}

// Read request bodies outside the state lock. One stalled client occupies one
// worker, so the other workers still make progress. Four stalled bodies fill
// the pool: tiny_http does not expose the accepted socket, so this transport
// cannot set a read deadline without abandoning the bound. Disconnected
// bodies fail that request and leave the listener running.
fn serve_requests(server: std::sync::Arc<Server>, backend: EntraServer) {
    let backend = std::sync::Mutex::new(backend);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                for incoming in server.incoming_requests() {
                    handle_incoming(incoming, &backend);
                }
            });
        }
    });
}
fn handle_incoming(mut incoming: tiny_http::Request, backend: &std::sync::Mutex<EntraServer>) {
    let mut body = Vec::new();
    if let Err(error) = incoming
        .as_reader()
        .take(1024 * 1024 + 1)
        .read_to_end(&mut body)
    {
        eprintln!("request body read failed: {error}");
        let _ = incoming.respond(Response::empty(400));
        return;
    }
    if body.len() > 1024 * 1024 {
        let _ = incoming.respond(Response::empty(413));
        return;
    }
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
    let reply = match backend.lock() {
        Ok(mut state) => state.dispatch(&request),
        Err(_) => {
            eprintln!("request state lock poisoned");
            let _ = incoming.respond(Response::empty(503));
            return;
        }
    };
    let reply = match reply {
        Ok(reply) => reply,
        Err(error) => {
            eprintln!("request processing failed: {error}");
            let _ = incoming.respond(Response::empty(500));
            return;
        }
    };
    let mut response = Response::from_data(reply.body).with_status_code(StatusCode(reply.status));
    for (name, value) in reply.headers {
        match Header::from_bytes(name.as_bytes(), value.as_bytes()) {
            Ok(header) => response.add_header(header),
            Err(_) => {
                eprintln!("invalid response header");
                let _ = incoming.respond(Response::empty(500));
                return;
            }
        }
    }
    if let Err(error) = incoming.respond(response) {
        eprintln!("response write failed: {error}");
    }
}

#[cfg(test)]
#[path = "../tests/unit/server.rs"]
mod tests;

#[cfg(test)]
#[path = "../tests/unit/feature_tests.rs"]
mod feature_tests;
