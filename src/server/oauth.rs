//! Discovery, application credentials, revocation and RFC 8628 device authorization.
use super::authentication::Password;
use super::*;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
pub(super) struct ConfidentialClient {
    secret: Password,
    roles: HashMap<String, Vec<String>>,
    #[serde(default)]
    failures: u32,
    #[serde(default)]
    blocked_until: u64,
}
#[derive(Default, Serialize, Deserialize)]
pub(super) struct OAuthState {
    pub user_attributes: Value,
    clients: HashMap<String, ConfidentialClient>,
    #[serde(skip)]
    clients_configured: bool,
    devices: HashMap<String, DeviceAuthorization>,
    pub retired_keys: Vec<(Value, u64)>,
}
#[derive(Serialize, Deserialize)]
struct DeviceAuthorization {
    selection: Selection,
    user_code: String,
    expires: u64,
    last_poll: Option<u64>,
    interval: u64,
    decision: Option<bool>,
}
impl OAuthState {
    pub(super) fn retain_registered_clients(&mut self, live: &mut Self) -> bool {
        let configured = live.clients_configured;
        if configured {
            // An explicitly supplied registry is authoritative, including omissions.
            let mut current = std::mem::take(&mut live.clients);
            for (id, client) in &mut current {
                if let Some(stored) = self.clients.get(id) {
                    client.failures = client.failures.max(stored.failures);
                    client.blocked_until = client.blocked_until.max(stored.blocked_until);
                }
            }
            self.clients = current;
            self.clients_configured = true;
        }
        configured
    }
    pub(super) fn clear_device_authorizations(&mut self) {
        self.devices.clear();
    }
    pub(super) fn expire(&mut self, time: u64) -> bool {
        let before = self.devices.len() + self.retired_keys.len();
        self.devices
            .retain(|_, d| d.expires.saturating_add(300) > time);
        self.retired_keys.retain(|(_, expiry)| *expiry > time);
        before != self.devices.len() + self.retired_keys.len()
    }
}
impl EntraServer {
    pub(super) fn is_confidential(&self, id: &str) -> bool {
        self.oauth.clients.contains_key(id)
    }
    /// Explicitly restore the public-client-only configuration, including across
    /// snapshots. This removes confidential authentication/roles; it does not
    /// disable client IDs otherwise allowed by ServerConfig. To disable a client,
    /// remove it from ServerConfig instead.
    pub fn clear_confidential_clients(&mut self) {
        self.mark_dirty();
        self.oauth.clients_configured = true;
        self.oauth.clients.clear();
    }
    /// Register application permissions separately from delegated user consent.
    /// Five failed secrets impose a persisted five-minute per-client cooldown.
    /// Client IDs are public, so an attacker can deliberately cause this denial
    /// of service. Embedders must enforce source-aware admission/rate limits at
    /// their transport boundary; Request deliberately carries no peer identity.
    pub fn register_confidential_client(
        &mut self,
        id: &str,
        secret: &str,
        roles: HashMap<String, Vec<String>>,
    ) -> Result<()> {
        self.client(id)?;
        ensure!(
            secret.len() >= 16 && roles.values().all(|r| !r.is_empty()),
            "application secret or roles invalid"
        );
        self.mark_dirty();
        self.oauth.clients_configured = true;
        self.oauth.clients.insert(
            id.into(),
            ConfidentialClient {
                secret: Password::new(secret)?,
                roles,
                failures: 0,
                blocked_until: 0,
            },
        );
        Ok(())
    }
    pub(super) fn authenticate_confidential(
        &mut self,
        form: &HashMap<String, String>,
    ) -> Result<()> {
        let time = self.time()?;
        let client = self
            .oauth
            .clients
            .get_mut(parameter(form, "client_id")?)
            .ok_or_else(|| reject(Failure::InvalidClient, "confidential client required"))?;
        require(
            time >= client.blocked_until,
            Failure::InvalidClient,
            "client temporarily blocked",
        )?;
        let valid = form
            .get("client_secret")
            .map(|secret| client.secret.verify(secret))
            .transpose()?
            .unwrap_or(false);
        if valid {
            client.failures = 0;
        } else {
            client.failures += 1;
            if client.failures >= 5 {
                client.blocked_until = time + 300;
                client.failures = 0;
            }
        }
        self.mark_dirty();
        require(valid, Failure::InvalidClient, "invalid client credentials")
    }
    pub(super) fn application_token(&mut self, form: &HashMap<String, String>) -> Result<Reply> {
        // /token authenticates confidential clients once before dispatching a grant.
        let client = self
            .oauth
            .clients
            .get(parameter(form, "client_id")?)
            .ok_or_else(|| reject(Failure::InvalidClient, "confidential client required"))?;
        let selection = Selection {
            client: parameter(form, "client_id")?.into(),
            scope: form.get("scope").cloned().unwrap_or_default(),
            resource: form
                .get("resource")
                .cloned()
                .unwrap_or_else(|| GRAPH.into()),
            ..Default::default()
        };
        require(
            selection.scope.is_empty()
                || selection
                    .scope
                    .split_whitespace()
                    .all(|s| s.ends_with("/.default")),
            Failure::InvalidScope,
            "application flow requires .default",
        )?;
        let audience = selection.audience()?;
        let roles = client
            .roles
            .iter()
            .find(|(r, _)| resource_id(r) == resource_id(&audience))
            .map(|(_, r)| r)
            .ok_or_else(|| reject(Failure::InvalidScope, "unconsented application resource"))?;
        let time = self.time()?;
        let token=self.jwt(&json!({"iss":self.issuer(),"aud":audience,"tid":self.config.tenant,"sub":selection.client,"azp":selection.client,"appid":selection.client,
            "roles":roles,"idtyp":"app","ver":"2.0","iat":time,"nbf":time,"exp":time+3600,"jti":handle()?}))?;
        Reply::json(
            json!({"token_type":"Bearer","expires_in":3600,"ext_expires_in":3600,"access_token":token}),
        )
    }
    pub(super) fn issuer(&self) -> String {
        format!(
            "https://{}/{}/v2.0",
            self.config.hosts[0], self.config.tenant
        )
    }
    fn discovery(&self) -> Result<Reply> {
        let base = format!("https://{}/{}", self.config.hosts[0], self.config.tenant);
        Reply::json(
            json!({"issuer":self.issuer(),"authorization_endpoint":format!("{base}/oauth2/v2.0/authorize"),
            "token_endpoint":format!("{base}/oauth2/v2.0/token"),"jwks_uri":format!("{base}/discovery/v2.0/keys"),
            "userinfo_endpoint":format!("{base}/openid/userinfo"),"device_authorization_endpoint":format!("{base}/oauth2/v2.0/devicecode"),
            "revocation_endpoint":format!("{base}/oauth2/v2.0/revoke"),"response_types_supported":["code"],"response_modes_supported":["query"],
            "subject_types_supported":["public"],"id_token_signing_alg_values_supported":["RS256"],"code_challenge_methods_supported":["S256"],
            "token_endpoint_auth_methods_supported":["none","client_secret_post"],"grant_types_supported":["authorization_code","refresh_token","client_credentials","password","urn:ietf:params:oauth:grant-type:device_code"],
            "scopes_supported":["openid","profile","email","offline_access"],"claims_supported":["sub","iss","aud","exp","iat","nonce","tid","oid","preferred_username","amr"],
            "tenant_region_scope":"NA","cloud_instance_name":self.config.hosts[0]}),
        )
    }
    pub(super) fn jwks(&self) -> Result<Reply> {
        let mut keys = vec![serde_json::to_value(self.signer.public_key_as_jwk()?)?];
        let time = self.time()?;
        keys.extend(
            self.oauth
                .retired_keys
                .iter()
                .filter(|(_, expires)| *expires > time)
                .map(|(key, _)| key.clone()),
        );
        Reply::json(json!({"keys":keys}))
    }
    pub(super) fn password_grant(&mut self, form: &HashMap<String, String>) -> Result<Reply> {
        let id = parameter(form, "client_id")?;
        self.client(id)?;
        require(
            !self.authentication.policy.password_change_required
                && !self.authentication.policy.require_mfa
                && !form.get("amr_values").is_some_and(|v| v.contains("mfa")),
            Failure::InteractionRequired,
            "MFA requires interactive authentication",
        )?;
        require(
            self.verify_password(parameter(form, "username")?, parameter(form, "password")?)?,
            Failure::InvalidGrant,
            "invalid credentials",
        )?;
        let selection = Selection {
            client: id.into(),
            resource: form
                .get("resource")
                .cloned()
                .unwrap_or_else(|| GRAPH.into()),
            scope: form.get("scope").cloned().unwrap_or_default(),
            amr: vec!["pwd".into()],
            ..Default::default()
        };
        Reply::json(self.token(&selection)?)
    }
    fn device_authorization(&mut self, form: &HashMap<String, String>) -> Result<Reply> {
        let id = parameter(form, "client_id")?;
        self.client(id)?;
        if self.oauth.clients.contains_key(id) {
            self.authenticate_confidential(form)?;
        }
        let selection = Selection {
            client: id.into(),
            resource: form
                .get("resource")
                .cloned()
                .unwrap_or_else(|| GRAPH.into()),
            scope: form.get("scope").cloned().unwrap_or_default(),
            force_mfa: self.authentication.policy.require_mfa,
            ..Default::default()
        };
        self.permissions(&selection)?;
        require(
            self.oauth.devices.len() < MAX_PENDING_ANONYMOUS,
            Failure::InvalidGrant,
            "too many device authorizations",
        )?;
        let device_code = handle()?;
        let user_code = loop {
            const ALPHABET: &[u8] = b"BCDFGHJKLMNPQRSTVWXYZ23456789";
            let mut code = String::new();
            while code.len() < 8 {
                let value = random::<1>()?[0] as usize;
                if value < 256 - 256 % ALPHABET.len() {
                    code.push(ALPHABET[value % ALPHABET.len()] as char);
                }
            }
            if !self.oauth.devices.values().any(|d| d.user_code == code) {
                break code;
            }
        };
        self.oauth.devices.insert(
            url64(&openssl::sha::sha256(device_code.as_bytes())),
            DeviceAuthorization {
                selection,
                user_code: user_code.clone(),
                expires: self.time()? + 900,
                last_poll: None,
                interval: 5,
                decision: None,
            },
        );
        let verification = format!("https://{}/common/device", self.config.hosts[0]);
        Reply::json(
            json!({"device_code":device_code,"user_code":user_code,"verification_uri":verification,"verification_url":verification,
            "verification_uri_complete":format!("{verification}?user_code={user_code}"),"expires_in":900,"interval":5,
            "message":format!("Open {verification} and enter {user_code} to sign in.")}),
        )
    }
    /// Embedder approval API: call only after authenticating the resource owner
    /// and displaying the requesting client and scopes. `user_code` is not proof
    /// of authentication. The supplied access token must be an issued user token.
    pub fn decide_device_authorization(
        &mut self,
        user_code: &str,
        bearer: &str,
        approve: bool,
    ) -> Result<()> {
        self.expire()?;
        let grant = self
            .access
            .get(bearer)
            .ok_or_else(|| reject(Failure::Unauthorized, "issued user token required"))?;
        require(
            !self.authentication.policy.require_mfa || has_mfa(&grant.selection.amr),
            Failure::Forbidden,
            "MFA required",
        )?;
        let amr = grant.selection.amr.clone();
        let normalized = user_code.replace('-', "").to_ascii_uppercase();
        let time = self.time()?;
        let device = self
            .oauth
            .devices
            .values_mut()
            .find(|d| d.user_code == normalized && d.expires > time && d.decision.is_none())
            .ok_or_else(|| reject(Failure::InvalidGrant, "invalid or expired user code"))?;
        device.selection.amr = amr;
        device.decision = Some(approve);
        self.mark_dirty();
        Ok(())
    }
    pub(super) fn device_token(&mut self, form: &HashMap<String, String>) -> Result<Reply> {
        let id = parameter(form, "client_id")?;
        self.client(id)?;
        // The v1 Entra device flow predates RFC 8628 and calls this field `code`.
        // Both names retain the same client binding, polling and expiry checks.
        require(
            !matches!((form.get("device_code"), form.get("code")), (Some(a), Some(b)) if a != b),
            Failure::InvalidGrant,
            "conflicting device codes",
        )?;
        let code = form
            .get("device_code")
            .or_else(|| form.get("code"))
            .ok_or_else(|| reject(Failure::InvalidGrant, "missing device code"))?;
        let hash = url64(&openssl::sha::sha256(code.as_bytes()));
        let time = self.time()?;
        let device = self
            .oauth
            .devices
            .get_mut(&hash)
            .ok_or_else(|| reject(Failure::InvalidGrant, "unknown device code"))?;
        require(
            device.selection.client == id,
            Failure::InvalidGrant,
            "device client mismatch",
        )?;
        if time >= device.expires {
            self.oauth.devices.remove(&hash);
            return Self::device_error("expired_token");
        }
        if device
            .last_poll
            .is_some_and(|last| time < last + device.interval)
        {
            device.interval = device.interval.saturating_add(5);
            device.last_poll = Some(time);
            return Self::device_error("slow_down");
        }
        device.last_poll = Some(time);
        match device.decision {
            None => Self::device_error("authorization_pending"),
            Some(false) => {
                self.oauth.devices.remove(&hash);
                Self::device_error("access_denied")
            }
            Some(true) => {
                let d = self
                    .oauth
                    .devices
                    .remove(&hash)
                    .ok_or_else(|| reject(Failure::InvalidGrant, "device code consumed"))?;
                Reply::json(self.token(&d.selection)?)
            }
        }
    }
    fn device_error(code: &str) -> Result<Reply> {
        let mut reply = Reply::json(json!({"error":code,"error_description":code}))?;
        reply.status = 400;
        Ok(reply)
    }
    fn revoke(&mut self, form: &HashMap<String, String>) -> Result<Reply> {
        let client = parameter(form, "client_id")?;
        self.client(client)?;
        if self.oauth.clients.contains_key(client) {
            self.authenticate_confidential(form)?;
        }
        let token = parameter(form, "token")?;
        if self
            .refresh
            .get(token)
            .is_some_and(|g| g.selection.client == client)
        {
            self.refresh.remove(token);
        }
        if self
            .access
            .get(token)
            .is_some_and(|g| g.selection.client == client)
        {
            self.access.remove(token);
        }
        Reply::json(json!({}))
    }
    pub(super) fn oauth_route(
        &mut self,
        request: &Request,
        path: &str,
        query: &HashMap<String, String>,
        form: &HashMap<String, String>,
    ) -> Result<Option<Reply>> {
        let reply = match (request.method.as_str(), path) {
            ("GET", p) if p.ends_with("/.well-known/openid-configuration") => self.discovery()?,
            ("GET", p) if p.ends_with("/discovery/v2.0/keys") || p.ends_with("/discovery/keys") => {
                self.jwks()?
            }
            ("GET", p) if p.ends_with("/discovery/instance") => Reply::json(
                json!({"tenant_discovery_endpoint":format!("https://{}/{}/v2.0/.well-known/openid-configuration",self.config.hosts[0],self.config.tenant),"metadata":[{"preferred_network":self.config.hosts[0],"preferred_cache":self.config.hosts[0],"aliases":[self.config.hosts[0]]}]}),
            )?,
            ("GET", p)
                if p.to_ascii_lowercase().contains("/userrealm/")
                    || p.to_ascii_lowercase().ends_with("/userrealm") =>
            {
                Reply::json(
                    json!({"NameSpaceType":"Managed","account_type":"Managed","DomainName":self.config.domain,"cloud_instance_name":self.config.hosts[0],"federation_protocol":"None"}),
                )?
            }
            ("GET", p) if p.ends_with("/openid/userinfo") => {
                self.bearer_grant(request)?;
                Reply::json(
                    json!({"sub":self.config.oid,"name":self.config.display_name,"preferred_username":self.config.user}),
                )?
            }
            ("POST", p) if p.ends_with("/devicecode") => self.device_authorization(form)?,
            ("POST", p) if p.ends_with("/revoke") => self.revoke(form)?,
            ("GET", "/common/device") => {
                let code = query.get("user_code").cloned().unwrap_or_default();
                // No credential-free approval endpoint: this screen consumes a
                // separately authenticated user bearer and explicit decision.
                Reply::text(
                    format!(
                        "<!doctype html><title>Device sign-in</title><p>Device code: {}</p><p>Sign in through your application, review the client and permissions, then approve this code.</p>",
                        code.replace('&', "&amp;")
                            .replace('<', "&lt;")
                            .replace('>', "&gt;")
                    ),
                    "text/html",
                )
            }
            ("POST", "/common/device") => {
                let token = parameter(&request.headers, "authorization")?
                    .strip_prefix("Bearer ")
                    .ok_or_else(|| reject(Failure::BearerMissing, "missing bearer"))?;
                self.decide_device_authorization(
                    parameter(form, "user_code")?,
                    token,
                    parameter(form, "decision")? == "approve",
                )?;
                Reply::json(json!({"success":true}))?
            }
            _ => return Ok(None),
        };
        Ok(Some(reply))
    }
}
