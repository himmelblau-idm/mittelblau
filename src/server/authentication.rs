//! Local credential verification and the Entra SAS MFA state machine.
//!
//! Enrollment is a trusted embedding API. No unauthenticated management routes
//! are installed. Delivery providers own their SMS/email/voice integrations.
use super::*;
use openssl::{
    memcmp, pkcs5,
    sign::{Signer, Verifier},
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// PBKDF2-HMAC-SHA256 password verifier; plaintext is never retained.
#[derive(Clone, Serialize, Deserialize)]
pub struct Password {
    salt: Vec<u8>,
    digest: Vec<u8>,
}
impl Password {
    pub fn new(password: &str) -> Result<Self> {
        ensure!(!password.is_empty(), "empty password");
        let salt = random::<32>()?.to_vec();
        let mut digest = vec![0; 32];
        pkcs5::pbkdf2_hmac(
            password.as_bytes(),
            &salt,
            600_000,
            MessageDigest::sha256(),
            &mut digest,
        )?;
        Ok(Self { salt, digest })
    }
    pub fn verify(&self, password: &str) -> Result<bool> {
        let mut digest = [0; 32];
        pkcs5::pbkdf2_hmac(
            password.as_bytes(),
            &self.salt,
            600_000,
            MessageDigest::sha256(),
            &mut digest,
        )?;
        Ok(self.digest.len() == digest.len() && memcmp::eq(&digest, &self.digest))
    }
}

/// RFC 6238 SHA-1 TOTP, six digits and a 30-second period. Secrets are raw bytes.
#[derive(Clone, Serialize, Deserialize)]
pub struct Totp {
    secret: Vec<u8>,
    last_step: Option<u64>,
}
impl Totp {
    pub fn new(secret: &[u8]) -> Result<Self> {
        ensure!(secret.len() >= 20, "TOTP secret requires at least 160 bits");
        Ok(Self {
            secret: secret.into(),
            last_step: None,
        })
    }
    fn code(&self, step: u64) -> Result<String> {
        let key = PKey::hmac(&self.secret)?;
        let mut signer = Signer::new(MessageDigest::sha1(), &key)?;
        signer.update(&step.to_be_bytes())?;
        let mac = signer.sign_to_vec()?;
        let offset = (mac[19] & 0xf) as usize;
        let value = u32::from_be_bytes(mac[offset..offset + 4].try_into()?) & 0x7fff_ffff;
        Ok(format!("{:06}", value % 1_000_000))
    }
    pub(super) fn verify(&mut self, code: &str, time: u64) -> Result<bool> {
        if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
            return Ok(false);
        }
        let step = time / 30;
        for candidate in [step, step.saturating_sub(1), step + 1] {
            if self.last_step.is_none_or(|last| candidate > last)
                && memcmp::eq(self.code(candidate)?.as_bytes(), code.as_bytes())
            {
                self.last_step = Some(candidate);
                return Ok(true);
            }
        }
        Ok(false)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct TemporaryAccessPass {
    id: String,
    created: u64,
    last_used: Option<u64>,
    digest: Vec<u8>,
    pub starts: u64,
    pub expires: u64,
    pub single_use: bool,
    used: bool,
}
impl TemporaryAccessPass {
    pub fn new(value: &str, starts: u64, expires: u64, single_use: bool) -> Result<Self> {
        ensure!(
            value.len() >= 8 && expires > starts,
            "invalid TAP lifetime or length"
        );
        Ok(Self {
            id: handle()?,
            created: now()?,
            last_used: None,
            digest: openssl::sha::sha256(value.as_bytes()).to_vec(),
            starts,
            expires,
            single_use,
            used: false,
        })
    }
    pub(super) fn id(&self) -> &str {
        &self.id
    }
    pub(super) fn metadata(&self, time: u64) -> Result<Value> {
        let format = |timestamp: u64| -> Result<String> {
            Ok(
                time::OffsetDateTime::from_unix_timestamp(timestamp.try_into()?)?
                    .format(&time::format_description::well_known::Rfc3339)?,
            )
        };
        Ok(
            json!({"@odata.type":"#microsoft.graph.temporaryAccessPassAuthenticationMethod","id":self.id,
            "temporaryAccessPass":Value::Null,"createdDateTime":format(self.created)?,"startDateTime":format(self.starts)?,
            "lastUsedDateTime":self.last_used.map(format).transpose()?,"isUsableOnce":self.single_use,"isUsable":self.available(time),
            "lifetimeInMinutes":(self.expires-self.starts)/60,"methodUsabilityReason":if time<self.starts {"NotYetValid"} else if time>=self.expires {"Expired"} else if self.single_use&&self.used {"OneTimeUsed"} else {"EnabledByPolicy"}}),
        )
    }
    fn available(&self, time: u64) -> bool {
        time >= self.starts && time < self.expires && !(self.single_use && self.used)
    }
    fn verify(&mut self, value: &str, time: u64) -> bool {
        if !self.available(time)
            || self.digest.len() != 32
            || !memcmp::eq(&self.digest, &openssl::sha::sha256(value.as_bytes()))
        {
            return false;
        }
        self.used = true;
        self.last_used = Some(time);
        true
    }
}

/// An enrolled WebAuthn assertion key. Enrollment/attestation is performed by
/// the embedding directory; this API accepts only an already trusted public key.
#[derive(Clone, Serialize, Deserialize)]
pub struct SecurityKey {
    pub credential_id: String,
    pub public_key_der: Vec<u8>,
    pub rp_id: String,
    pub origins: Vec<String>,
    pub user_handle: Option<String>,
    pub sign_count: u32,
    pub require_user_verification: bool,
}
impl SecurityKey {
    fn verify(&mut self, assertion: &Value, challenge: &str) -> Result<bool> {
        let response = assertion.get("response").unwrap_or(assertion);
        let client = unurl64(field(response, "clientDataJSON")?)?;
        let data: Value = serde_json::from_slice(&client)?;
        if field(&data, "type")? != "webauthn.get"
            || field(&data, "challenge")? != url64(challenge.as_bytes())
            || !self.origins.iter().any(|origin| data["origin"] == *origin)
            || data.get("crossOrigin").is_some_and(|v| v != false)
        {
            return Ok(false);
        }
        if let Some(expected) = &self.user_handle
            && response
                .get("userHandle")
                .and_then(Value::as_str)
                .is_some_and(|value| value != expected)
        {
            return Ok(false);
        }
        let auth = unurl64(field(response, "authenticatorData")?)?;
        if auth.len() < 37
            || auth[..32] != openssl::sha::sha256(self.rp_id.as_bytes())
            || auth[32] & 1 == 0
            || (auth[32] & 0x10 != 0 && auth[32] & 8 == 0)
            || (self.require_user_verification && auth[32] & 4 == 0)
        {
            return Ok(false);
        }
        let counter = u32::from_be_bytes(auth[33..37].try_into()?);
        if (self.sign_count != 0 || counter != 0) && counter <= self.sign_count {
            return Ok(false);
        }
        let key = PKey::public_key_from_der(&self.public_key_der)?;
        let mut verifier = Verifier::new(MessageDigest::sha256(), &key)?;
        verifier.update(&auth)?;
        verifier.update(&openssl::sha::sha256(&client))?;
        if !verifier.verify(&unurl64(field(response, "signature")?)?)? {
            return Ok(false);
        }
        self.sign_count = counter;
        Ok(true)
    }
}

/// A code is delivered out of band; a voice call may instead be approved or denied.
/// Implementations must authenticate their callbacks before returning a decision.
/// Delivery arguments contain secrets and personal data. Never log codes,
/// transaction handles or unmasked principals; apply gateway deadlines and use
/// separate redacted operational identifiers for diagnostics.
pub trait DeliveryProvider: Send + Sync {
    fn send(&self, user: &str, method: &str, transaction: &str, code: &str) -> Result<()>;
    fn poll(&self, _transaction: &str) -> Result<DeliveryStatus> {
        Ok(DeliveryStatus::Pending)
    }
}
#[derive(Clone, Copy)]
pub enum DeliveryStatus {
    Pending,
    Approved,
    Denied,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct DeliveryMethod {
    /// OneWaySMS, ConsolidatedTelephony, EmailOTP, PhoneAppNotification, or TwoWayVoice{Mobile,AlternateMobile,Office}.
    pub id: String,
    /// A masked destination suitable for returning to the client.
    pub display: String,
}

/// Per-principal policy. Default preserves legacy TAP configuration. Setting
/// `tap` to None and `legacy_tap` to false disables the static ServerConfig TAP.
#[derive(Clone, Serialize, Deserialize)]
pub struct AuthenticationPolicy {
    pub password: Option<Password>,
    pub totp: Option<Totp>,
    pub tap: Option<TemporaryAccessPass>,
    pub legacy_tap: bool,
    /// Allow TAP as a primary passwordless credential; false permits step-up only.
    pub tap_passwordless: bool,
    pub require_mfa: bool,
    pub password_change_required: bool,
    pub security_keys: Vec<SecurityKey>,
    pub delivery_methods: Vec<DeliveryMethod>,
    /// Enable Remote NGC passwordless authentication with an enrolled notification provider.
    #[serde(default)]
    pub remote_ngc: bool,
}
impl Default for AuthenticationPolicy {
    fn default() -> Self {
        Self {
            password: None,
            totp: None,
            tap: None,
            legacy_tap: true,
            tap_passwordless: true,
            require_mfa: false,
            password_change_required: false,
            security_keys: vec![],
            delivery_methods: vec![],
            remote_ngc: false,
        }
    }
}
#[derive(Default, Serialize, Deserialize)]
pub(super) struct AuthenticationState {
    pub password_changes: HashMap<String, super::password_change::PasswordChange>,
    pub policy: AuthenticationPolicy,
    #[serde(skip)]
    pub policy_configured: bool,
    #[serde(skip)]
    tap_configured: bool,
    pending: HashMap<String, MfaSession>,
    failures: u32,
    blocked_until: u64,
    mfa_failures: u32,
    mfa_blocked_until: u64,
    deliveries: Vec<u64>,
    #[serde(default)]
    delivery_attempts: Vec<u64>,
    #[serde(skip)]
    pub provider: Option<Arc<dyn DeliveryProvider>>,
    #[serde(skip)]
    pub credentials: Option<Arc<dyn super::directory::CredentialProvider>>,
    #[serde(skip)]
    pub federation: Option<(String, Arc<dyn super::directory::FederationProvider>)>,
}
#[derive(Serialize, Deserialize)]
struct MfaSession {
    id: String,
    login: LoginSession,
    method: Option<String>,
    code_hash: Option<Vec<u8>>,
    transaction: String,
    challenge: String,
    complete: bool,
    attempts: u8,
    last_poll: u64,
    #[serde(default)]
    entropy: u8,
    #[serde(default)]
    remote_ngc: bool,
}
fn normalized_method(method: &str) -> &str {
    if method == "ConsolidatedTelephony" {
        "OneWaySMS"
    } else {
        method
    }
}
impl AuthenticationState {
    /// Merge durable replay state into explicitly supplied current credentials.
    /// Runtime adapters are owned by the embedder, never by a snapshot.
    pub(super) fn retain_runtime_configuration(&mut self, mut live: Self) -> bool {
        let configured = live.policy_configured
            || live.tap_configured
            || live.provider.is_some()
            || live.credentials.is_some()
            || live.federation.is_some();
        if (live.policy_configured || live.tap_configured)
            && let (Some(current), Some(stored)) = (&mut live.policy.tap, &self.policy.tap)
            && current.digest == stored.digest
            && current.starts == stored.starts
            && current.expires == stored.expires
            && current.single_use == stored.single_use
        {
            current.used |= stored.used;
            current.last_used = current.last_used.max(stored.last_used);
        }
        if live.policy_configured {
            if let (Some(current), Some(stored)) = (&mut live.policy.totp, &self.policy.totp)
                && current.secret == stored.secret
            {
                current.last_step = current.last_step.max(stored.last_step);
            }
            for current in &mut live.policy.security_keys {
                if let Some(stored) = self.policy.security_keys.iter().find(|stored| {
                    stored.credential_id == current.credential_id
                        && stored.public_key_der == current.public_key_der
                        && stored.rp_id == current.rp_id
                }) {
                    current.sign_count = current.sign_count.max(stored.sign_count);
                }
            }
            self.policy = live.policy;
            self.policy_configured = true;
        } else if live.tap_configured {
            self.policy.tap = live.policy.tap;
            self.policy.legacy_tap = live.policy.legacy_tap;
        }
        self.tap_configured = live.tap_configured;
        self.provider = live.provider.take();
        self.credentials = live.credentials.take();
        self.federation = live.federation.take();
        if configured {
            self.clear_pending();
        }
        configured
    }
    pub(super) fn clear_pending(&mut self) {
        self.pending.clear();
        self.password_changes.clear();
    }
    pub(super) fn expire(&mut self, time: u64) -> bool {
        let before = self.deliveries.len()
            + self.delivery_attempts.len()
            + self.pending.len()
            + self.password_changes.len();
        self.deliveries
            .retain(|sent| sent.saturating_add(300) > time);
        self.delivery_attempts
            .retain(|sent| sent.saturating_add(300) > time);
        self.pending.retain(|_, s| s.login.expires > time);
        self.password_changes.retain(|_, s| s.login.expires > time);
        before
            != self.deliveries.len()
                + self.delivery_attempts.len()
                + self.pending.len()
                + self.password_changes.len()
    }
}
impl EntraServer {
    fn fido_allow_list(&self) -> Vec<String> {
        self.authentication
            .policy
            .security_keys
            .iter()
            .filter_map(|k| unurl64(&k.credential_id).ok().map(|bytes| b64(&bytes)))
            .collect()
    }
    pub fn set_authentication(&mut self, policy: AuthenticationPolicy) -> Result<()> {
        for method in &policy.delivery_methods {
            ensure!(
                matches!(
                    method.id.as_str(),
                    "PhoneAppNotification"
                        | "OneWaySMS"
                        | "ConsolidatedTelephony"
                        | "EmailOTP"
                        | "TwoWayVoiceMobile"
                        | "TwoWayVoiceAlternateMobile"
                        | "TwoWayVoiceOffice"
                ),
                "unsupported delivery method"
            );
        }
        for key in &policy.security_keys {
            ensure!(
                !key.credential_id.is_empty() && !key.rp_id.is_empty() && !key.origins.is_empty(),
                "incomplete security key"
            );
            ensure!(
                !unurl64(&key.credential_id)?.is_empty(),
                "invalid credential ID"
            );
            let public = PKey::public_key_from_der(&key.public_key_der)?;
            ensure!(
                matches!(public.id(), openssl::pkey::Id::RSA | openssl::pkey::Id::EC),
                "unsupported security key algorithm"
            );
            if public.id() == openssl::pkey::Id::RSA {
                ensure!(public.bits() >= 2048, "RSA key too small");
            } else {
                ensure!(
                    public.ec_key()?.group().curve_name()
                        == Some(openssl::nid::Nid::X9_62_PRIME256V1),
                    "ES256 requires P-256"
                );
            }
            for origin in &key.origins {
                let url = Url::parse(origin)?;
                ensure!(
                    url.scheme() == "https"
                        && url.origin().ascii_serialization() == *origin
                        && url
                            .host_str()
                            .is_some_and(|host| host == key.rp_id
                                || host.ends_with(&format!(".{}", key.rp_id))),
                    "invalid WebAuthn origin/RP"
                );
            }
        }
        self.mark_dirty();
        self.authentication.policy_configured = true;
        self.authentication.policy = policy;
        self.authentication.clear_pending();
        self.oauth.clear_device_authorizations();
        self.sessions.clear();
        self.codes.clear();
        self.refresh.clear();
        self.access.clear();
        self.prts.clear();
        Ok(())
    }
    pub fn set_delivery_provider(&mut self, provider: Arc<dyn DeliveryProvider>) {
        self.mark_dirty();
        self.authentication.provider = Some(provider);
    }
    /// Replace only TAP configuration. At startup this overrides the stored TAP,
    /// while preserving stored password, MFA and other credential policy.
    pub fn replace_tap(&mut self, tap: Option<TemporaryAccessPass>) {
        self.mark_dirty();
        self.authentication.tap_configured = true;
        self.authentication.policy.legacy_tap = false;
        self.authentication.policy.tap = tap;
    }
    pub(super) fn tap_available(&self) -> Result<bool> {
        Ok(if let Some(tap) = &self.authentication.policy.tap {
            tap.available(self.time()?)
        } else {
            self.authentication.policy.legacy_tap && !self.config.tap.is_empty()
        })
    }
    pub(super) fn verify_tap(&mut self, value: &str) -> Result<bool> {
        let time = self.time()?;
        self.check_login_limit()?;
        let valid = if let Some(tap) = &mut self.authentication.policy.tap {
            tap.verify(value, time)
        } else {
            self.authentication.policy.legacy_tap
                && !self.config.tap.is_empty()
                && value.len() == self.config.tap.len()
                && memcmp::eq(value.as_bytes(), self.config.tap.as_bytes())
        };
        self.record_login(valid)?;
        Ok(valid)
    }
    fn check_mfa_limit(&self) -> Result<()> {
        require(
            self.time()? >= self.authentication.mfa_blocked_until,
            Failure::InvalidGrant,
            "MFA temporarily blocked",
        )
    }
    fn record_mfa(&mut self, valid: bool) -> Result<()> {
        if valid {
            self.authentication.mfa_failures = 0;
        } else {
            self.authentication.mfa_failures += 1;
            if self.authentication.mfa_failures >= 5 {
                self.authentication.mfa_blocked_until = self.time()? + 300;
                self.authentication.mfa_failures = 0;
            }
        }
        Ok(())
    }
    pub(super) fn check_login_limit(&self) -> Result<()> {
        require(
            self.time()? >= self.authentication.blocked_until,
            Failure::InvalidGrant,
            "login temporarily blocked",
        )
    }
    fn record_login(&mut self, success: bool) -> Result<()> {
        if success {
            self.authentication.failures = 0;
        } else {
            self.authentication.failures += 1;
            if self.authentication.failures >= 5 {
                self.authentication.blocked_until = self.time()? + 300;
                self.authentication.failures = 0;
            }
        }
        Ok(())
    }
    pub(super) fn verify_password(&mut self, username: &str, password: &str) -> Result<bool> {
        self.check_login_limit()?;
        // Perform the same expensive check for unknown usernames.
        let verified = if let Some(provider) = &self.authentication.credentials {
            provider.verify_password(username, password)?
        } else {
            self.authentication
                .policy
                .password
                .as_ref()
                .map(|stored| stored.verify(password))
                .transpose()?
                .unwrap_or(false)
        };
        let valid = verified && username.eq_ignore_ascii_case(&self.config.user);
        self.record_login(valid)?;
        Ok(valid)
    }
    fn notification_available(&self) -> bool {
        self.authentication.provider.is_some()
            && self
                .authentication
                .policy
                .delivery_methods
                .iter()
                .any(|method| method.id == "PhoneAppNotification")
    }
    pub(super) fn remote_ngc_begin(&mut self, request: &Request, data: &Value) -> Result<Reply> {
        require(
            self.authentication.policy.remote_ngc && self.notification_available(),
            Failure::InvalidGrant,
            "Remote NGC unavailable",
        )?;
        require(
            field(data, "Channel")? == "Authenticator",
            Failure::InvalidRequest,
            "invalid NGC channel",
        )?;
        let id = field(data, "OldDeviceCode")?.to_owned();
        let login = self
            .sessions
            .get(&id)
            .ok_or_else(|| reject(Failure::InvalidGrant, "unknown NGC session"))?;
        require(
            login.flow == field(data, "FlowToken")?
                && login.context == field(data, "OriginalRequest")?
                && login.canary == parameter(&request.headers, "canary")?,
            Failure::InvalidGrant,
            "NGC state mismatch",
        )?;
        // Keep the original browser state available for SDK fallback and retries.
        // Delivery attempts remain counted even if the provider reports an error.
        let login = login.clone();
        let result = (|| {
            let flow = login.flow.clone();
            let context = login.context.clone();
            let canary = login.canary.clone();
            self.start_mfa(id.clone(), login)?;
            // Remote NGC retains the browser's original state throughout polling.
            let session = self.authentication.pending.get_mut(&id).unwrap();
            session.login.flow = flow.clone();
            session.login.context = context.clone();
            session.login.canary = canary;
            let begin = json!({"Method":"BeginAuth","AuthMethodId":"PhoneAppNotification","flowToken":flow,"ctx":context});
            self.begin_auth(request, &begin)?;
            let session = self.authentication.pending.get_mut(&id).unwrap();
            session.login.flow = flow;
            session.login.context = context;
            session.remote_ngc = true;
            Reply::json(
                json!({"RemoteNgcParams":{"SessionIdentifier":id,"Entropy":session.entropy}}),
            )
        })();
        if result.is_ok() {
            self.sessions.remove(&id);
        } else {
            self.authentication.pending.remove(&id);
        }
        result
    }

    pub(super) fn remote_ngc_poll(
        &mut self,
        request: &Request,
        data: &Value,
        query: &HashMap<String, String>,
    ) -> Result<Reply> {
        let id = field(data, "DeviceCode")?;
        require(
            parameter(query, "code")? == id,
            Failure::InvalidGrant,
            "NGC code mismatch",
        )?;
        let session = self
            .authentication
            .pending
            .get(id)
            .ok_or_else(|| reject(Failure::InvalidGrant, "unknown NGC session"))?;
        require(
            session.remote_ngc && session.login.canary == parameter(&request.headers, "canary")?,
            Failure::InvalidGrant,
            "NGC state mismatch",
        )?;
        let mut poll = Request {
            method: request.method.clone(),
            target: request.target.clone(),
            headers: request.headers.clone(),
            body: request.body.clone(),
        };
        poll.headers.insert("x-ms-sessionid".into(), id.into());
        poll.headers
            .insert("x-ms-flowtoken".into(), session.login.flow.clone());
        poll.headers
            .insert("x-ms-ctx".into(), session.login.context.clone());
        let response = self.poll_auth(
            &poll,
            &HashMap::from([("authMethodId".into(), "PhoneAppNotification".into())]),
        )?;
        let result: Value = serde_json::from_slice(&response.body)?;
        Reply::json(
            json!({"AuthorizationState":if result["Success"] == true {2} else if result["Retry"] == true {0} else {1}}),
        )
    }
    pub(super) fn remote_ngc_login(&mut self, form: &HashMap<String, String>) -> Result<Reply> {
        let id = parameter(form, "psRNGCSLK")?;
        let session = self
            .authentication
            .pending
            .get(id)
            .ok_or_else(|| reject(Failure::InvalidGrant, "unknown NGC session"))?;
        require(
            session.remote_ngc
                && session.complete
                && parameter(form, "code")? == id
                && parameter(form, "flowToken")? == session.login.flow
                && parameter(form, "ctx")? == session.login.context
                && parameter(form, "canary")? == session.login.canary
                && parameter(form, "login")?.eq_ignore_ascii_case(&self.config.user)
                && parameter(form, "loginfmt")?.eq_ignore_ascii_case(&self.config.user)
                && parameter(form, "psRNGCEntropy")? == session.entropy.to_string(),
            Failure::InvalidGrant,
            "NGC incomplete or state mismatch",
        )?;
        let mut session = self.authentication.pending.remove(id).unwrap();
        session
            .login
            .selection
            .amr
            .extend(["ngcmfa".into(), "mfa".into()]);
        self.finish_login(id.into(), session.login)
    }
    pub(super) fn credential_type(&self, data: &Value) -> Result<Reply> {
        let policy = &self.authentication.policy;
        let has_tap = self.tap_available()? && policy.tap_passwordless;
        let fido = !policy.security_keys.is_empty();
        let federation_url = if let Some((url, _)) = &self.authentication.federation {
            let context = field(data, "originalRequest")?;
            require(
                self.sessions
                    .values()
                    .any(|session| session.context == context && data["flowToken"] == session.flow),
                Failure::InvalidGrant,
                "unknown federation flow",
            )?;
            let mut url = Url::parse(url)?;
            let preserved: Vec<(String, String)> = url
                .query_pairs()
                .into_owned()
                .filter(|(name, _)| name != "wctx")
                .collect();
            url.set_query(None);
            url.query_pairs_mut()
                .extend_pairs(preserved)
                .append_pair("wctx", context);
            Some(url.to_string())
        } else {
            None
        };
        let remote = self.authentication.policy.remote_ngc
            && self.notification_available()
            && data["isRemoteNGCSupported"] == true
            && field(data, "username")?.eq_ignore_ascii_case(&self.config.user);
        let remote_id = self
            .sessions
            .iter()
            .find(|(_, session)| {
                data["flowToken"] == session.flow && data["originalRequest"] == session.context
            })
            .map(|(id, _)| id.clone());
        Reply::json(
            json!({"IfExistsResult":if field(data,"username")?.eq_ignore_ascii_case(&self.config.user) {0} else {1},
            "ThrottleStatus":0,"Credentials":{"PrefCredential":if has_tap {13} else if fido {2} else {1},
            "FederationRedirectUrl":federation_url,
            "HasPassword":policy.password.is_some() || self.authentication.credentials.is_some(),"HasAccessPass":has_tap,"HasFido":fido,"HasRemoteNGC":remote && remote_id.is_some(),
            "RemoteNgcParams":if remote { remote_id.map(|id| json!({"SessionIdentifier":id,"Entropy":0})) } else {None},
            "FidoParams":if fido { json!({"AllowList":self.fido_allow_list(),"HasCrossDeviceCapablePasskey":false}) } else {Value::Null}}}),
        )
    }
    pub(super) fn password_login(&mut self, form: &HashMap<String, String>) -> Result<Reply> {
        let id = self
            .sessions
            .iter()
            .find(|(_, s)| form.get("flowToken") == Some(&s.flow))
            .map(|(id, _)| id.clone())
            .ok_or_else(|| reject(Failure::InvalidGrant, "unknown login flow"))?;
        require(
            self.authentication.pending.len() + self.authentication.password_changes.len()
                < MAX_PENDING_ANONYMOUS,
            Failure::InvalidGrant,
            "too many credential flows",
        )?;
        let mut session = self
            .sessions
            .remove(&id)
            .ok_or_else(|| reject(Failure::InvalidGrant, "unknown login flow"))?;
        require(
            parameter(form, "ctx")? == session.context
                && parameter(form, "canary")? == session.canary,
            Failure::InvalidGrant,
            "login state mismatch",
        )?;
        require(
            form.get("client_id")
                .is_none_or(|client| *client == session.selection.client),
            Failure::InvalidClient,
            "login client mismatch",
        )?;
        if !self.verify_password(parameter(form, "login")?, parameter(form, "passwd")?)? {
            if session.browser {
                return self.retry_browser_login(id, session, form);
            }
            return Err(reject(Failure::InvalidGrant, "invalid credentials"));
        }
        session.selection.amr = vec!["pwd".into()];
        if !self.authentication.policy.require_mfa && !session.selection.force_mfa {
            return self.finish_login(id, session);
        }
        self.start_mfa(id, session)
    }
    pub(super) fn finish_login(&mut self, id: String, login: LoginSession) -> Result<Reply> {
        if self.authentication.policy.password_change_required {
            return self.change_password_page(id, login);
        }
        Ok(Reply::redirect(self.code(login.selection)?))
    }
    pub(super) fn cancel_browser(&mut self, form: &HashMap<String, String>) -> Result<Reply> {
        let id = parameter(form, "hpgrequestid")?;
        let session = self
            .sessions
            .get(id)
            .or_else(|| {
                self.authentication
                    .pending
                    .get(id)
                    .map(|pending| &pending.login)
            })
            .or_else(|| {
                self.authentication
                    .password_changes
                    .get(id)
                    .map(|change| &change.login)
            })
            .ok_or_else(|| reject(Failure::InvalidGrant, "unknown browser session"))?;
        require(
            session.browser
                && parameter(form, "flowToken")? == session.flow
                && parameter(form, "ctx")? == session.context
                && parameter(form, "canary")? == session.canary,
            Failure::InvalidGrant,
            "browser session mismatch",
        )?;
        let reply = browser::error_redirect(&session.selection, "access_denied")?;
        self.sessions.remove(id);
        self.authentication.pending.remove(id);
        self.authentication.password_changes.remove(id);
        Ok(reply)
    }
    pub(super) fn start_mfa(&mut self, id: String, mut session: LoginSession) -> Result<Reply> {
        session.flow = handle()?;
        session.context = handle()?;
        session.canary = handle()?;
        let mut methods = vec![];
        if self.authentication.policy.totp.is_some() {
            methods.push(json!({"authMethodId":"PhoneAppOTP","display":"Authenticator code","isDefault":true}));
        }
        if self.authentication.provider.is_some() {
            for m in &self.authentication.policy.delivery_methods {
                methods.push(
                    json!({"authMethodId":m.id,"display":m.display,"isDefault":methods.is_empty()}),
                );
            }
        }
        if !self.authentication.policy.security_keys.is_empty() {
            methods.push(json!({"authMethodId":"FidoKey","display":"Security key","isDefault":methods.is_empty()}));
        }
        if self.tap_available()? {
            methods.push(json!({"authMethodId":"AccessPass","display":"Temporary Access Pass","isDefault":methods.is_empty()}));
        }
        require(
            !methods.is_empty(),
            Failure::InvalidGrant,
            "MFA enrollment required",
        )?;
        require(
            self.authentication.pending.len() < MAX_PENDING_ANONYMOUS,
            Failure::InvalidGrant,
            "too many MFA sessions",
        )?;
        let login = format!("https://{}", self.config.hosts[0]);
        let result = session.page(json!({"pgid":"ConvergedTFA","sessionId":id,"sFT":session.flow,"sCtx":session.context,"canary":session.canary,
            "urlPost":format!("{login}/common/SAS/ProcessAuth"),"urlBeginAuth":format!("{login}/common/SAS/BeginAuth"),
            "urlFidoLogin":format!("{login}/common/fido"),"urlResume":format!("{login}/common/login"),"iAllowedIdentities":2,
            "arrFidoAllowList":self.fido_allow_list(),"urlEndAuth":format!("{login}/common/SAS/EndAuth"),"arrUserProofs":methods,"iMaxPollAttempts":60,"iPollingInterval":5000}), Some(&self.config.user))?;
        self.authentication.pending.insert(
            id.clone(),
            MfaSession {
                id: id.clone(),
                login: session,
                method: None,
                code_hash: None,
                transaction: handle()?,
                challenge: handle()?,
                complete: false,
                attempts: 0,
                last_poll: 0,
                entropy: 0,
                remote_ngc: false,
            },
        );
        Ok(result)
    }
    fn mfa_session_id(&self, flow: &str, context: &str, canary: &str) -> Result<String> {
        self.authentication
            .pending
            .iter()
            .find(|(_, s)| {
                s.login.flow == *flow && s.login.context == context && s.login.canary == canary
            })
            .map(|(id, _)| id.clone())
            .ok_or_else(|| reject(Failure::InvalidGrant, "MFA state mismatch"))
    }
    fn mfa_response(session: &MfaSession, success: bool, retry: bool) -> Result<Reply> {
        Reply::json(
            json!({"Success":success,"Retry":retry,"Message":if success {""} else {"Verification pending or invalid code"},
            "SessionId":session.id,"AuthMethodId":session.method,"ResultValue":if success {"Success"} else if retry {"AuthenticationPending"} else {"AuthenticationFailed"},
            "Ctx":session.login.context,"FlowToken":session.login.flow,"Entropy":session.entropy}),
        )
    }
    pub(super) fn begin_auth(&mut self, request: &Request, data: &Value) -> Result<Reply> {
        require(
            field(data, "Method")? == "BeginAuth",
            Failure::InvalidRequest,
            "invalid MFA operation",
        )?;
        let id = self.mfa_session_id(
            field(data, "flowToken")?,
            field(data, "ctx")?,
            parameter(&request.headers, "canary")?,
        )?;
        let method = field(data, "AuthMethodId")?;
        let allowed = method == "PhoneAppOTP" && self.authentication.policy.totp.is_some()
            || self.authentication.provider.is_some()
                && self
                    .authentication
                    .policy
                    .delivery_methods
                    .iter()
                    .any(|m| m.id == method);
        require(allowed, Failure::InvalidGrant, "MFA method not enrolled")?;
        let session = self
            .authentication
            .pending
            .get(&id)
            .ok_or_else(|| reject(Failure::InvalidGrant, "unknown MFA session"))?;
        require(
            session.method.is_none(),
            Failure::InvalidGrant,
            "MFA already begun",
        )?;
        let entropy = if method == "PhoneAppNotification" {
            loop {
                let byte = random::<1>()?[0];
                if byte < 180 {
                    break 10 + byte % 90;
                }
            }
        } else {
            0
        };
        let next_flow = handle()?;
        let next_context = handle()?;
        let time = self.time()?;
        let code_hash = if method != "PhoneAppOTP" {
            require(
                self.authentication.deliveries.len() < 5,
                Failure::InvalidGrant,
                "delivery limit exceeded",
            )?;
            require(
                self.authentication.delivery_attempts.len() < 10,
                Failure::InvalidGrant,
                "delivery attempt limit exceeded",
            )?;
            // Attempts are bounded separately from successful deliveries: an
            // uncertain gateway error cannot cause unbounded repeated sends.
            self.authentication.delivery_attempts.push(time);
            // Rejection sampling avoids a biased six-digit code.
            let n = loop {
                let n = u32::from_be_bytes(random::<4>()?);
                if n < u32::MAX - u32::MAX % 1_000_000 {
                    break n % 1_000_000;
                }
            };
            let code = if method == "PhoneAppNotification" {
                entropy.to_string()
            } else {
                format!("{n:06}")
            };
            let sent = self
                .authentication
                .provider
                .as_ref()
                .ok_or_else(|| reject(Failure::InvalidGrant, "delivery unavailable"))?
                .send(&self.config.user, method, &session.transaction, &code);
            if sent.is_err() {
                // Never format an arbitrary provider error: it may contain the
                // code, destination or transaction. Providers own redacted detail.
                self.event("mfa_delivery_failed")?;
                return Err(reject(Failure::InvalidGrant, "MFA delivery unavailable"));
            }
            Some(openssl::sha::sha256(code.as_bytes()).to_vec())
        } else {
            None
        };
        let session = self
            .authentication
            .pending
            .get_mut(&id)
            .ok_or_else(|| reject(Failure::InvalidGrant, "unknown MFA session"))?;
        session.entropy = entropy;
        session.method = Some(method.into());
        session.login.flow = next_flow;
        session.login.context = next_context;
        session.code_hash = code_hash;
        if method != "PhoneAppOTP" {
            self.authentication.deliveries.push(time);
        }
        Self::mfa_response(session, true, false)
    }
    pub(super) fn end_auth(&mut self, request: &Request, data: &Value) -> Result<Reply> {
        self.check_mfa_limit()?;
        require(
            field(data, "Method")? == "EndAuth",
            Failure::InvalidRequest,
            "invalid MFA operation",
        )?;
        let id = self.mfa_session_id(
            field(data, "FlowToken")?,
            field(data, "Ctx")?,
            parameter(&request.headers, "canary")?,
        )?;
        let time = self.time()?;
        let session = self
            .authentication
            .pending
            .get_mut(&id)
            .ok_or_else(|| reject(Failure::InvalidGrant, "unknown MFA session"))?;
        require(
            field(data, "SessionId")? == id
                && session.method.as_deref() == Some(field(data, "AuthMethodId")?)
                && session.method.as_deref() != Some("PhoneAppNotification")
                && !session
                    .method
                    .as_deref()
                    .is_some_and(|method| method.starts_with("TwoWayVoice"))
                && !session.complete
                && session.attempts < 5,
            Failure::InvalidGrant,
            "MFA method or session mismatch",
        )?;
        session.attempts += 1;
        let code = field(data, "AdditionalAuthData")?.trim();
        let valid = if session.method.as_deref() == Some("PhoneAppOTP") {
            self.authentication
                .policy
                .totp
                .as_mut()
                .ok_or_else(|| reject(Failure::InvalidGrant, "TOTP unavailable"))?
                .verify(code, time)?
        } else {
            session.code_hash.as_ref().is_some_and(|hash| {
                hash.len() == 32 && memcmp::eq(hash, &openssl::sha::sha256(code.as_bytes()))
            })
        };
        session.complete = valid;
        if valid {
            session.login.flow = handle()?;
            session.login.context = handle()?;
        }
        let reply = Self::mfa_response(session, valid, !valid && session.attempts < 5)?;
        self.record_mfa(valid)?;
        Ok(reply)
    }
    pub(super) fn poll_auth(
        &mut self,
        request: &Request,
        query: &HashMap<String, String>,
    ) -> Result<Reply> {
        let id = parameter(&request.headers, "x-ms-sessionid")?.to_string();
        let stored = self
            .authentication
            .pending
            .get(&id)
            .ok_or_else(|| reject(Failure::InvalidGrant, "unknown MFA session"))?;
        require(
            parameter(&request.headers, "x-ms-flowtoken")? == stored.login.flow
                && parameter(&request.headers, "x-ms-ctx")? == stored.login.context,
            Failure::InvalidGrant,
            "MFA polling state mismatch",
        )?;
        let time = self.time()?;
        let session = self
            .authentication
            .pending
            .get_mut(&id)
            .ok_or_else(|| reject(Failure::InvalidGrant, "unknown MFA session"))?;
        let method = session.method.as_deref().unwrap_or("");
        require(
            (method.starts_with("TwoWayVoice") || method == "PhoneAppNotification")
                && parameter(query, "authMethodId")? == method
                && !session.complete
                && session.attempts < 60,
            Failure::InvalidGrant,
            "invalid polling method",
        )?;
        require(
            session.last_poll == 0 || time >= session.last_poll + 5,
            Failure::InvalidGrant,
            "polling too fast",
        )?;
        session.last_poll = time;
        session.attempts += 1;
        match self
            .authentication
            .provider
            .as_ref()
            .ok_or_else(|| reject(Failure::InvalidGrant, "delivery unavailable"))?
            .poll(&session.transaction)?
        {
            DeliveryStatus::Approved => {
                session.complete = true;
                if !session.remote_ngc {
                    session.login.flow = handle()?;
                    session.login.context = handle()?;
                }
                Self::mfa_response(session, true, false)
            }
            DeliveryStatus::Pending => Self::mfa_response(session, false, true),
            DeliveryStatus::Denied => {
                session.attempts = 60;
                Self::mfa_response(session, false, false)
            }
        }
    }
    pub(super) fn process_auth(&mut self, form: &HashMap<String, String>) -> Result<Reply> {
        if form.contains_key("assertion") {
            return self.fido_login(form);
        }
        if form.contains_key("accesspass") {
            let id = self.mfa_session_id(
                parameter(form, "flowToken")?,
                parameter(form, "request")?,
                parameter(form, "canary")?,
            )?;
            require(
                parameter(form, "hpgrequestid")? == id
                    && parameter(form, "login")?.eq_ignore_ascii_case(&self.config.user)
                    && parameter(form, "loginfmt")?.eq_ignore_ascii_case(&self.config.user),
                Failure::InvalidGrant,
                "TAP identity mismatch",
            )?;
            if !self.verify_tap(parameter(form, "accesspass")?)? {
                let login = &self.authentication.pending[&id].login;
                if login.browser {
                    return login.page(
                        json!({"pgid":"ConvergedTFA","sessionId":id,"sFT":login.flow,
                        "sCtx":login.context,"canary":login.canary,"retryMethod":"AccessPass"}),
                        Some(&self.config.user),
                    );
                }
                return Err(reject(Failure::InvalidGrant, "invalid TAP"));
            }
            let mut pending = self
                .authentication
                .pending
                .remove(&id)
                .ok_or_else(|| reject(Failure::InvalidGrant, "unknown TAP session"))?;
            pending
                .login
                .selection
                .amr
                .extend(["tap".into(), "mfa".into()]);
            return self.finish_login(id, pending.login);
        }
        let id = self.mfa_session_id(
            parameter(form, "flowToken")?,
            parameter(form, "request")?,
            parameter(form, "canary")?,
        )?;
        let session = self
            .authentication
            .pending
            .get(&id)
            .ok_or_else(|| reject(Failure::InvalidGrant, "unknown MFA session"))?;
        require(
            session.complete
                && session.method.as_deref().map(normalized_method)
                    == Some(parameter(form, "mfaAuthMethod")?)
                && parameter(form, "login")?.eq_ignore_ascii_case(&self.config.user),
            Failure::InvalidGrant,
            "MFA incomplete or identity mismatch",
        )?;
        let mut session = self
            .authentication
            .pending
            .remove(&id)
            .ok_or_else(|| reject(Failure::InvalidGrant, "unknown MFA session"))?;
        let method = session.method.as_deref().unwrap_or("");
        session.login.selection.amr.extend([
            if method.starts_with("TwoWayVoice") {
                "tel"
            } else if method == "PhoneAppNotification" {
                "ngcmfa"
            } else if method == "PhoneAppOTP" {
                "otp"
            } else {
                "sms"
            }
            .into(),
            "mfa".into(),
        ]);
        self.event("mfa_authenticated")?;
        self.finish_login(id, session.login)
    }
    pub(super) fn fido_challenge(&mut self, query: &HashMap<String, String>) -> Result<Reply> {
        require(
            parameter(query, "flow")? == "mfa" && parameter(query, "allowedIdentities")? == "2",
            Failure::InvalidGrant,
            "invalid FIDO bootstrap",
        )?;
        let flow = query
            .get("flowToken")
            .or_else(|| query.get("serverChallenge"))
            .ok_or_else(|| reject(Failure::InvalidGrant, "missing FIDO flow"))?;
        let id = self
            .authentication
            .pending
            .iter()
            .find(|(_, s)| s.login.flow == *flow)
            .map(|(id, _)| id.clone())
            .or_else(|| {
                self.sessions
                    .iter()
                    .find(|(_, s)| s.flow == *flow)
                    .map(|(id, _)| id.clone())
            })
            .ok_or_else(|| reject(Failure::InvalidGrant, "unknown FIDO flow"))?;
        if let Some(login) = self.sessions.remove(&id) {
            self.authentication.pending.insert(
                id.clone(),
                MfaSession {
                    id: id.clone(),
                    login,
                    method: None,
                    code_hash: None,
                    transaction: handle()?,
                    challenge: handle()?,
                    complete: false,
                    attempts: 0,
                    last_poll: 0,
                    entropy: 0,
                    remote_ngc: false,
                },
            );
        }
        let s = self
            .authentication
            .pending
            .get_mut(&id)
            .ok_or_else(|| reject(Failure::InvalidGrant, "unknown FIDO session"))?;
        require(
            parameter(query, "ctx")? == s.login.context
                && parameter(query, "loginCanary")? == s.login.canary
                && !self.authentication.policy.security_keys.is_empty(),
            Failure::InvalidGrant,
            "invalid FIDO context",
        )?;
        require(
            s.method.is_none() && parameter(query, "canary")? == s.login.flow,
            Failure::InvalidGrant,
            "authentication already begun or invalid FIDO canary",
        )?;
        s.method = Some("FidoKey".into());
        let login = format!("https://{}", self.config.hosts[0]);
        let mut config = json!({"sessionId":id,"sFT":s.login.flow,"sCtx":s.login.context,"canary":s.login.canary,
            "sFidoChallenge":s.challenge,"sCrossDomainCanary":s.transaction,"arrFidoAllowList":self.authentication.policy.security_keys.iter().filter_map(|k| unurl64(&k.credential_id).ok().map(|bytes|b64(&bytes))).collect::<Vec<_>>(),
            "urlPost":format!("{login}/common/login")});
        if s.login.browser {
            let require_mfa = self.authentication.policy.require_mfa || s.login.selection.force_mfa;
            let primary = s.login.selection.amr.is_empty();
            config["browserSecurityKeys"] =
                json!(self.authentication.policy.security_keys.iter().map(|key|
                json!({"id":key.credential_id, "rpId":key.rp_id, "origins":key.origins,
                       "requireUV":key.require_user_verification || (primary && require_mfa)})
            ).collect::<Vec<_>>());
        }
        s.login.page(config, Some(&self.config.user))
    }
    pub(super) fn fido_login(&mut self, form: &HashMap<String, String>) -> Result<Reply> {
        self.check_mfa_limit()?;
        let id = self.mfa_session_id(
            parameter(form, "flowToken")?,
            parameter(form, "ctx")?,
            parameter(form, "canary")?,
        )?;
        let session = self
            .authentication
            .pending
            .remove(&id)
            .ok_or_else(|| reject(Failure::InvalidGrant, "unknown FIDO session"))?;
        require(
            parameter(form, "hpgrequestid")? == id
                && parameter(form, "lmcCanary")? == session.transaction
                && parameter(form, "type")? == "23"
                && parameter(form, "ps")? == "23"
                && session.method.as_deref() == Some("FidoKey"),
            Failure::InvalidGrant,
            "FIDO state mismatch",
        )?;
        let assertion: Value = serde_json::from_str(parameter(form, "assertion")?)?;
        let credential = assertion
            .get("id")
            .or_else(|| assertion.get("rawId"))
            .and_then(Value::as_str)
            .ok_or_else(|| reject(Failure::InvalidGrant, "missing credential ID"))?;
        let valid = self
            .authentication
            .policy
            .security_keys
            .iter_mut()
            .find(|k| k.credential_id == credential)
            .map(|key| key.verify(&assertion, &session.challenge))
            .transpose()?
            .unwrap_or(false);
        self.record_mfa(valid)?;
        require(valid, Failure::InvalidGrant, "invalid WebAuthn assertion")?;
        let mut login = session.login;
        let selection = &mut login.selection;
        let response = assertion.get("response").unwrap_or(&assertion);
        let auth = unurl64(field(response, "authenticatorData")?)?;
        let mfa = auth.get(32).is_some_and(|flags| flags & 4 != 0)
            || selection.amr.iter().any(|a| a == "pwd")
            || has_mfa(&selection.amr);
        require(
            mfa || !(selection.force_mfa || self.authentication.policy.require_mfa),
            Failure::InteractionRequired,
            "FIDO user verification required",
        )?;
        selection.amr.push("fido".into());
        if mfa {
            selection.amr.push("mfa".into());
        }
        self.event("fido_authenticated")?;
        self.finish_login(id, login)
    }
}
