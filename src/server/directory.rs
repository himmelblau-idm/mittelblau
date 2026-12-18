//! Isolated tenant/principal/device partitions for embedding directories.
//!
//! The caller resolves a principal using its directory before dispatch. Client
//! supplied tenant/user/device hints are never authorization to another partition.
use super::*;
use std::sync::Arc;

/// Connect a directory password verifier without copying directory passwords
/// into Mittelblau. Implementations must enforce their own availability/timeouts.
pub trait CredentialProvider: Send + Sync {
    fn verify_password(&self, principal: &str, password: &str) -> Result<bool>;
}
/// A verified upstream identity. Only the configured trust adapter constructs
/// this result after verifying signature, issuer, audience, recipient, temporal
/// conditions, replay protection and request correlation of the WS-Fed response.
pub struct FederatedIdentity {
    pub principal: String,
    pub mfa: bool,
}
pub trait FederationProvider: Send + Sync {
    fn verify(&self, wresult: &str, context: &str, audience: &str) -> Result<FederatedIdentity>;
}
impl EntraServer {
    pub fn set_credential_provider(&mut self, provider: Arc<dyn CredentialProvider>) {
        self.mark_dirty();
        self.authentication.credentials = Some(provider);
    }
    pub fn set_federation_provider(
        &mut self,
        login_url: &str,
        provider: Arc<dyn FederationProvider>,
    ) -> Result<()> {
        let url = Url::parse(login_url)?;
        ensure!(
            url.scheme() == "https" && url.host_str().is_some() && url.fragment().is_none(),
            "federation requires HTTPS"
        );
        self.mark_dirty();
        self.authentication.federation = Some((login_url.into(), provider));
        Ok(())
    }
    pub(super) fn federated_login(&mut self, form: &HashMap<String, String>) -> Result<Reply> {
        require(
            parameter(form, "wa")? == "wsignin1.0",
            Failure::InvalidRequest,
            "invalid federation operation",
        )?;
        let context = parameter(form, "wctx")?;
        let id = self
            .sessions
            .iter()
            .find(|(_, session)| session.context == context)
            .map(|(id, _)| id.clone())
            .ok_or_else(|| reject(Failure::InvalidGrant, "unknown federation context"))?;
        self.check_login_limit()?;
        let (_, provider) = self
            .authentication
            .federation
            .as_ref()
            .ok_or_else(|| reject(Failure::InvalidGrant, "federation not configured"))?;
        let identity = provider.verify(parameter(form, "wresult")?, context, &self.issuer())?;
        require(
            identity.principal.eq_ignore_ascii_case(&self.config.user),
            Failure::InvalidGrant,
            "federated identity mismatch",
        )?;
        let mut session = self
            .sessions
            .remove(&id)
            .ok_or_else(|| reject(Failure::InvalidGrant, "federation context consumed"))?;
        session.selection.amr = vec!["federated".into()];
        if identity.mfa {
            session.selection.amr.push("mfa".into());
        }
        if !identity.mfa && (self.authentication.policy.require_mfa || session.selection.force_mfa)
        {
            return self.start_mfa(id, session);
        }
        self.finish_login(id, session)
    }
}

/// A trusted directory-selected identity/device slot. Every slot has its own
/// credentials, replay state, grants, signing keys and optional snapshot file.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Partition {
    pub tenant: String,
    pub principal: String,
    pub device: String,
}
#[derive(Default)]
pub struct DirectoryServer {
    partitions: HashMap<Partition, EntraServer>,
}
impl DirectoryServer {
    pub fn insert(&mut self, server: EntraServer) -> Result<Partition> {
        let id = Partition {
            tenant: server.config.tenant.clone(),
            principal: server.config.oid.clone(),
            device: server.config.device.clone(),
        };
        ensure!(
            !self.partitions.contains_key(&id),
            "duplicate directory partition"
        );
        self.partitions.insert(id.clone(), server);
        Ok(id)
    }
    pub fn get_mut(&mut self, partition: &Partition) -> Option<&mut EntraServer> {
        self.partitions.get_mut(partition)
    }
    /// Use a previously resolved partition. A bearer issued in another slot is
    /// rejected even when the principal's display name or UPN happens to match.
    pub fn dispatch(&mut self, partition: &Partition, request: &Request) -> Result<Reply> {
        let selected = self
            .partitions
            .get_mut(partition)
            .ok_or_else(|| reject(Failure::NotFound, "unknown directory partition"))?;
        let authority = selected.config.hosts[0].clone();
        let mut reply = selected.dispatch(request)?;
        // All users/devices under one issuer must publish every live signing key.
        // Partition selection must not hide the key needed to verify another
        // principal's otherwise valid token from that same issuer.
        let path = request.target.split('?').next().unwrap_or("");
        if reply.status == 200
            && request.method == "GET"
            && (path.ends_with("/discovery/v2.0/keys") || path.ends_with("/discovery/keys"))
        {
            let mut keys = vec![];
            for (id, server) in &self.partitions {
                if id.tenant == partition.tenant && server.config.hosts[0] == authority {
                    let value: Value = serde_json::from_slice(&server.jwks()?.body)?;
                    if let Some(values) = value["keys"].as_array() {
                        for key in values {
                            if !keys.contains(key) {
                                keys.push(key.clone());
                            }
                        }
                    }
                }
            }
            reply.body = serde_json::to_vec(&json!({"keys":keys}))?;
        }
        Ok(reply)
    }
}

/// Current descriptive data for a principal already selected by immutable ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryProfile {
    pub user: String,
    pub display_name: String,
    pub group: String,
    pub group_name: String,
    pub extra_groups: Vec<(String, String)>,
}

impl EntraServer {
    /// Apply authoritative directory changes without resetting login counters.
    /// Existing grants are revoked on a change; object/tenant/device IDs and
    /// service/client configuration cannot be modified through this method.
    pub fn update_directory_profile(&mut self, profile: DirectoryProfile) -> Result<()> {
        ensure!(
            self.authentication.credentials.is_some(),
            "directory provider required"
        );
        ensure!(
            !profile.user.is_empty() && !profile.group.is_empty(),
            "incomplete directory profile"
        );
        ensure!(
            self.persistence
                .as_ref()
                .is_none_or(|p| p.directory_binding),
            "directory updates require directory-bound storage"
        );
        if self.config.user == profile.user
            && self.config.display_name == profile.display_name
            && self.config.group == profile.group
            && self.config.group_name == profile.group_name
            && self.config.extra_groups == profile.extra_groups
        {
            return Ok(());
        }
        self.config.user = profile.user;
        self.config.display_name = profile.display_name;
        self.config.group = profile.group;
        self.config.group_name = profile.group_name;
        self.config.extra_groups = profile.extra_groups;
        self.authentication.clear_pending();
        self.oauth.clear_device_authorizations();
        self.sessions.clear();
        self.codes.clear();
        self.refresh.clear();
        self.access.clear();
        self.prts.clear();
        self.nonces.clear();
        self.mark_dirty();
        if let Err(error) = self.checkpoint() {
            self.storage_faulted = true;
            return Err(error);
        }
        Ok(())
    }

    /// Install an administrator-owned RSA signing key. Call before persistence
    /// restoration on first start, and verify the restored key against configured
    /// public material when using external key management. Private key bytes
    /// stay within the ordinary encrypted snapshot boundary.
    ///
    /// This operation revokes grants and retains the old public key for one hour.
    pub fn set_signing_key(&mut self, key: PKey<Private>) -> Result<()> {
        ensure!(
            key.id() == openssl::pkey::Id::RSA && key.bits() >= 2048,
            "signing requires RSA with at least 2048 bits"
        );
        let replacement = JwsRs256Signer::from_rs256_der(&key.private_key_to_der()?)?;
        let old = serde_json::to_value(self.signer.public_key_as_jwk()?)?;
        let new = serde_json::to_value(replacement.public_key_as_jwk()?)?;
        if old == new {
            return Ok(());
        }
        self.oauth.retired_keys.push((old, self.time()? + 3600));
        self.signer = replacement;
        self.authentication.clear_pending();
        self.oauth.clear_device_authorizations();
        self.sessions.clear();
        self.codes.clear();
        self.refresh.clear();
        self.access.clear();
        self.prts.clear();
        self.nonces.clear();
        self.mark_dirty();
        if let Err(error) = self.checkpoint() {
            self.storage_faulted = true;
            return Err(error);
        }
        Ok(())
    }
}
