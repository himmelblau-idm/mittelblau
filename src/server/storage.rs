//! Explicit, encrypted, atomic single-writer snapshots. The embedder owns the
//! 256-bit encryption key and must supply the same key after restart.
use super::*;
use openssl::symm::{Cipher, decrypt_aead, encrypt_aead};
use serde::{Deserialize, Serialize};
use std::{io::Write, path::PathBuf};

/// Opaque, authenticated ciphertext storage owned by the embedding application.
///
/// `store` must commit atomically and durably before returning success. A missing
/// record is distinct from a read error. Implementations must exclude concurrent
/// writers for the entire server lifetime; this interface does not supply a
/// distributed transaction or rollback protection. Never log the record bytes.
pub trait SnapshotStore: Send + Sync {
    fn load(&self) -> Result<Option<Vec<u8>>>;
    fn store(&self, ciphertext: &[u8]) -> Result<()>;
}

struct FileStore {
    path: PathBuf,
}

impl SnapshotStore for FileStore {
    fn load(&self) -> Result<Option<Vec<u8>>> {
        if self.path.try_exists()? {
            Ok(Some(fs::read(&self.path)?))
        } else {
            Ok(None)
        }
    }

    fn store(&self, bytes: &[u8]) -> Result<()> {
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let temporary = parent.join(format!(".mittelblau-{}", handle()?));
        let result = (|| -> Result<()> {
            let mut options = fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(&temporary)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            fs::rename(&temporary, &self.path)?;
            fs::File::open(parent)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(temporary);
        }
        result
    }
}

pub(super) struct Persistence {
    store: Box<dyn SnapshotStore>,
    key: [u8; 32],
    pub(super) directory_binding: bool,
}
#[derive(Serialize, Deserialize)]
struct Snapshot {
    version: u32,
    binding: String,
    signer: Vec<u8>,
    authentication: AuthenticationState,
    adapters: AdapterRequirements,
    oauth: oauth::OAuthState,
    device: Option<Vec<u8>>,
    transport: Option<Vec<u8>>,
    hello: Option<Vec<u8>>,
    sessions: HashMap<String, LoginSession>,
    codes: HashMap<String, Grant>,
    refresh: HashMap<String, Grant>,
    access: HashMap<String, Grant>,
    nonces: HashMap<String, u64>,
    prts: HashMap<String, Prt>,
}
#[derive(Serialize, Deserialize)]
struct AdapterRequirements {
    delivery: bool,
    credentials: bool,
    federation: bool,
}
fn public_key(value: Option<Vec<u8>>) -> Result<Option<PKey<Public>>> {
    value
        .map(|der| PKey::public_key_from_der(&der).map_err(Into::into))
        .transpose()
}
impl EntraServer {
    fn storage_binding(&self, directory: bool) -> Result<String> {
        // Prevent accidentally loading another tenant/principal's grants, or
        // reviving grants after a client consent/configuration change.
        let mut config = serde_json::to_value(&self.config)?;
        if directory {
            // Only presentation and membership data are mutable. Immutable
            // tenant/object/device IDs, service authorities, client consent,
            // and domain remain in the authenticated binding.
            let object = config.as_object_mut().expect("ServerConfig object");
            for key in [
                "user",
                "display_name",
                "group",
                "group_name",
                "extra_groups",
                "group_page_size",
            ] {
                object.remove(key);
            }
            object.insert("directory_binding".into(), Value::Bool(true));
        }
        let bytes = serde_json::to_vec(&config)?;
        Ok(url64(&openssl::sha::sha256(&bytes)))
    }
    /// Enable durable state. Restore is fail-closed on corruption, wrong key,
    /// identity/configuration changes. Explicit caller policy and attached
    /// runtime providers always win over a snapshot. Provider-dependent snapshots
    /// require those adapters to be attached BEFORE restore, preventing fallback
    /// to local credentials when a directory/federation adapter is missing. Matching credential replay
    /// counters are retained, while previously authorized grants are revoked
    /// when current configuration is supplied. Without explicit configuration,
    /// stored local policy is restored. Use a private directory and one writer.
    pub fn enable_persistence(&mut self, path: &Path, key: [u8; 32]) -> Result<()> {
        self.enable_snapshot_store(Box::new(FileStore { path: path.into() }), key)
    }

    /// Use an embedder's atomic, single-writer storage for encrypted snapshots.
    /// Configuration binding and restore rules match `enable_persistence`.
    pub fn enable_snapshot_store(
        &mut self,
        store: Box<dyn SnapshotStore>,
        key: [u8; 32],
    ) -> Result<()> {
        self.restore_store(store, key, false)
    }

    /// Restore an externally managed directory principal by immutable identity.
    ///
    /// The caller must resolve current metadata using its authoritative directory
    /// and attach a credential provider and explicit policy first. UPN, display
    /// name and group changes do not change identity. All prior grants are revoked
    /// on restore, while matching credential replay and failure counters survive.
    /// Never call this with a principal selected solely from an unverified claim.
    pub fn enable_directory_snapshot_store(
        &mut self,
        store: Box<dyn SnapshotStore>,
        key: [u8; 32],
    ) -> Result<()> {
        ensure!(
            self.authentication.credentials.is_some() && self.authentication.policy_configured,
            "directory restore requires current provider and explicit policy"
        );
        self.restore_store(store, key, true)
    }

    fn restore_store(
        &mut self,
        store: Box<dyn SnapshotStore>,
        key: [u8; 32],
        directory_binding: bool,
    ) -> Result<()> {
        ensure!(self.persistence.is_none(), "persistence already enabled");
        if let Some(data) = store.load()? {
            ensure!(data.len() >= 12 + 16, "truncated snapshot");
            let clear = decrypt_aead(
                Cipher::aes_256_gcm(),
                &key,
                Some(&data[..12]),
                b"mittelblau-state-v2",
                &data[28..],
                &data[12..28],
            )?;
            let mut snapshot: Snapshot = serde_json::from_slice(&clear)?;
            ensure!(
                snapshot.version == 2
                    && snapshot.binding == self.storage_binding(directory_binding)?,
                "snapshot configuration mismatch"
            );
            ensure!(
                !snapshot.adapters.delivery || self.authentication.provider.is_some(),
                "snapshot requires delivery provider before restore"
            );
            ensure!(
                !snapshot.adapters.credentials || self.authentication.credentials.is_some(),
                "snapshot requires credential provider before restore"
            );
            ensure!(
                !snapshot.adapters.federation || self.authentication.federation.is_some(),
                "snapshot requires federation provider before restore"
            );
            let signer = JwsRs256Signer::from_rs256_der(&snapshot.signer)?;
            let device = public_key(snapshot.device)?;
            let transport = public_key(snapshot.transport)?;
            let hello = public_key(snapshot.hello)?;
            let configured_clients = snapshot.oauth.retain_registered_clients(&mut self.oauth);
            let configured = snapshot
                .authentication
                .retain_runtime_configuration(std::mem::take(&mut self.authentication));
            if configured || configured_clients {
                // Current caller policy/providers are authoritative. Do not
                // resurrect authorizations made under the prior configuration.
                snapshot.oauth.clear_device_authorizations();
                snapshot.sessions.clear();
                snapshot.codes.clear();
                snapshot.refresh.clear();
                snapshot.access.clear();
                snapshot.prts.clear();
                snapshot.nonces.clear();
            }
            self.signer = signer;
            self.device = device;
            self.transport = transport;
            self.hello = hello;
            self.authentication = snapshot.authentication;
            self.oauth = snapshot.oauth;
            self.sessions = snapshot.sessions;
            self.codes = snapshot.codes;
            self.refresh = snapshot.refresh;
            self.access = snapshot.access;
            self.nonces = snapshot.nonces;
            self.prts = snapshot.prts;
            self.expire()?;
        }
        self.mark_dirty();
        self.persistence = Some(Persistence {
            store,
            key,
            directory_binding,
        });
        self.checkpoint()
    }
    /// Commit trusted API changes outside dispatch (credential enrollment,
    /// client registration, TAP replacement). Requests checkpoint automatically.
    pub fn checkpoint(&self) -> Result<()> {
        let Some(storage) = &self.persistence else {
            return Ok(());
        };
        if !self.dirty.get() {
            return Ok(());
        }
        // Serialize references rather than cloning credential and grant secrets.
        let clear = serde_json::to_vec(
            &json!({"version":2,"adapters":{"delivery":self.authentication.provider.is_some(),"credentials":self.authentication.credentials.is_some(),"federation":self.authentication.federation.is_some()},"binding":self.storage_binding(storage.directory_binding)?,
            "signer":self.signer.private_key_to_der()?.as_slice(),"authentication":self.authentication,"oauth":self.oauth,
            "device":self.device.as_ref().map(|k|k.public_key_to_der()).transpose()?,
            "transport":self.transport.as_ref().map(|k|k.public_key_to_der()).transpose()?,
            "hello":self.hello.as_ref().map(|k|k.public_key_to_der()).transpose()?,
            "sessions":self.sessions,"codes":self.codes,"refresh":self.refresh,"access":self.access,"nonces":self.nonces,"prts":self.prts}),
        )?;
        let iv = random::<12>()?;
        let mut tag = [0; 16];
        let encrypted = encrypt_aead(
            Cipher::aes_256_gcm(),
            &storage.key,
            Some(&iv),
            b"mittelblau-state-v2",
            &clear,
            &mut tag,
        )?;
        let mut bytes = iv.to_vec();
        bytes.extend(tag);
        bytes.extend(encrypted);
        let result = storage.store.store(&bytes);
        if result.is_ok() {
            self.dirty.set(false);
        }
        result
    }
    /// Retain the old public key for all access/ID tokens issued before rotation.
    /// The active private key and retained JWKS are committed together.
    pub fn rotate_signing_key(&mut self) -> Result<()> {
        let replacement = JwsRs256Signer::generate_rs256()?;
        let old = serde_json::to_value(self.signer.public_key_as_jwk()?)?;
        self.oauth.retired_keys.push((old, self.time()? + 3600));
        let previous = std::mem::replace(&mut self.signer, replacement);
        self.mark_dirty();
        if let Err(error) = self.checkpoint() {
            self.signer = previous;
            self.oauth.retired_keys.pop();
            return Err(error);
        }
        Ok(())
    }
}
