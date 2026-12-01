//! MS-OAPXBC key derivation, RSA key blobs, JWS proofs and compact JWE output.

use anyhow::{Result, ensure};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use compact_jwt::{
    JwsCompact, JwsSigner, JwsVerifier, JwtError,
    compact::{JweAlg, JweProtectedHeader},
    crypto::{JweA256GCMEncipher, JweRSAOAEPEncipher, JwsRs256Signer, JwsRs256Verifier},
    jwe::JweBuilder,
    jws::JwsBuilder,
    traits::{JweEncipherInnerA256, JweEncipherOuterA256},
};
use crypto_glue::{
    aes256::{self, Aes256Key},
    rand::{self, RngExt},
    rsa::RS256PublicKey,
    traits::{Pkcs8EncodePrivateKey, SpkiDecodePublicKey},
};
use openssl::{
    bn::BigNum,
    pkey::{PKey, Private, Public},
    rsa::Rsa,
};
use serde_json::Value;
use std::str::FromStr;

pub fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}
pub fn unb64(text: &str) -> Result<Vec<u8>> {
    Ok(STANDARD.decode(text)?)
}
pub fn url64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}
pub fn unurl64(text: &str) -> Result<Vec<u8>> {
    Ok(URL_SAFE_NO_PAD.decode(text)?)
}

pub fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    rand::rng().fill(&mut bytes[..]);
    Ok(bytes)
}

pub fn handle() -> Result<String> {
    Ok(url64(&random::<24>()?))
}

/// NIST SP800-108 counter mode, using Kanidm's shared implementation.
pub fn derive(key: &[u8], context: &[u8]) -> Result<Vec<u8>> {
    crypto_glue::nist_sp800_108_kdf_hmac_sha256::derive_key_aes256(
        key,
        b"AzureAD-SecureConversation",
        context,
    )
    .map(|key| key.to_vec())
    .ok_or_else(|| anyhow::anyhow!("invalid derivation key"))
}

/// Generate key material through Kanidm's crypto-glue; OpenSSL provides X.509/TLS encoding.
pub fn certificate_key() -> Result<PKey<Private>> {
    let key = crypto_glue::rsa::new_key(2048)?;
    Ok(PKey::private_key_from_der(key.to_pkcs8_der()?.as_bytes())?)
}

pub fn rsa_blob(text: &str) -> Result<PKey<Public>> {
    let bytes = unb64(text)?;
    ensure!(bytes.len() >= 24, "short RSA blob");
    let fields: Vec<u32> = bytes[..24]
        .as_chunks::<4>()
        .0
        .iter()
        .map(|v| u32::from_le_bytes([v[0], v[1], v[2], v[3]]))
        .collect();
    let (ne, nn) = (fields[2] as usize, fields[3] as usize);
    ensure!(
        fields[0] == 0x31415352
            && fields[1] == 2048
            && nn == 256
            && ne > 0
            && ne <= 8
            && fields[4] == 0
            && fields[5] == 0
            && bytes.len() == 24 + ne + nn,
        "invalid public RSA blob"
    );
    Ok(PKey::from_rsa(Rsa::from_public_components(
        BigNum::from_slice(&bytes[24 + ne..])?,
        BigNum::from_slice(&bytes[24..24 + ne])?,
    )?)?)
}

pub fn sign_jwt(payload: &Value, key: &JwsRs256Signer) -> Result<String> {
    Ok(key
        .sign(
            &JwsBuilder::from(serde_json::to_vec(payload)?)
                .set_typ(Some("JWT"))
                .build(),
        )?
        .to_string())
}

/// Inspect claims only to select a registered verifier; callers must verify
/// the returned compact proof before trusting any of those claims.
pub fn inspect_jwt(compact: &str) -> Result<(Value, Value)> {
    let parts: Vec<_> = compact.split('.').collect();
    ensure!(parts.len() == 3, "invalid JWT shape");
    Ok((
        serde_json::from_slice(&unurl64(parts[0])?)?,
        serde_json::from_slice(&unurl64(parts[1])?)?,
    ))
}

pub fn verify_rsa(compact: &str, key: &PKey<Public>) -> Result<Value> {
    let (header, payload) = inspect_jwt(compact)?;
    if let Some(certificate) = header.get("x5c").and_then(Value::as_str) {
        // Legacy ESTS device requests (including ROADtools) send a single
        // certificate string. JOSE's normal array form continues through the
        // shared verifier below. Never use this header as a new trust anchor.
        ensure!(header["alg"] == "RS256", "RSA proof requires RS256");
        ensure!(
            header.get("crit").is_none() && header.get("b64").is_none(),
            "unsupported JWS extension"
        );
        let certificate = openssl::x509::X509::from_der(&unb64(certificate)?)?;
        ensure!(
            certificate.public_key()?.public_eq(key),
            "certificate does not match the registered key"
        );
        let (input, signature) = compact
            .rsplit_once('.')
            .ok_or_else(|| anyhow::anyhow!("invalid JWT"))?;
        let mut verifier =
            openssl::sign::Verifier::new(openssl::hash::MessageDigest::sha256(), key)?;
        verifier.set_rsa_padding(openssl::rsa::Padding::PKCS1)?;
        ensure!(
            verifier.verify_oneshot(&unurl64(signature)?, input.as_bytes())?,
            "invalid RSA signature"
        );
        return Ok(payload);
    }
    let verifier = JwsRs256Verifier::from_rs256_der(&key.public_key_to_der()?)?;
    Ok(verifier
        .verify(&JwsCompact::from_str(compact)?)?
        .from_json()?)
}

pub fn verify_session(compact: &str, secret: &[u8], context: &[u8]) -> Result<Value> {
    let key = derive(secret, context)?;
    let verifier = compact_jwt::JwsHs256Signer::try_from(key.as_slice())?;
    Ok(verifier
        .verify(&JwsCompact::from_str(compact)?)?
        .from_json()?)
}

/// MS-OAPXBC KDF v2 binds the raw decoded JWT payload bytes, including its
/// original whitespace/key order, into SHA256(ctx || payload). Never reserialize
/// the JSON before deriving the verifier. Unknown KDF versions fail closed.
pub fn verify_session_proof(compact: &str, secret: &[u8]) -> Result<Value> {
    let (header, _) = inspect_jwt(compact)?;
    ensure!(header["alg"] == "HS256", "session proof requires HS256");
    let context = unb64(
        header
            .get("ctx")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("missing context"))?,
    )?;
    ensure!(
        matches!(context.len(), 24 | 32),
        "unsupported session context length"
    );
    match header.get("kdf_ver") {
        None | Some(Value::Number(_))
            if header.get("kdf_ver").is_none_or(|v| v.as_u64() == Some(1)) =>
        {
            verify_session(compact, secret, &context)
        }
        Some(value) if value.as_u64() == Some(2) => {
            let encoded = compact
                .split('.')
                .nth(1)
                .ok_or_else(|| anyhow::anyhow!("missing JWT payload"))?;
            let mut bound = context;
            bound.extend(unurl64(encoded)?);
            verify_session(compact, secret, &openssl::sha::sha256(&bound))
        }
        _ => anyhow::bail!("unsupported KDF version"),
    }
}

struct Direct<'a> {
    context: &'a [u8],
}
impl JweEncipherOuterA256 for Direct<'_> {
    fn set_header_alg(&self, header: &mut JweProtectedHeader) -> Result<(), JwtError> {
        header.alg = JweAlg::DIRECT;
        header.ctx = Some(b64(self.context));
        Ok(())
    }
    fn wrap_key(&self, _: Aes256Key) -> Result<Vec<u8>, JwtError> {
        Ok(Vec::new())
    }
}

/// PRT v3 response encrypted and authenticated by compact-jwt.
pub fn jwe(payload: &[u8], secret: &[u8], context: &[u8]) -> Result<String> {
    let derived = derive(secret, context)?;
    let key = aes256::key_from_slice(&derived).ok_or_else(|| anyhow::anyhow!("invalid AES key"))?;
    Ok(JweA256GCMEncipher::from(key)
        .encipher_inner(
            &Direct { context },
            &JweBuilder::from(payload.to_vec()).build(),
        )?
        .to_string())
}

/// Legacy MS-OAPXBC v2 response framing. Microsoft-labelled A256GCM legacy
/// responses use CBC/PKCS#7 with an empty authentication-tag segment; consumers
/// including libhimmelblau and ROADtools select this framing for v2 renewal.
/// Only use over authenticated TLS after verifying the session proof/nonce.
/// PRT v3 responses must continue using authenticated `jwe` above.
pub fn legacy_prt_response(payload: &[u8], secret: &[u8], context: &[u8]) -> Result<String> {
    let key = derive(secret, context)?;
    let iv = random::<16>()?;
    let encrypted = openssl::symm::encrypt(
        openssl::symm::Cipher::aes_256_cbc(),
        &key,
        Some(&iv),
        payload,
    )?;
    let header = url64(&serde_json::to_vec(
        &serde_json::json!({"alg":"dir","enc":"A256GCM","ctx":b64(context)}),
    )?);
    Ok(format!("{header}..{}.{}.", url64(&iv), url64(&encrypted)))
}

pub fn session_jwe(secret: &[u8], transport: &PKey<Public>) -> Result<String> {
    let public = RS256PublicKey::from_public_key_der(&transport.public_key_to_der()?)?;
    let key =
        aes256::key_from_slice(secret).ok_or_else(|| anyhow::anyhow!("invalid session key"))?;
    Ok(JweA256GCMEncipher::from(key)
        .encipher_inner(
            &JweRSAOAEPEncipher::from(public),
            &JweBuilder::from(Vec::new()).build(),
        )?
        .to_string())
}

#[cfg(test)]
#[path = "../tests/unit/crypto_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "../tests/unit/crypto_kdf_v2_tests.rs"]
mod kdf_v2_tests;

#[cfg(test)]
#[path = "../tests/unit/crypto_legacy_certificate_proof_tests.rs"]
mod legacy_certificate_proof_tests;
