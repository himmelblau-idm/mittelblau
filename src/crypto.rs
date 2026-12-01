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
mod tests {
    use super::*;
    use openssl::{
        encrypt::Decrypter,
        hash::MessageDigest,
        rsa::Padding,
        symm::{Cipher, decrypt_aead},
    };

    #[test]
    fn kdf_matches_independent_sp800_108_vector() -> Result<()> {
        let key: Vec<u8> = (0..32).collect();
        let context: Vec<u8> = (0..24).collect();
        assert_eq!(
            derive(&key, &context)?
                .iter()
                .map(|v| format!("{v:02x}"))
                .collect::<String>(),
            "70296b4334bf08f7bc6953575e6b6c18959dbcad6adb263fb625939d099456b3"
        );
        Ok(())
    }

    fn decrypt(compact: &str, secret: &[u8]) -> Result<Vec<u8>> {
        let parts: Vec<_> = compact.split('.').collect();
        let result = decrypt_aead(
            Cipher::aes_256_gcm(),
            secret,
            Some(&unurl64(parts[2])?),
            parts[0].as_bytes(),
            &unurl64(parts[3])?,
            &unurl64(parts[4])?,
        )?;
        Ok(result)
    }

    #[test]
    fn compact_jwt_session_key_is_usable_by_an_independent_implementation() -> Result<()> {
        let private = certificate_key()?;
        let public = PKey::public_key_from_der(&private.public_key_to_der()?)?;
        let secret = random::<32>()?;
        let compact = session_jwe(&secret, &public)?;
        let parts: Vec<_> = compact.split('.').collect();
        let mut decrypter = Decrypter::new(&private)?;
        decrypter.set_rsa_padding(Padding::PKCS1_OAEP)?;
        decrypter.set_rsa_oaep_md(MessageDigest::sha1())?;
        let wrapped = unurl64(parts[1])?;
        let mut plaintext = vec![0; decrypter.decrypt_len(&wrapped)?];
        let n = decrypter.decrypt(&wrapped, &mut plaintext)?;
        plaintext.truncate(n);
        assert_eq!(plaintext, secret);
        assert_eq!(decrypt(&compact, &plaintext)?, b"");
        Ok(())
    }

    #[test]
    fn v3_response_authenticates_both_ciphertext_and_protected_header() -> Result<()> {
        let secret = random::<32>()?;
        let context = random::<24>()?;
        let compact = jwe(b"payload", &secret, &context)?;
        let key = derive(&secret, &context)?;
        assert_eq!(decrypt(&compact, &key)?, b"payload");
        let mut parts: Vec<String> = compact.split('.').map(str::to_string).collect();
        parts[4] = url64(&[0; 16]);
        assert!(decrypt(&parts.join("."), &key).is_err());
        let mut parts: Vec<String> = compact.split('.').map(str::to_string).collect();
        parts[0] = url64(br#"{"alg":"dir","enc":"A256GCM","ctx":"changed"}"#);
        assert!(decrypt(&parts.join("."), &key).is_err());
        Ok(())
    }
}
