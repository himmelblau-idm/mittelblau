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
