use super::*;
#[test]
fn legacy_single_certificate_header_keeps_registered_key_and_signature_binding() -> Result<()> {
    let directory = tempfile::tempdir()?;
    crate::test_support::make_pki(directory.path())?;
    let certificate =
        openssl::x509::X509::from_pem(&std::fs::read(directory.path().join("server.pem"))?)?;
    let key = PKey::private_key_from_pem(&std::fs::read(directory.path().join("server.key"))?)?;
    let public = certificate.public_key()?;
    let header = serde_json::json!({"alg":"RS256","x5c":b64(&certificate.to_der()?)});
    let sign = |header: &Value, body: &[u8]| -> Result<String> {
        let input = format!("{}.{}", url64(&serde_json::to_vec(header)?), url64(body));
        let mut signer = openssl::sign::Signer::new(openssl::hash::MessageDigest::sha256(), &key)?;
        let signature = signer.sign_oneshot_to_vec(input.as_bytes())?;
        Ok(format!("{input}.{}", url64(&signature)))
    };
    let compact = sign(&header, br#"{"nonce":"bound"}"#)?;
    assert_eq!(verify_rsa(&compact, &public)?["nonce"], "bound");
    let wrong = certificate_key()?;
    let wrong = PKey::public_key_from_der(&wrong.public_key_to_der()?)?;
    assert!(verify_rsa(&compact, &wrong).is_err());
    let (input, signature) = compact.rsplit_once('.').unwrap();
    let (head, _) = input.split_once('.').unwrap();
    let tampered = format!("{head}.{}.{signature}", url64(br#"{"nonce":"other"}"#));
    assert!(verify_rsa(&tampered, &public).is_err());
    for extension in [
        serde_json::json!({"crit":["custom"]}),
        serde_json::json!({"b64":false}),
        serde_json::json!({"alg":"HS256"}),
    ] {
        let mut header = header.clone();
        for (name, value) in extension.as_object().unwrap() {
            header[name] = value.clone();
        }
        assert!(verify_rsa(&sign(&header, br#"{}"#)?, &public).is_err());
    }
    Ok(())
}
