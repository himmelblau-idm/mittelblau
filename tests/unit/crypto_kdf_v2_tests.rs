use super::*;
use openssl::{hash::MessageDigest, pkey::PKey, sign::Signer};
#[test]
fn roadtools_kdf_v2_uses_raw_payload_and_rejects_version_downgrade() -> Result<()> {
    let secret: Vec<_> = (0..32).collect();
    let context: Vec<_> = (0..24).collect();
    let body = br#"{ "refresh_token": "prt", "iat": 123 }"#;
    let mut bound = context.clone();
    bound.extend(body);
    let derived = derive(&secret, &openssl::sha::sha256(&bound))?;
    // Independently calculated with Python hmac/hashlib and a counter-mode KDF.
    assert_eq!(
        derived
            .iter()
            .map(|v| format!("{v:02x}"))
            .collect::<String>(),
        "3651637b59670ef135637730e4c54a978deab5f6b93dee23b484dd4fa39a86d8"
    );
    for version in [2, 1, 3] {
        let header = json_header(version, &context);
        let input = format!("{}.{}", url64(&serde_json::to_vec(&header)?), url64(body));
        let key = PKey::hmac(&derived)?;
        let mut signer = Signer::new(MessageDigest::sha256(), &key)?;
        let compact = format!(
            "{input}.{}",
            url64(&signer.sign_oneshot_to_vec(input.as_bytes())?)
        );
        let result = verify_session_proof(&compact, &secret);
        assert_eq!(result.is_ok(), version == 2);
        if version == 2 {
            assert_eq!(result?["refresh_token"], "prt");
            let canonical = serde_json::to_vec(&serde_json::from_slice::<Value>(body)?)?;
            let tampered = compact.replacen(&url64(body), &url64(&canonical), 1);
            assert!(verify_session_proof(&tampered, &secret).is_err());
        }
    }
    Ok(())
}
fn json_header(version: u64, ctx: &[u8]) -> Value {
    serde_json::json!({"alg":"HS256","kdf_ver":version,"ctx":b64(ctx)})
}
