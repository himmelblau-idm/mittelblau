use anyhow::{Result, ensure};
use mittelblau::{
    crypto::url64,
    server::{EntraServer, authentication::*},
};
use mittelblau_test_server::fixtures::fixture;
use openssl::{
    ec::{EcGroup, EcKey},
    nid::Nid,
    pkey::PKey,
};
use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};
pub const PASSWORD: &str = "interop-test-password";
pub const TAP: &str = "interop-temporary-access-pass";
pub const NEW_PASSWORD: &str = "new-interop-password-value";
pub fn initialize(directory: &Path) -> Result<()> {
    mittelblau_test_server::fixtures::make_pki(directory)?;
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let key = PKey::from_ec_key(EcKey::generate(&group)?)?;
    fs::write(directory.join("fido.key"), key.private_key_to_pem_pkcs8()?)?;
    Ok(())
}
struct Delivery {
    directory: PathBuf,
    denied: bool,
    polls: AtomicUsize,
}
impl DeliveryProvider for Delivery {
    fn send(&self, _: &str, _: &str, _: &str, code: &str) -> Result<()> {
        fs::write(self.directory.join("delivered-code"), code)?;
        Ok(())
    }
    fn poll(&self, _: &str) -> Result<DeliveryStatus> {
        if self.polls.fetch_add(1, Ordering::SeqCst) == 0 {
            Ok(DeliveryStatus::Pending)
        } else if self.denied {
            Ok(DeliveryStatus::Denied)
        } else {
            Ok(DeliveryStatus::Approved)
        }
    }
}
pub fn backend(directory: &Path, scenario: &str) -> Result<EntraServer> {
    let mut config = fixture();
    for client in &mut config.clients {
        client
            .permissions
            .get_mut("https://graph.microsoft.com")
            .unwrap()
            .extend(["User.Read.All".into(), "Group.Read.All".into()]);
    }
    let mut server = EntraServer::new(directory, config)?;
    let mut policy = AuthenticationPolicy {
        password: Some(Password::new(PASSWORD)?),
        legacy_tap: false,
        require_mfa: true,
        ..Default::default()
    };
    match scenario {
        "totp" | "forced-mfa" | "password-change" => {
            policy.totp = Some(Totp::new(b"12345678901234567890")?);
            policy.password_change_required = scenario == "password-change";
            // This SDK helper tests the no-MFA change contract. Its subsequent
            // sign-in explicitly forces MFA; core tests cover MFA-before-change.
            if matches!(scenario, "password-change" | "forced-mfa") {
                policy.require_mfa = false;
            }
        }
        "authenticator" | "ngc" => {}
        "password" | "device" | "rejections" => policy.require_mfa = false,
        "tap" | "tap-stepup" | "broker" => {
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            if scenario != "tap-stepup" {
                policy.password = None;
            }
            policy.tap_passwordless = scenario != "tap-stepup";
            policy.tap = Some(TemporaryAccessPass::new(
                TAP,
                now - 1,
                now + 1800,
                scenario.starts_with("tap"),
            )?);
        }
        "sms" | "telephony" | "voice" | "voice-mobile" | "voice-alternate" | "voice-denied" => {
            let method = match scenario {
                "sms" => "OneWaySMS",
                "telephony" => "ConsolidatedTelephony",
                "voice-mobile" => "TwoWayVoiceMobile",
                "voice-alternate" => "TwoWayVoiceAlternateMobile",
                _ => "TwoWayVoiceOffice",
            };
            policy.delivery_methods = vec![DeliveryMethod {
                id: method.into(),
                display: "***1234".into(),
            }];
            server.set_delivery_provider(Arc::new(Delivery {
                directory: directory.into(),
                denied: scenario == "voice-denied",
                polls: AtomicUsize::new(0),
            }));
        }
        "fido" | "fido-stepup" => {
            let key = PKey::private_key_from_pem(&fs::read(directory.join("fido.key"))?)?;
            policy.security_keys = vec![SecurityKey {
                credential_id: url64(b"interop-security-key"),
                public_key_der: key.public_key_to_der()?,
                rp_id: if scenario == "fido-stepup" {
                    "microsoftonline.com"
                } else {
                    "login.microsoftonline.com"
                }
                .into(),
                origins: vec!["https://login.microsoftonline.com".into()],
                user_handle: None,
                sign_count: 0,
                require_user_verification: true,
            }];
        }
        _ => anyhow::bail!("unknown scenario {scenario}"),
    }
    server.set_authentication(policy)?;
    if scenario == "rejections" {
        server.register_confidential_client(
            "ci",
            "interop-confidential-secret",
            HashMap::from([(
                "https://graph.microsoft.com".into(),
                vec!["User.Read.All".into()],
            )]),
        )?;
    }
    ensure!(!scenario.is_empty(), "scenario required");
    Ok(server)
}
