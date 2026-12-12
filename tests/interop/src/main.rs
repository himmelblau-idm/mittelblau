//! Published libhimmelblau against an actual, local Mittelblau HTTPS instance.
mod broker;
mod client;
mod profiles;
use anyhow::{Context, Result};
use mittelblau::{crypto::inspect_jwt, server::Request};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs,
    io::{Read, Write},
    path::Path,
};

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let args: Vec<_> = std::env::args().collect();
    let mode = args.get(1).context("init/server/client required")?;
    let directory = Path::new(args.get(2).context("PKI directory required")?);
    let scenario = args.get(3).map(String::as_str).unwrap_or("totp");
    match mode.as_str() {
        "init" => profiles::initialize(directory)?,
        "server" => {
            let mut server =
                mittelblau_test_server::TestServer::new(profiles::backend(directory, scenario)?);
            if matches!(scenario, "authenticator" | "ngc") {
                use mittelblau::server::authentication::{
                    AuthenticationPolicy, DeliveryMethod, Password,
                };
                server = server.with_authenticator(AuthenticationPolicy {
                    password: if scenario == "ngc" {
                        None
                    } else {
                        Some(Password::new(profiles::PASSWORD)?)
                    },
                    legacy_tap: false,
                    require_mfa: true,
                    remote_ngc: scenario == "ngc",
                    delivery_methods: vec![DeliveryMethod {
                        id: "PhoneAppNotification".into(),
                        display: "Authenticator".into(),
                    }],
                    ..Default::default()
                })?;
            }
            let http = tiny_http::Server::https(
                ("0.0.0.0", 443),
                tiny_http::SslConfig {
                    certificate: fs::read(directory.join("server.pem"))?,
                    private_key: fs::read(directory.join("server.key"))?,
                },
            )
            .map_err(|e| anyhow::anyhow!("{e}"))?;
            let mut capture = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(directory.join("requests.jsonl"))?;
            for mut incoming in http.incoming_requests() {
                let mut body = vec![];
                incoming
                    .as_reader()
                    .take(1024 * 1024 + 1)
                    .read_to_end(&mut body)?;
                let req = Request {
                    method: incoming.method().as_str().into(),
                    target: incoming.url().into(),
                    headers: incoming
                        .headers()
                        .iter()
                        .map(|h| {
                            (
                                h.field.as_str().to_string().to_lowercase(),
                                h.value.as_str().into(),
                            )
                        })
                        .collect(),
                    body,
                };
                let form: HashMap<String, String> = url::form_urlencoded::parse(&req.body)
                    .into_owned()
                    .collect();
                let signed = form
                    .get("request")
                    .and_then(|s| inspect_jwt(s).ok())
                    .map(|(_, p)| p["grant_type"].clone())
                    .unwrap_or(Value::Null);
                let driver = req
                    .headers
                    .get("x-mittelblau-driver")
                    .map(String::as_str)
                    .unwrap_or_else(|| {
                        let agent = req
                            .headers
                            .get("user-agent")
                            .map(String::as_str)
                            .unwrap_or("");
                        if agent.contains("AADInternals") {
                            "aadinternals"
                        } else if agent.contains("mittelblau-roadtools-ci") {
                            "roadtools"
                        } else {
                            "libhimmelblau"
                        }
                    });
                let reply = server.dispatch(&req)?;
                // Capture request shapes and outcomes, never bodies, bearer tokens,
                // passwords, OTPs, assertions or query strings containing state.
                writeln!(
                    capture,
                    "{}",
                    json!({"scenario":scenario,"driver":driver,"method":req.method,"path":sanitize_path(req.target.split('?').next().unwrap_or("")),"grant_type":form.get("grant_type"),"signed_grant":signed,"token_type":form.get("token_type"),"prt_protocol_version":form.get("prt_protocol_version"),"status":reply.status})
                )?;
                capture.flush()?;
                let mut response = tiny_http::Response::from_data(reply.body)
                    .with_status_code(tiny_http::StatusCode(reply.status));
                for (name, value) in reply.headers {
                    response.add_header(
                        tiny_http::Header::from_bytes(name, value)
                            .map_err(|_| anyhow::anyhow!("invalid header"))?,
                    );
                }
                incoming.respond(response)?;
            }
        }
        "browser-client" => client::browser_client(scenario).await?,
        "client" => {
            client::run(directory, scenario).await?;
            println!("PASS published libhimmelblau 0.8.47: {scenario}");
        }
        _ => anyhow::bail!("unknown mode"),
    }
    Ok(())
}
fn client_error(error: himmelblau::error::MsalError) -> anyhow::Error {
    anyhow::anyhow!("{error:?}")
}

fn sanitize_path(path: &str) -> String {
    path.split('/')
        .map(|segment| {
            if segment.len() > 256 || (segment.starts_with("eyJ") && segment.contains('.')) {
                "[redacted]"
            } else {
                segment
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}
