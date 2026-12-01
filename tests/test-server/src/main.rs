//! Disposable test server executable; never a production daemon.
use anyhow::{Context, Result, bail};
use mittelblau::server::{EntraServer, Request};
use mittelblau_test_server::{TestServer, fixtures};
use std::{collections::HashMap, fs, io::Read, path::Path};
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    let directory = Path::new(
        args.get(2)
            .context("usage: mittelblau-test-server pki|serve DIRECTORY [PORT]")?,
    );
    match args.get(1).map(String::as_str) {
        Some("pki") => fixtures::make_pki(directory),
        Some("serve") => {
            let port = args.get(3).map(|p| p.parse()).transpose()?.unwrap_or(443);
            let core = EntraServer::new(directory, fixtures::fixture())?;
            let mut backend = TestServer::new(core).with_event_log(&directory.join("events.json"));
            let listener = tiny_http::Server::https(
                ("127.0.0.1", port),
                tiny_http::SslConfig {
                    certificate: fs::read(directory.join("server.pem"))?,
                    private_key: fs::read(directory.join("server.key"))?,
                },
            )
            .map_err(|error| anyhow::anyhow!("{error}"))?;
            for mut incoming in listener.incoming_requests() {
                let mut body = vec![];
                incoming
                    .as_reader()
                    .take(1024 * 1024 + 1)
                    .read_to_end(&mut body)?;
                if body.len() > 1024 * 1024 {
                    incoming.respond(tiny_http::Response::empty(413))?;
                    continue;
                }
                let request = Request {
                    method: incoming.method().as_str().into(),
                    target: incoming.url().into(),
                    headers: incoming
                        .headers()
                        .iter()
                        .map(|h| {
                            (
                                h.field.as_str().to_string().to_ascii_lowercase(),
                                h.value.as_str().into(),
                            )
                        })
                        .collect::<HashMap<_, _>>(),
                    body,
                };
                let reply = backend.dispatch(&request)?;
                let mut response =
                    tiny_http::Response::from_data(reply.body).with_status_code(reply.status);
                for (key, value) in reply.headers {
                    response.add_header(
                        tiny_http::Header::from_bytes(key, value)
                            .map_err(|_| anyhow::anyhow!("invalid response header"))?,
                    );
                }
                incoming.respond(response)?;
            }
            Ok(())
        }
        _ => bail!("usage: mittelblau-test-server pki|serve DIRECTORY [PORT]"),
    }
}
