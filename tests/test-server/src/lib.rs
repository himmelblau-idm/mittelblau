//! Explicitly test-only consumer of Mittelblau's public protocol API.
//! Fixture credentials, control routes and failure injection live in this crate.
use anyhow::{Result, ensure};
use mittelblau::server::authentication::{AuthenticationPolicy, DeliveryProvider, DeliveryStatus};
use mittelblau::server::{EntraServer, Reply, Request};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::{
    fs,
    path::{Path, PathBuf},
};

#[path = "../../support/mod.rs"]
pub mod fixtures;

// Deliberately test-only: relay the displayed number instead of running a mobile app.
#[derive(Default)]
struct FakeAuthenticator {
    transactions: HashMap<String, (String, bool)>,
    sessions: HashMap<String, String>,
    last_transaction: Option<String>,
}
struct FakeDelivery(Arc<Mutex<FakeAuthenticator>>);
impl DeliveryProvider for FakeDelivery {
    fn send(&self, _: &str, method: &str, transaction: &str, code: &str) -> Result<()> {
        ensure!(
            method == "PhoneAppNotification",
            "fake supports Authenticator only"
        );
        let mut state = self.0.lock().unwrap();
        state
            .transactions
            .insert(transaction.into(), (code.into(), false));
        state.last_transaction = Some(transaction.into());
        Ok(())
    }
    fn poll(&self, transaction: &str) -> Result<DeliveryStatus> {
        let state = self.0.lock().unwrap();
        Ok(
            if state
                .transactions
                .get(transaction)
                .is_some_and(|(_, approved)| *approved)
            {
                DeliveryStatus::Approved
            } else {
                DeliveryStatus::Pending
            },
        )
    }
}

pub struct TestServer {
    backend: EntraServer,
    events: Vec<Value>,
    event_log: Option<PathBuf>,
    failure: Option<String>,
    hello_registered: bool,
    authenticator: Arc<Mutex<FakeAuthenticator>>,
}
fn json_reply(status: u16, value: Value) -> Result<Reply> {
    Ok(Reply {
        status,
        headers: vec![("content-type".into(), "application/json".into())],
        body: serde_json::to_vec(&value)?,
    })
}
impl TestServer {
    pub fn new(backend: EntraServer) -> Self {
        Self {
            backend,
            events: vec![],
            event_log: None,
            failure: None,
            hello_registered: false,
            authenticator: Arc::default(),
        }
    }
    /// Install the fake callback adapter for a caller-supplied notification policy.
    pub fn with_authenticator(mut self, policy: AuthenticationPolicy) -> Result<Self> {
        self.backend.set_authentication(policy)?;
        self.backend
            .set_delivery_provider(Arc::new(FakeDelivery(self.authenticator.clone())));
        Ok(self)
    }
    pub fn with_event_log(mut self, path: &Path) -> Self {
        self.event_log = Some(path.into());
        self
    }
    fn event(&mut self, event: Value) {
        if self.events.len() == 4096 {
            self.events.remove(0);
        }
        self.hello_registered |= event["event"] == "hello_registered";
        self.events.push(event);
        if let Some(path) = &self.event_log
            && let Err(error) = serde_json::to_vec_pretty(&self.events)
                .map_err(anyhow::Error::from)
                .and_then(|bytes| fs::write(path, bytes).map_err(Into::into))
        {
            eprintln!("test event log unavailable: {error}");
        }
    }
    /// Test controls are intercepted here; the dependency's EntraServer never
    /// recognizes them, even if its legacy test-support feature is enabled.
    pub fn dispatch(&mut self, request: &Request) -> Result<Reply> {
        let path = request.target.split('?').next().unwrap_or("");
        // Chromium may load the broker callback after the test driver has
        // captured the navigation. The landing page never reads or redeems a code.
        if request.method == "GET"
            && path == "/applebroker/msauth"
            && request
                .headers
                .get("host")
                .and_then(|host| host.split(':').next())
                == Some(fixtures::HOSTS[0])
        {
            return Ok(Reply {
                status: 200,
                headers: vec![
                    ("Content-Type".into(), "text/plain; charset=utf-8".into()),
                    ("Cache-Control".into(), "no-store".into()),
                    ("Referrer-Policy".into(), "no-referrer".into()),
                ],
                body: b"Return to the application to continue.".to_vec(),
            });
        }
        if request.method == "POST" && path == "/__authenticator" {
            let data: Value = serde_json::from_slice(&request.body)?;
            let mut state = self.authenticator.lock().unwrap();
            let transaction = data["session_id"]
                .as_str()
                .and_then(|id| state.sessions.get(id))
                .cloned();
            if let Some(transaction) = transaction
                && let Some((code, approved)) = state.transactions.get_mut(&transaction)
                && data["entropy"].as_u64().map(|n| n.to_string()).as_ref() == Some(code)
            {
                *approved = true;
                return json_reply(200, json!({"approved":true}));
            }
            return json_reply(400, json!({"approved":false}));
        }
        if request.method == "POST" && path == "/__control" {
            let data: Value = serde_json::from_slice(&request.body)?;
            let failure = data.get("failure").and_then(Value::as_str);
            ensure!(
                matches!(failure, None | Some("token" | "key" | "post-provision")),
                "unknown test failure"
            );
            self.failure = failure.map(str::to_owned);
            return json_reply(200, json!({}));
        }
        if request.method == "GET" && path == "/__events" {
            return json_reply(200, json!(self.events));
        }
        let form: std::collections::HashMap<String, String> =
            url::form_urlencoded::parse(&request.body)
                .into_owned()
                .collect();
        let fault = if request.method == "POST"
            && path == "/EnrollmentServer/key/"
            && self.failure.as_deref() == Some("key")
        {
            Some(("key_rejected", 90014))
        } else if request.method == "POST"
            && path.to_ascii_lowercase().ends_with("/token")
            && form.get("grant_type").map(String::as_str) != Some("srv_challenge")
        {
            match self.failure.as_deref() {
                Some("token") => Some(("token_rejected", 50173)),
                Some("post-provision")
                    if self.hello_registered
                        && form.get("prt_protocol_version").map(String::as_str) == Some("3.0") =>
                {
                    Some(("post_provision_prt_rejected", 90014))
                }
                _ => None,
            }
        } else {
            None
        };
        if let Some((event, code)) = fault {
            self.event(json!({"event":event}));
            return json_reply(
                400,
                json!({"error":"invalid_grant","error_description":"Test-injected failure","error_codes":[code]}),
            );
        }
        let reply = self.backend.dispatch(request);
        if matches!(path, "/common/GetOneTimeCode" | "/common/SAS/BeginAuth")
            && let Ok(response) = &reply
            && response.status == 200
            && let Ok(data) = serde_json::from_slice::<Value>(&response.body)
            && let Some(id) = data["SessionId"]
                .as_str()
                .or_else(|| data["RemoteNgcParams"]["SessionIdentifier"].as_str())
        {
            let mut state = self.authenticator.lock().unwrap();
            if let Some(transaction) = state.last_transaction.take() {
                state.sessions.insert(id.into(), transaction);
            }
        }
        for event in self.backend.take_protocol_events() {
            self.event(event);
        }
        reply
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    fn request(method: &str, path: &str, body: Value) -> Request {
        Request {
            method: method.into(),
            target: path.into(),
            headers: HashMap::from([
                ("host".into(), fixtures::HOSTS[0].into()),
                ("content-type".into(), "application/json".into()),
            ]),
            body: serde_json::to_vec(&body).unwrap(),
        }
    }
    #[test]
    fn test_controls_are_owned_by_the_test_consumer_not_the_dependency() -> Result<()> {
        let directory = tempfile::tempdir()?;
        fixtures::make_pki(directory.path())?;
        let mut core = EntraServer::new(directory.path(), fixtures::fixture())?;
        assert_eq!(
            core.dispatch(&request("POST", "/__control", json!({"failure":"token"})))?
                .status,
            404
        );
        let mut fixture = TestServer::new(core);
        assert_eq!(
            fixture
                .dispatch(&request("POST", "/__control", json!({"failure":"token"})))?
                .status,
            200
        );
        let mut token = request("POST", "/common/oauth2/token", Value::Null);
        token.headers.insert(
            "content-type".into(),
            "application/x-www-form-urlencoded".into(),
        );
        token.body = b"grant_type=refresh_token".to_vec();
        let reply = fixture.dispatch(&token)?;
        assert_eq!(reply.status, 400);
        assert_eq!(
            serde_json::from_slice::<Value>(&reply.body)?["error_codes"][0],
            50173
        );
        let events = fixture.dispatch(&request("GET", "/__events", Value::Null))?;
        assert!(
            serde_json::from_slice::<Vec<Value>>(&events.body)?
                .iter()
                .any(|e| e["event"] == "token_rejected")
        );
        Ok(())
    }
}
