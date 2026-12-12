//! Presentation for interactive public-client authorization. Protocol clients
//! continue to receive their original config document.
use super::*;

impl LoginSession {
    pub(super) fn page(&self, mut config: Value, username: Option<&str>) -> Result<Reply> {
        if config["pgid"] != "ConvergedSignIn"
            && let Some(canary) = config.get("canary").cloned()
        {
            config["apiCanary"] = canary;
        }
        if self.browser {
            config["username"] = json!(username);
        }
        // Preserve the SDK's script delimiter. Escape '<' even inside JSON strings.
        let script = format!(
            "$Config={};\n//]]>",
            serde_json::to_string(&config)?.replace('<', "\\u003c")
        );
        if !self.browser {
            return Ok(Reply::text(
                format!("<script>{script}</script>"),
                "text/html",
            ));
        }
        let nonce = handle()?;
        let html = include_str!("browser/page.html").replace(
            "{{CONFIG}}",
            &format!("<script nonce=\"{nonce}\">{script}</script>"),
        );
        let mut reply = Reply::text(html, "text/html; charset=utf-8");
        reply.headers.extend([
            ("Referrer-Policy".into(), "no-referrer".into()),
            ("Content-Security-Policy".into(), format!("default-src 'none'; script-src 'self' 'nonce-{nonce}'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")),
        ]);
        Ok(reply)
    }

    pub(super) fn sign_in_page(
        &self,
        login: &str,
        id: &str,
        hint: Option<&str>,
        retry_method: Option<&str>,
    ) -> Result<Reply> {
        let mut config = json!({"pgid":"ConvergedSignIn","sessionId":id,"sFT":self.flow,"sCtx":self.context,"canary":self.canary,
            "urlFidoLogin":format!("{login}/common/fido"),"urlResume":format!("{login}/common/login"),"iAllowedIdentities":2,
            "urlGetOneTimeCode":format!("{login}/common/GetOneTimeCode"),"urlSessionState":format!("{login}/common/GetSessionState"),"iMaxPollAttempts":60,
            "urlPost":format!("{login}/common/login"),"urlGetCredentialType":format!("{login}/common/GetCredentialType")});
        if let Some(method) = retry_method {
            config["retryMethod"] = json!(method);
        }
        self.page(config, hint)
    }
}
impl EntraServer {
    pub(super) fn retry_browser_login(
        &mut self,
        id: String,
        session: LoginSession,
        form: &HashMap<String, String>,
    ) -> Result<Reply> {
        let authority = format!("https://{}", self.config.hosts[0]);
        let method = if form.contains_key("passwd") {
            "Password"
        } else {
            "AccessPass"
        };
        let page = session.sign_in_page(
            &authority,
            &id,
            form.get("login").map(String::as_str),
            Some(method),
        )?;
        self.sessions.insert(id, session);
        Ok(page)
    }
}

pub(super) fn asset(path: &str) -> Reply {
    if path.ends_with(".js") {
        Reply::text(
            include_str!("browser/sign-in.js").into(),
            "text/javascript; charset=utf-8",
        )
    } else {
        Reply::text(
            include_str!("browser/sign-in.css").into(),
            "text/css; charset=utf-8",
        )
    }
}

pub(super) fn error_redirect(selection: &Selection, error: &str) -> Result<Reply> {
    let mut url = Url::parse(&selection.redirect)?;
    url.query_pairs_mut().append_pair("error", error);
    if let Some(state) = &selection.state {
        url.query_pairs_mut().append_pair("state", state);
    }
    Ok(Reply::redirect(url.into()))
}

pub(super) fn navigation_error(
    request: &Request,
    path: &str,
    failure: Option<Failure>,
) -> Option<Reply> {
    let navigating = request
        .headers
        .get("sec-fetch-mode")
        .is_some_and(|mode| mode == "navigate");
    let login_page = path.ends_with("/authorize")
        || matches!(
            path,
            "/common/login"
                | "/common/fido"
                | "/common/SAS/ProcessAuth"
                | "/common/browser/cancel"
                | "/common/sspr/confirm"
        );
    if !navigating || !login_page {
        return None;
    }
    let mut reply = Reply::text(
        include_str!("browser/ended.html").into(),
        "text/html; charset=utf-8",
    );
    reply.status = failure.map(|kind| kind.status(false)).unwrap_or(400);
    reply.headers.extend([
        ("Cache-Control".into(), "no-store".into()),
        ("Referrer-Policy".into(), "no-referrer".into()),
        (
            "Content-Security-Policy".into(),
            "default-src 'none'; style-src 'self'; frame-ancestors 'none'".into(),
        ),
    ]);
    Some(reply)
}
