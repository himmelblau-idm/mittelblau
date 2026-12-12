//! ESTS authenticated password-change job and confirmation protocol (§2.17).
use super::authentication::Password;
use super::*;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
pub(super) struct PasswordChange {
    pub login: LoginSession,
    replacement: Option<Password>,
}
impl EntraServer {
    pub(super) fn change_password_page(
        &mut self,
        id: String,
        mut login: LoginSession,
    ) -> Result<Reply> {
        require(
            self.authentication.credentials.is_none(),
            Failure::InvalidGrant,
            "directory password changes require directory integration",
        )?;
        require(
            !(self.authentication.policy.require_mfa || login.selection.force_mfa)
                || has_mfa(&login.selection.amr),
            Failure::InteractionRequired,
            "MFA required before password change",
        )?;
        login.flow = handle()?;
        login.context = handle()?;
        login.canary = handle()?;
        let authority = format!("https://{}", self.config.hosts[0]);
        let reply = login.page(
            json!({
                "pgid": "ConvergedChangePassword", "sessionId": id, "sFT": login.flow,
                "sCtx": login.context, "canary": login.canary,
                "urlAsyncSsprBegin": format!("{authority}/common/sspr/begin"),
                "urlAsyncSsprPoll": format!("{authority}/common/sspr/poll"),
                "urlPost": format!("{authority}/common/sspr/confirm"),
            }),
            Some(&self.config.user),
        )?;
        self.authentication.password_changes.insert(
            id,
            PasswordChange {
                login,
                replacement: None,
            },
        );
        Ok(reply)
    }
    pub(super) fn password_change(&mut self, path: &str, data: &Value) -> Result<Reply> {
        self.check_login_limit()?;
        let context = field(data, "Ctx")?;
        let flow = field(data, "FlowToken")?;
        let id = self
            .authentication
            .password_changes
            .iter()
            .find(|(_, job)| job.login.context == context && job.login.flow == flow)
            .map(|(id, _)| id.clone())
            .ok_or_else(|| reject(Failure::InvalidGrant, "unknown password-change job"))?;
        let job = &self.authentication.password_changes[&id];
        require(
            !(self.authentication.policy.require_mfa || job.login.selection.force_mfa)
                || has_mfa(&job.login.selection.amr),
            Failure::InteractionRequired,
            "MFA required before password change",
        )?;
        match path {
            "/common/sspr/begin" => {
                let user = self.config.user.clone();
                require(
                    self.verify_password(&user, field(data, "OldPassword")?)?,
                    Failure::InvalidGrant,
                    "invalid current password",
                )?;
                let new = field(data, "NewPassword")?;
                require(
                    new.len() >= 12 && new.len() <= 1024 && new != field(data, "OldPassword")?,
                    Failure::InvalidRequest,
                    "new password must differ and have at least twelve characters",
                )?;
                let replacement = Password::new(new)?;
                let job = self
                    .authentication
                    .password_changes
                    .get_mut(&id)
                    .ok_or_else(|| reject(Failure::InvalidGrant, "password-change job expired"))?;
                job.replacement = Some(replacement);
                job.login.flow = handle()?;
                job.login.context = handle()?;
                Reply::json(
                    json!({"IsJobPending":true,"Ctx":job.login.context,"FlowToken":job.login.flow,"CoupledDataCenter":"local","CoupledScaleUnit":"local","ErrorMessage":Value::Null}),
                )
            }
            "/common/sspr/poll" => {
                let job = &self.authentication.password_changes[&id];
                require(
                    job.replacement.is_some(),
                    Failure::InvalidGrant,
                    "password job not started",
                )?;
                Reply::json(
                    json!({"IsJobPending":false,"Ctx":job.login.context,"FlowToken":job.login.flow,"CoupledDataCenter":"local","CoupledScaleUnit":"local","ErrorMessage":Value::Null}),
                )
            }
            "/common/sspr/confirm" => {
                let user = self.config.user.clone();
                require(
                    self.verify_password(&user, field(data, "currentpasswd")?)?,
                    Failure::InvalidGrant,
                    "invalid current password",
                )?;
                let job = &self.authentication.password_changes[&id];
                require(
                    field(data, "canary")? == job.login.canary
                        && job
                            .replacement
                            .as_ref()
                            .map(|p| p.verify(field(data, "confirmnewpasswd")?))
                            .transpose()?
                            .unwrap_or(false),
                    Failure::InvalidGrant,
                    "password confirmation mismatch",
                )?;
                let job = self
                    .authentication
                    .password_changes
                    .remove(&id)
                    .ok_or_else(|| reject(Failure::InvalidGrant, "password job consumed"))?;
                self.authentication.policy.password = job.replacement;
                self.authentication.policy.password_change_required = false;
                // A password change invalidates every old sign-in artifact.
                self.sessions.clear();
                self.codes.clear();
                self.refresh.clear();
                self.access.clear();
                self.prts.clear();
                self.authentication.clear_pending();
                if job.login.browser {
                    return Ok(Reply::redirect(self.code(job.login.selection)?));
                }
                Reply::json(json!({"Success":true}))
            }
            _ => Err(reject(Failure::NotFound, "unknown password-change route")),
        }
    }
}
