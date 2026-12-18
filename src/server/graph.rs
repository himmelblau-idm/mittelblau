//! Graph operations over the selected directory partition. Management APIs
//! require explicit consent, including when the target is the signed-in user.
use super::authentication::TemporaryAccessPass;
use super::*;

impl EntraServer {
    pub(super) fn graph_user(&self) -> Value {
        json!({"id":self.config.oid,"displayName":self.config.display_name,"userPrincipalName":self.config.user,
            "onPremisesSamAccountName":self.oauth.user_attributes.get("onPremisesSamAccountName").unwrap_or(&Value::Null),
            "onPremisesExtensionAttributes":self.oauth.user_attributes.get("onPremisesExtensionAttributes").cloned().unwrap_or_else(||json!({})),
            "onPremisesSecurityIdentifier":self.oauth.user_attributes.get("onPremisesSecurityIdentifier").unwrap_or(&Value::Null),
            "accountEnabled":true})
    }
    /// Directory attributes are supplied by the embedding provider. Authentication
    /// identities and credential policy cannot be overwritten by Graph metadata.
    pub fn set_user_attributes(&mut self, attributes: Value) -> Result<()> {
        ensure!(attributes.is_object(), "user attributes must be an object");
        ensure!(
            attributes
                .as_object()
                .is_some_and(|object| object.keys().all(|key| matches!(
                    key.as_str(),
                    "onPremisesSamAccountName"
                        | "onPremisesExtensionAttributes"
                        | "onPremisesSecurityIdentifier"
                ))),
            "unsupported user attribute"
        );
        self.mark_dirty();
        self.oauth.user_attributes = attributes;
        Ok(())
    }
    pub(super) fn graph_route(
        &mut self,
        request: &Request,
        path: &str,
        query: &HashMap<String, String>,
        data: &Value,
    ) -> Result<Option<Reply>> {
        let decoded = percent_encoding::percent_decode_str(path).decode_utf8()?;
        let parts: Vec<_> = decoded.split('/').collect();
        let version = parts.get(1).copied().unwrap_or("");
        if !matches!(version, "v1.0" | "beta") {
            return Ok(None);
        }
        let method = request.method.as_str();
        let time = self.time()?;
        if parts.contains(&"temporaryAccessPassMethods") {
            self.bearer(
                request,
                GRAPH_AUDIENCES,
                "UserAuthenticationMethod.ReadWrite.All",
            )?;
            if matches!(method, "POST" | "DELETE") {
                require(
                    has_mfa(&self.bearer_grant(request)?.selection.amr),
                    Failure::Forbidden,
                    "MFA required to manage authentication methods",
                )?;
            }
            let (user, suffix) = match parts.as_slice() {
                [
                    "",
                    _,
                    "users",
                    user,
                    "authentication",
                    "temporaryAccessPassMethods",
                    suffix @ ..,
                ] => (*user, suffix),
                [
                    "",
                    _,
                    "me",
                    "authentication",
                    "temporaryAccessPassMethods",
                    suffix @ ..,
                ] => (self.config.oid.as_str(), suffix),
                _ => {
                    return Err(reject(
                        Failure::NotFound,
                        "unknown authentication method route",
                    ));
                }
            };
            require(
                user == self.config.oid || user.eq_ignore_ascii_case(&self.config.user),
                Failure::NotFound,
                "unknown user",
            )?;
            let value = match method {
                "GET" if suffix.is_empty() => {
                    json!({"value":self.authentication.policy.tap.as_ref().map(|tap|tap.metadata(time)).transpose()?.into_iter().collect::<Vec<_>>()})
                }
                "GET" if suffix.len() == 1 => {
                    let tap = self
                        .authentication
                        .policy
                        .tap
                        .as_ref()
                        .filter(|tap| tap.id() == suffix[0])
                        .ok_or_else(|| reject(Failure::NotFound, "unknown TAP"))?;
                    tap.metadata(time)?
                }
                "POST" if suffix.is_empty() => {
                    let minutes = data
                        .get("lifetimeInMinutes")
                        .and_then(Value::as_u64)
                        .unwrap_or(60);
                    require(
                        (10..=43200).contains(&minutes),
                        Failure::InvalidRequest,
                        "invalid TAP lifetime",
                    )?;
                    let starts = match data.get("startDateTime") {
                        None | Some(Value::Null) => time,
                        Some(Value::String(value)) => u64::try_from(
                            time::OffsetDateTime::parse(
                                value,
                                &time::format_description::well_known::Rfc3339,
                            )?
                            .unix_timestamp(),
                        )?,
                        _ => return Err(reject(Failure::InvalidRequest, "invalid TAP start date")),
                    };
                    let single = data
                        .get("isUsableOnce")
                        .and_then(Value::as_bool)
                        .unwrap_or(true);
                    let secret = handle()?;
                    let tap = TemporaryAccessPass::new(
                        &secret,
                        starts,
                        starts.checked_add(minutes * 60).ok_or_else(|| {
                            reject(Failure::InvalidRequest, "invalid TAP expiration")
                        })?,
                        single,
                    )?;
                    let mut value = tap.metadata(time)?;
                    value["temporaryAccessPass"] = json!(secret);
                    self.replace_tap(Some(tap));
                    value
                }
                "DELETE" if suffix.len() == 1 => {
                    require(
                        self.authentication
                            .policy
                            .tap
                            .as_ref()
                            .is_some_and(|tap| tap.id() == suffix[0]),
                        Failure::NotFound,
                        "unknown TAP",
                    )?;
                    self.replace_tap(None);
                    return Ok(Some(Reply {
                        status: 204,
                        headers: vec![],
                        body: vec![],
                    }));
                }
                _ => return Err(reject(Failure::NotFound, "unknown TAP operation")),
            };
            let mut reply = Reply::json(value)?;
            if method == "POST" {
                reply.status = 201;
            }
            return Ok(Some(reply));
        }
        if method != "GET" {
            return Ok(None);
        }
        let mut value = match parts.as_slice() {
            ["", _, "users"] => {
                self.bearer(request, GRAPH_AUDIENCES, "User.Read.All")?;
                json!({"value":[self.graph_user()]})
            }
            ["", _, "groups"] => {
                self.bearer(request, GRAPH_AUDIENCES, "GroupMember.Read.All")?;
                let mut groups = self.config.extra_groups.clone();
                groups.push((self.config.group.clone(), self.config.group_name.clone()));
                if let Some(filter) = query.get("$filter") {
                    let name = filter
                        .strip_prefix("displayName eq '")
                        .and_then(|f| f.strip_suffix('\''))
                        .ok_or_else(|| reject(Failure::InvalidRequest, "unsupported group filter"))?
                        .replace("''", "'");
                    groups.retain(|(_, display)| *display == name);
                }
                json!({"value":groups.into_iter().map(|(id,name)|json!({"id":id,"displayName":name,"securityEnabled":true})).collect::<Vec<_>>()})
            }
            ["", _, "groups", id] => {
                self.bearer(request, GRAPH_AUDIENCES, "GroupMember.Read.All")?;
                let name = if *id == self.config.group {
                    Some(&self.config.group_name)
                } else {
                    self.config
                        .extra_groups
                        .iter()
                        .find(|(oid, _)| oid == id)
                        .map(|(_, name)| name)
                }
                .ok_or_else(|| reject(Failure::NotFound, "unknown group"))?;
                json!({"id":id,"displayName":name,"securityEnabled":true,"onPremisesExtensionAttributes":{}})
            }
            ["", _, "me"] if version == "beta" => {
                self.bearer(request, GRAPH_AUDIENCES, "User.Read")?;
                self.graph_user()
            }
            ["", _, "users", user] if version == "beta" => {
                self.bearer(request, GRAPH_AUDIENCES, "User.Read")?;
                require(
                    *user == self.config.oid || user.eq_ignore_ascii_case(&self.config.user),
                    Failure::NotFound,
                    "unknown user",
                )?;
                self.graph_user()
            }
            _ => return Ok(None),
        };
        if let Some(select) = query.get("$select") {
            let select: Vec<_> = select.split(',').collect();
            let project = |row: &mut Value| {
                if let Some(object) = row.as_object_mut() {
                    object.retain(|name, _| select.contains(&name.as_str()));
                }
            };
            if let Some(rows) = value.get_mut("value").and_then(Value::as_array_mut) {
                for row in rows {
                    project(row);
                }
            } else {
                project(&mut value);
            }
        }
        Ok(Some(Reply::json(value)?))
    }
}
