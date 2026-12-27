//! Zero-I/O wire models and response parsers for WeChat Mini Program OpenAPI & `jscode2session`.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use svrkit_core::SecretString;

use crate::error::WechatApiError;

/// Official WeChat Mini Program release channel (`develop` / `trial` / `release`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MiniappVersionType {
    Develop,
    Trial,
    Release,
}

impl MiniappVersionType {
    /// Wire representation used by `wxopen/updatablemsg/send` (`develop` / `trial` / `release`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Develop => "develop",
            Self::Trial => "trial",
            Self::Release => "release",
        }
    }

    /// Wire representation used by `message/subscribe/send` (`developer` / `trial` / `formal`).
    #[must_use]
    pub const fn as_subscribe_state(self) -> &'static str {
        match self {
            Self::Develop => "developer",
            Self::Trial => "trial",
            Self::Release => "formal",
        }
    }
}

/// Verified WeChat identity returned by `sns/jscode2session` (100% private fields).
///
/// `session_key` is stored as a redacted [`SecretString`] and never printed in [`fmt::Debug`].
#[derive(Clone)]
pub struct WechatSessionIdentity {
    openid: String,
    unionid: Option<String>,
    session_key: Option<SecretString>,
}

impl PartialEq for WechatSessionIdentity {
    fn eq(&self, other: &Self) -> bool {
        self.openid == other.openid
            && self.unionid == other.unionid
            && self.session_key() == other.session_key()
    }
}

impl Eq for WechatSessionIdentity {}

impl fmt::Debug for WechatSessionIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WechatSessionIdentity")
            .field("openid", &self.openid)
            .field("unionid", &self.unionid)
            .field("has_session_key", &self.session_key.is_some())
            .finish()
    }
}

impl WechatSessionIdentity {
    /// Constructs a [`WechatSessionIdentity`], discarding blank `session_key` values.
    #[must_use]
    pub fn new(openid: String, unionid: Option<String>, session_key: Option<String>) -> Self {
        let secret = session_key
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .map(SecretString::new);
        Self {
            openid,
            unionid,
            session_key: secret,
        }
    }

    #[must_use]
    pub fn openid(&self) -> &str {
        &self.openid
    }

    #[must_use]
    pub fn unionid(&self) -> Option<&str> {
        self.unionid.as_deref()
    }

    /// Returns the raw WeChat `session_key` strictly for encrypted server-side storage.
    #[must_use]
    pub fn session_key(&self) -> Option<&str> {
        self.session_key.as_ref().map(SecretString::expose_secret)
    }
}

/// Payload for `POST /cgi-bin/message/subscribe/send` (100% private fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WechatSubscribeSendPayload {
    touser: String,
    template_id: String,
    page: String,
    data: BTreeMap<String, String>,
    miniprogram_state: String,
}

impl WechatSubscribeSendPayload {
    pub fn new(
        touser: impl Into<String>,
        template_id: impl Into<String>,
        page: impl Into<String>,
        data: BTreeMap<String, String>,
        version_type: MiniappVersionType,
    ) -> Result<Self, WechatApiError> {
        let touser = touser.into().trim().to_owned();
        let template_id = template_id.into().trim().to_owned();
        if touser.is_empty() {
            return Err(WechatApiError::InvalidInput(
                "subscribe message touser must not be empty".to_owned(),
            ));
        }
        if template_id.is_empty() {
            return Err(WechatApiError::InvalidInput(
                "subscribe message template_id must not be empty".to_owned(),
            ));
        }
        Ok(Self {
            touser,
            template_id,
            page: page.into(),
            data,
            miniprogram_state: version_type.as_subscribe_state().to_owned(),
        })
    }

    #[must_use]
    pub fn touser(&self) -> &str {
        &self.touser
    }

    #[must_use]
    pub fn template_id(&self) -> &str {
        &self.template_id
    }

    #[must_use]
    pub fn page(&self) -> &str {
        &self.page
    }

    #[must_use]
    pub const fn data(&self) -> &BTreeMap<String, String> {
        &self.data
    }

    #[must_use]
    pub fn miniprogram_state(&self) -> &str {
        &self.miniprogram_state
    }
}

/// Result of `GET /cgi-bin/message/wxopen/activityid/create` (100% private fields).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WechatActivityIdResult {
    activity_id: String,
    expiration_time_s: i64,
}

impl WechatActivityIdResult {
    #[must_use]
    pub fn new(activity_id: impl Into<String>, expiration_time_s: i64) -> Self {
        Self {
            activity_id: activity_id.into(),
            expiration_time_s,
        }
    }

    #[must_use]
    pub fn activity_id(&self) -> &str {
        &self.activity_id
    }

    #[must_use]
    pub const fn expiration_time_s(&self) -> i64 {
        self.expiration_time_s
    }
}

/// Official WeChat `template_info.parameter_list` key-value entry (`name`, `value`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdatableMsgParam {
    name: String,
    value: String,
}

impl UpdatableMsgParam {
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Result<Self, WechatApiError> {
        let name = name.into().trim().to_owned();
        if name.is_empty() {
            return Err(WechatApiError::InvalidInput(
                "updatable message parameter name must not be empty".to_owned(),
            ));
        }
        Ok(Self {
            name,
            value: value.into(),
        })
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }
}

/// Generic official payload for `POST /cgi-bin/message/wxopen/updatablemsg/send` (100% private
/// fields).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WechatSetUpdatableMsgPayload {
    activity_id: String,
    target_state: i32,
    parameter_list: Vec<UpdatableMsgParam>,
    version_type: MiniappVersionType,
}

impl WechatSetUpdatableMsgPayload {
    pub fn new(
        activity_id: impl Into<String>,
        target_state: i32,
        parameter_list: Vec<UpdatableMsgParam>,
        version_type: MiniappVersionType,
    ) -> Result<Self, WechatApiError> {
        let activity_id = activity_id.into().trim().to_owned();
        if activity_id.is_empty() {
            return Err(WechatApiError::InvalidInput(
                "updatable message activity_id must not be empty".to_owned(),
            ));
        }
        Ok(Self {
            activity_id,
            target_state,
            parameter_list,
            version_type,
        })
    }

    #[must_use]
    pub fn with_param(mut self, param: UpdatableMsgParam) -> Self {
        self.parameter_list.push(param);
        self
    }

    #[must_use]
    pub fn activity_id(&self) -> &str {
        &self.activity_id
    }

    #[must_use]
    pub const fn target_state(&self) -> i32 {
        self.target_state
    }

    #[must_use]
    pub fn parameter_list(&self) -> &[UpdatableMsgParam] {
        &self.parameter_list
    }

    #[must_use]
    pub const fn version_type(&self) -> MiniappVersionType {
        self.version_type
    }
}

#[derive(Deserialize)]
struct JsCode2SessionRaw {
    openid: Option<String>,
    unionid: Option<String>,
    session_key: Option<String>,
    #[serde(default)]
    errcode: i64,
    errmsg: Option<String>,
}

/// Parses the JSON response body returned by `GET /sns/jscode2session`.
pub fn parse_jscode2session_response(
    raw_json: &str,
) -> Result<WechatSessionIdentity, WechatApiError> {
    let parsed: JsCode2SessionRaw = serde_json::from_str(raw_json)
        .map_err(|e| WechatApiError::InvalidResponse(e.to_string()))?;
    if parsed.errcode != 0 {
        return Err(WechatApiError::Upstream {
            errcode: parsed.errcode,
            errmsg: parsed.errmsg.unwrap_or_default(),
        });
    }
    let openid = parsed
        .openid
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            WechatApiError::InvalidResponse("jscode2session response missing openid".to_owned())
        })?;
    let unionid = parsed
        .unionid
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    Ok(WechatSessionIdentity::new(
        openid,
        unionid,
        parsed.session_key,
    ))
}

#[derive(Deserialize)]
struct RawTokenResp {
    access_token: Option<String>,
    expires_in: Option<u64>,
    #[serde(default)]
    errcode: i64,
    errmsg: Option<String>,
}

/// Parses the JSON response body returned by `GET /cgi-bin/token`.
pub fn parse_access_token_response(raw: &str) -> Result<(SecretString, u64), WechatApiError> {
    let parsed: RawTokenResp =
        serde_json::from_str(raw).map_err(|e| WechatApiError::InvalidResponse(e.to_string()))?;
    if parsed.errcode != 0 {
        return Err(WechatApiError::Upstream {
            errcode: parsed.errcode,
            errmsg: parsed.errmsg.unwrap_or_default(),
        });
    }
    let token = parsed
        .access_token
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| WechatApiError::InvalidResponse("missing access_token".to_owned()))?;
    let expires_in = parsed.expires_in.unwrap_or(7_200);
    Ok((SecretString::new(token), expires_in))
}

#[derive(Deserialize)]
struct RawErrcodeResp {
    #[serde(default)]
    errcode: i64,
    errmsg: Option<String>,
}

/// Verifies a standard WeChat OpenAPI `{ "errcode": 0 }` JSON acknowledgement.
pub fn parse_errcode_ok(raw: &str) -> Result<(), WechatApiError> {
    let parsed: RawErrcodeResp =
        serde_json::from_str(raw).map_err(|e| WechatApiError::InvalidResponse(e.to_string()))?;
    if parsed.errcode == 0 {
        Ok(())
    } else {
        Err(WechatApiError::Upstream {
            errcode: parsed.errcode,
            errmsg: parsed.errmsg.unwrap_or_default(),
        })
    }
}

#[derive(Deserialize)]
struct RawActivityIdResp {
    activity_id: Option<String>,
    expiration_time: Option<i64>,
    #[serde(default)]
    errcode: i64,
    errmsg: Option<String>,
}

/// Parses the JSON response body returned by `GET /cgi-bin/message/wxopen/activityid/create`.
pub fn parse_activity_id_response(raw: &str) -> Result<WechatActivityIdResult, WechatApiError> {
    let parsed: RawActivityIdResp =
        serde_json::from_str(raw).map_err(|e| WechatApiError::InvalidResponse(e.to_string()))?;
    if parsed.errcode != 0 {
        return Err(WechatApiError::Upstream {
            errcode: parsed.errcode,
            errmsg: parsed.errmsg.unwrap_or_default(),
        });
    }
    let activity_id = parsed
        .activity_id
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| WechatApiError::InvalidResponse("missing activity_id".to_owned()))?;
    let expiration_time_s = parsed.expiration_time.unwrap_or(0);
    Ok(WechatActivityIdResult::new(activity_id, expiration_time_s))
}

#[cfg(test)]
mod tests {
    use svrkit_core::{ApplicationError, ErrorKind};

    use super::*;

    #[test]
    fn parses_jscode2session_and_redacts_session_key() {
        let ok = parse_jscode2session_response(
            r#"{"openid":"o-123","session_key":"top-secret-key","unionid":"u-999"}"#,
        )
        .ok();
        assert!(ok.is_some());
        if let Some(id) = ok {
            assert_eq!(id.openid(), "o-123");
            assert_eq!(id.unionid(), Some("u-999"));
            assert_eq!(id.session_key(), Some("top-secret-key"));
            assert!(!format!("{id:?}").contains("top-secret-key"));
        }

        let err = parse_jscode2session_response(r#"{"errcode":40029,"errmsg":"invalid code"}"#);
        assert!(err.is_err());
        if let Err(e) = err {
            let app = ApplicationError::from(e);
            assert_eq!(app.kind(), ErrorKind::Unauthenticated);
            assert_eq!(app.code(), "INVALID_WECHAT_CODE");
        }
    }

    #[test]
    fn parses_token_activity_id_errcode_and_generic_updatable_msg()
    -> Result<(), Box<dyn std::error::Error>> {
        let (secret, exp) =
            parse_access_token_response(r#"{"access_token":"tok_123","expires_in":7200}"#)?;
        assert_eq!(secret.expose_secret(), "tok_123");
        assert_eq!(exp, 7_200);

        let act = parse_activity_id_response(
            r#"{"activity_id":"wx_act_999","expiration_time":1900000000,"errcode":0,"errmsg":"ok"}"#,
        )?;
        assert_eq!(act.activity_id(), "wx_act_999");
        assert_eq!(act.expiration_time_s(), 1_900_000_000);

        let invalid = parse_errcode_ok(r#"{"errcode":40001,"errmsg":"invalid credential"}"#);
        assert!(
            invalid
                .as_ref()
                .is_err_and(WechatApiError::is_token_invalid)
        );

        let payload = WechatSetUpdatableMsgPayload::new(
            "wx_act_999",
            1,
            vec![
                UpdatableMsgParam::new("path", "/pages/order/detail?id=42")?,
                UpdatableMsgParam::new("status_label", "ready")?,
            ],
            MiniappVersionType::Trial,
        )?;
        assert_eq!(payload.version_type().as_str(), "trial");
        assert_eq!(payload.parameter_list().len(), 2);
        Ok(())
    }
}
