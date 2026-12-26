//! Zero-I/O wire models and response parsers for WeChat Mini Program OpenAPI & `jscode2session`.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use svrkit_core::SecretString;

use crate::error::WechatApiError;

/// Verified WeChat identity returned by `sns/jscode2session`.
///
/// `session_key` is stored as a redacted [`SecretString`] and never printed in [`fmt::Debug`].
#[derive(Clone)]
pub struct WechatSessionIdentity {
    pub openid: String,
    pub unionid: Option<String>,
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

    /// Returns the raw WeChat `session_key` strictly for encrypted server-side storage.
    #[must_use]
    pub fn session_key(&self) -> Option<&str> {
        self.session_key.as_ref().map(SecretString::expose_secret)
    }
}

/// Payload for `POST /cgi-bin/message/subscribe/send`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WechatSubscribeSendPayload {
    pub touser: String,
    pub template_id: String,
    pub page: String,
    pub data: BTreeMap<String, String>,
    pub miniprogram_state: String,
}

/// Result of `GET /cgi-bin/message/wxopen/activityid/create`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WechatActivityIdResult {
    pub activity_id: String,
    pub expiration_time_s: i64,
}

/// Payload for `POST /cgi-bin/message/wxopen/updatablemsg/send`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WechatSetUpdatableMsgPayload {
    pub activity_id: String,
    pub target_state: i32,
    pub confirmed_count: u32,
    pub capacity: u32,
    pub path: String,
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
    Ok(WechatActivityIdResult {
        activity_id,
        expiration_time_s,
    })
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
            assert_eq!(id.openid, "o-123");
            assert_eq!(id.unionid.as_deref(), Some("u-999"));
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
    fn parses_token_activity_id_and_errcode() {
        let tok = parse_access_token_response(r#"{"access_token":"tok_123","expires_in":7200}"#);
        assert!(tok.is_ok());
        if let Ok((secret, exp)) = tok {
            assert_eq!(secret.expose_secret(), "tok_123");
            assert_eq!(exp, 7_200);
        }

        let act = parse_activity_id_response(
            r#"{"activity_id":"wx_act_999","expiration_time":1900000000,"errcode":0,"errmsg":"ok"}"#,
        );
        assert_eq!(
            act,
            Ok(WechatActivityIdResult {
                activity_id: "wx_act_999".to_owned(),
                expiration_time_s: 1_900_000_000,
            })
        );

        let invalid = parse_errcode_ok(r#"{"errcode":40001,"errmsg":"invalid credential"}"#);
        assert!(
            invalid
                .as_ref()
                .is_err_and(WechatApiError::is_token_invalid)
        );
    }
}
