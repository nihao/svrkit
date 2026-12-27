//! Async WeChat Mini Program OpenAPI & `jscode2session` HTTP client backed by
//! `svrkit-http-client` (`JsonTransport` + `SingleflightTokenCache`).

use std::fmt;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use serde_json::{Value, json};
use svrkit_core::{BoxFuture, SecretString};
use svrkit_http_client::{
    FetchedToken, HttpBaseUrl, JsonTransport, RequestOptions, SingleflightTokenCache,
    TransportConfig, TransportError,
};
use svrkit_runtime::EpochClock;

use super::codec::{
    WechatActivityIdResult, WechatSessionIdentity, WechatSetUpdatableMsgPayload,
    WechatSubscribeSendPayload, parse_access_token_response, parse_activity_id_response,
    parse_errcode_ok, parse_jscode2session_response,
};
use crate::error::WechatApiError;

const DEFAULT_WECHAT_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_WECHAT_RESPONSE_BYTES: usize = 128 * 1024;
const TOKEN_REFRESH_MARGIN: Duration = Duration::from_secs(300);

/// Object-safe port for exchanging a WeChat Mini Program `wx.login()` code for
/// `(openid, unionid, session_key)`.
pub trait WechatCodeExchange: Send + Sync {
    /// Exchanges a one-time `wx.login()` code via `GET /sns/jscode2session`.
    fn exchange_code<'a>(
        &'a self,
        code: &'a str,
        app_id_override: Option<&'a str>,
    ) -> BoxFuture<'a, Result<WechatSessionIdentity, WechatApiError>>;
}

/// Object-safe port for WeChat Mini Program server-side OpenAPI calls.
pub trait WechatMiniAppClient: Send + Sync {
    /// True when real credentials (or an active test double) are configured for live calls.
    fn is_configured(&self) -> bool;

    /// Calls `POST /cgi-bin/message/subscribe/send`.
    fn send_subscribe_message<'a>(
        &'a self,
        payload: &'a WechatSubscribeSendPayload,
    ) -> BoxFuture<'a, Result<(), WechatApiError>>;

    /// Calls `GET /cgi-bin/message/wxopen/activityid/create`.
    fn create_activity_id(&self) -> BoxFuture<'_, Result<WechatActivityIdResult, WechatApiError>>;

    /// Calls `POST /cgi-bin/message/wxopen/updatablemsg/send`.
    fn set_updatable_msg<'a>(
        &'a self,
        payload: &'a WechatSetUpdatableMsgPayload,
    ) -> BoxFuture<'a, Result<(), WechatApiError>>;
}

/// Production HTTP client for WeChat Mini Program `jscode2session` and OpenAPI endpoints with
/// singleflight `access_token` caching and single-retry invalid-token recovery.
#[derive(Clone)]
pub struct HttpWechatMiniAppClient {
    base_url: String,
    app_id: String,
    app_secret: Option<SecretString>,
    timeout: Duration,
    transport_override: Option<JsonTransport>,
    cached_transport: Arc<OnceLock<JsonTransport>>,
    token_cache: SingleflightTokenCache,
}

impl fmt::Debug for HttpWechatMiniAppClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpWechatMiniAppClient")
            .field("base_url", &self.base_url)
            .field("app_id", &self.app_id)
            .field("configured", &self.is_configured())
            .finish()
    }
}

impl HttpWechatMiniAppClient {
    /// Constructs a client targeting `base_url` (usually `"https://api.weixin.qq.com"`).
    #[must_use]
    pub fn new(
        base_url: impl Into<String>,
        app_id: impl Into<String>,
        app_secret: Option<SecretString>,
    ) -> Self {
        Self::with_clock(base_url, app_id, app_secret, EpochClock::system())
    }

    /// Constructs a client with an explicit [`EpochClock`] for deterministic token expiry tests.
    #[must_use]
    pub fn with_clock(
        base_url: impl Into<String>,
        app_id: impl Into<String>,
        app_secret: Option<SecretString>,
        clock: EpochClock,
    ) -> Self {
        Self {
            base_url: base_url.into().trim().trim_end_matches('/').to_owned(),
            app_id: app_id.into().trim().to_owned(),
            app_secret: app_secret.filter(|s| !s.expose_secret().trim().is_empty()),
            timeout: DEFAULT_WECHAT_TIMEOUT,
            transport_override: None,
            cached_transport: Arc::new(OnceLock::new()),
            token_cache: SingleflightTokenCache::new(clock, TOKEN_REFRESH_MARGIN),
        }
    }

    /// Overrides the per-request timeout.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self.cached_transport = Arc::new(OnceLock::new());
        self
    }

    /// Injects a custom [`JsonTransport`] (for example `JsonTransport::from_router` in tests or a
    /// transport carrying a strict `OutboundUrlPolicy`).
    #[must_use]
    pub fn with_transport(mut self, transport: JsonTransport) -> Self {
        self.transport_override = Some(transport);
        self
    }

    fn build_transport(&self) -> Result<JsonTransport, WechatApiError> {
        if let Some(transport) = &self.transport_override {
            return Ok(transport.clone());
        }
        if let Some(cached) = self.cached_transport.get() {
            return Ok(cached.clone());
        }
        let created = JsonTransport::new(
            TransportConfig::default()
                .with_first_byte_timeout(self.timeout)
                .with_total_wall_timeout(self.timeout)
                .with_max_response_bytes(MAX_WECHAT_RESPONSE_BYTES)
                .with_no_proxy(true),
        )
        .map_err(map_transport_err)?;
        Ok(self.cached_transport.get_or_init(|| created).clone())
    }

    async fn get_access_token(&self) -> Result<SecretString, WechatApiError> {
        let secret = self
            .app_secret
            .as_ref()
            .ok_or(WechatApiError::Unconfigured)?;
        if self.app_id.is_empty() {
            return Err(WechatApiError::Unconfigured);
        }

        self.token_cache
            .get_or_refresh(|| async {
                let url = HttpBaseUrl::parse(&format!("{}/cgi-bin/token", self.base_url))
                    .map_err(|e| WechatApiError::Transport(e.to_string()))?;
                let transport = self.build_transport()?;
                let options = RequestOptions::new()
                    .with_query_param("grant_type", "client_credential")
                    .with_query_param("appid", &self.app_id)
                    .with_query_param("secret", secret.expose_secret().trim());
                let raw = transport
                    .get_text(&url, &options)
                    .await
                    .map_err(map_transport_err)?;
                let (token, expires_in_secs) = parse_access_token_response(&raw)?;
                Ok(FetchedToken::new(
                    token,
                    Duration::from_secs(expires_in_secs),
                ))
            })
            .await
    }

    async fn post_json_with_retry<T>(
        &self,
        path: &str,
        body: &Value,
        parse: fn(&str) -> Result<T, WechatApiError>,
    ) -> Result<T, WechatApiError> {
        let token = self.get_access_token().await?;
        let first = self
            .post_json_once(path, body, &token)
            .await
            .and_then(|raw| parse(&raw));
        match first {
            Err(err) if err.is_token_invalid() => {
                self.token_cache.invalidate_if_matches(&token).await;
                let refreshed = self.get_access_token().await?;
                let raw = self.post_json_once(path, body, &refreshed).await?;
                parse(&raw)
            }
            other => other,
        }
    }

    async fn get_text_with_retry<T>(
        &self,
        path: &str,
        parse: fn(&str) -> Result<T, WechatApiError>,
    ) -> Result<T, WechatApiError> {
        let token = self.get_access_token().await?;
        let first = self
            .get_text_once(path, &token)
            .await
            .and_then(|raw| parse(&raw));
        match first {
            Err(err) if err.is_token_invalid() => {
                self.token_cache.invalidate_if_matches(&token).await;
                let refreshed = self.get_access_token().await?;
                let raw = self.get_text_once(path, &refreshed).await?;
                parse(&raw)
            }
            other => other,
        }
    }

    async fn post_json_once(
        &self,
        path: &str,
        body: &Value,
        token: &SecretString,
    ) -> Result<String, WechatApiError> {
        let url = HttpBaseUrl::parse(&format!("{}{}", self.base_url, path))
            .map_err(|e| WechatApiError::Transport(e.to_string()))?;
        let transport = self.build_transport()?;
        let options = RequestOptions::new().with_query_param("access_token", token.expose_secret());
        transport
            .post_json_text(&url, body, &options)
            .await
            .map_err(map_transport_err)
    }

    async fn get_text_once(
        &self,
        path: &str,
        token: &SecretString,
    ) -> Result<String, WechatApiError> {
        let url = HttpBaseUrl::parse(&format!("{}{}", self.base_url, path))
            .map_err(|e| WechatApiError::Transport(e.to_string()))?;
        let transport = self.build_transport()?;
        let options = RequestOptions::new().with_query_param("access_token", token.expose_secret());
        transport
            .get_text(&url, &options)
            .await
            .map_err(map_transport_err)
    }
}

impl WechatCodeExchange for HttpWechatMiniAppClient {
    fn exchange_code<'a>(
        &'a self,
        code: &'a str,
        app_id_override: Option<&'a str>,
    ) -> BoxFuture<'a, Result<WechatSessionIdentity, WechatApiError>> {
        Box::pin(async move {
            let trimmed_code = code.trim();
            if trimmed_code.is_empty() {
                return Err(WechatApiError::InvalidInput(
                    "WeChat login code must not be empty".to_owned(),
                ));
            }
            let secret = self
                .app_secret
                .as_ref()
                .ok_or(WechatApiError::Unconfigured)?;
            let effective_app_id = app_id_override
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(self.app_id.as_str());
            if effective_app_id.is_empty() {
                return Err(WechatApiError::Unconfigured);
            }

            let url = HttpBaseUrl::parse(&format!("{}/sns/jscode2session", self.base_url))
                .map_err(|e| WechatApiError::Transport(e.to_string()))?;
            let transport = self.build_transport()?;
            let options = RequestOptions::new()
                .with_query_param("appid", effective_app_id)
                .with_query_param("secret", secret.expose_secret().trim())
                .with_query_param("js_code", trimmed_code)
                .with_query_param("grant_type", "authorization_code");
            let body = transport
                .get_text(&url, &options)
                .await
                .map_err(map_transport_err)?;
            parse_jscode2session_response(&body)
        })
    }
}

impl WechatMiniAppClient for HttpWechatMiniAppClient {
    fn is_configured(&self) -> bool {
        !self.app_id.is_empty() && self.app_secret.is_some()
    }

    fn send_subscribe_message<'a>(
        &'a self,
        payload: &'a WechatSubscribeSendPayload,
    ) -> BoxFuture<'a, Result<(), WechatApiError>> {
        Box::pin(async move {
            let mut data_map = serde_json::Map::new();
            for (k, v) in &payload.data {
                data_map.insert(k.clone(), json!({ "value": v }));
            }
            let body = json!({
                "touser": payload.touser,
                "template_id": payload.template_id,
                "page": payload.page,
                "miniprogram_state": payload.miniprogram_state,
                "lang": "zh_CN",
                "data": Value::Object(data_map),
            });
            self.post_json_with_retry("/cgi-bin/message/subscribe/send", &body, parse_errcode_ok)
                .await
        })
    }

    fn create_activity_id(&self) -> BoxFuture<'_, Result<WechatActivityIdResult, WechatApiError>> {
        Box::pin(async move {
            self.get_text_with_retry(
                "/cgi-bin/message/wxopen/activityid/create",
                parse_activity_id_response,
            )
            .await
        })
    }

    fn set_updatable_msg<'a>(
        &'a self,
        payload: &'a WechatSetUpdatableMsgPayload,
    ) -> BoxFuture<'a, Result<(), WechatApiError>> {
        Box::pin(async move {
            let body = json!({
                "activity_id": payload.activity_id,
                "target_state": payload.target_state,
                "template_info": {
                    "parameter_list": [
                        { "name": "member_count", "value": payload.confirmed_count.to_string() },
                        { "name": "room_limit", "value": payload.capacity.to_string() },
                        { "name": "path", "value": payload.path },
                        { "name": "version_type", "value": "release" },
                    ]
                }
            });
            self.post_json_with_retry(
                "/cgi-bin/message/wxopen/updatablemsg/send",
                &body,
                parse_errcode_ok,
            )
            .await
        })
    }
}

fn map_transport_err(err: TransportError) -> WechatApiError {
    match err {
        TransportError::FirstByteTimeout { .. }
        | TransportError::ChunkIdleTimeout { .. }
        | TransportError::TotalWallTimeout { .. } => WechatApiError::Timeout(err.to_string()),
        other => WechatApiError::Transport(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unconfigured_client_fails_closed_and_redacts_secret_in_debug() {
        let client = HttpWechatMiniAppClient::new("http://127.0.0.1:1", "wx-app", None);
        assert!(!client.is_configured());
        assert_eq!(
            client.exchange_code("code-1", None).await,
            Err(WechatApiError::Unconfigured)
        );

        let configured = HttpWechatMiniAppClient::new(
            "https://api.weixin.qq.com",
            "wx-app",
            Some(SecretString::from_str_value("super-secret-value")),
        );
        assert!(configured.is_configured());
        assert!(!format!("{configured:?}").contains("super-secret-value"));
    }
}
