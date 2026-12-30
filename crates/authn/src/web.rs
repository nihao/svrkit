//! First-class `svrkit-web` [`Authenticator`] implementations for `svrkit-authn`:
//! - [`SignedTokenAuthenticator`]: zero-allocation (`std::future::Ready`) HMAC-SHA256 signed
//!   token authenticator implementing [`svrkit_web::Authenticator`] directly.
//! - [`OpaqueSessionAuthenticator`]: opaque bearer/cookie session authenticator backed by
//!   [`OpaqueSessionLoader`] implementing [`svrkit_web::Authenticator`] directly.
//! - [`AuthenticatedPrincipal`]: Axum extractor pulling [`Principal`] directly from
//!   [`AuthClaims<VerifiedIdentity>`].

use std::borrow::Cow;
use std::fmt;
use std::future::{Future, Ready, ready};
use std::ops::Deref;
use std::sync::Arc;

use axum::extract::FromRequestParts;
use http::HeaderMap;
use http::request::Parts;
use svrkit_core::config::{ConfigIssues, ConfigValidationError, ValidateConfig};
use svrkit_core::runtime::EpochClock;
use svrkit_core::{ApplicationError, BoxFuture, Clock as _, EpochMs, EpochSecs, PrincipalKind};
use svrkit_web::extract::{AuthClaims, Authenticator};
use svrkit_web::protocol::ProblemPolicy;
use svrkit_web::protocol::auth_header::parse_bearer_authorization;
use svrkit_web::response::ApiError;

use crate::credential::{ExpiringClaims, SignedTokenCodec, SignedTokenError, hash_opaque_token};
use crate::identity::{
    AccessSessionRecord, IdentityFact, IdentityRejectReason, OwnedIdentityBinding,
    SessionRejectReason, VerifiedIdentity, evaluate_identity,
};
use crate::principal::{Principal, PrincipalSource};

/// Controls whether authentication (`401`) failure responses conceal granular sub-reasons behind
/// generic error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthnErrorPolicy {
    conceal_auth_details: bool,
}

impl Default for AuthnErrorPolicy {
    fn default() -> Self {
        Self::concealed()
    }
}

impl AuthnErrorPolicy {
    /// Fail-closed default policy concealing `401` sub-reasons.
    #[must_use]
    pub const fn concealed() -> Self {
        Self {
            conceal_auth_details: true,
        }
    }

    /// Detailed policy emitting each rejection's `reason_code()` on `401` responses.
    #[must_use]
    pub const fn detailed() -> Self {
        Self {
            conceal_auth_details: false,
        }
    }

    #[must_use]
    pub const fn conceals_auth_details(self) -> bool {
        self.conceal_auth_details
    }
}

/// Maps an [`IdentityRejectReason`] into a `401` [`ApplicationError`] under `policy`.
#[must_use]
pub fn identity_reject_to_error(
    reason: IdentityRejectReason,
    policy: AuthnErrorPolicy,
) -> ApplicationError {
    if policy.conceal_auth_details {
        ApplicationError::unauthenticated("UNAUTHENTICATED", "Authentication required")
    } else {
        ApplicationError::unauthenticated(reason.reason_code(), reason.to_string())
    }
}

/// Maps an [`IdentityRejectReason`] into a `401` [`ApiError`] carrying `Cache-Control: no-store`.
#[must_use]
pub fn identity_reject_to_api_error(
    reason: IdentityRejectReason,
    policy: AuthnErrorPolicy,
) -> ApiError {
    ApiError::new(identity_reject_to_error(reason, policy)).with_no_store()
}

/// Strategy describing where an authenticator extracts raw credentials from HTTP request headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenExtractionStrategy {
    /// Extract only from `Authorization: Bearer <token>`.
    BearerOnly,
    /// Extract only from the named cookie.
    CookieOnly { cookie_name: Cow<'static, str> },
    /// Check `Authorization: Bearer <token>` first; if absent, fall back to the named cookie.
    BearerOrCookie { cookie_name: Cow<'static, str> },
}

impl TokenExtractionStrategy {
    #[must_use]
    pub const fn bearer_only() -> Self {
        Self::BearerOnly
    }

    #[must_use]
    pub fn cookie_only(cookie_name: impl Into<Cow<'static, str>>) -> Self {
        Self::CookieOnly {
            cookie_name: cookie_name.into(),
        }
    }

    #[must_use]
    pub fn bearer_or_cookie(cookie_name: impl Into<Cow<'static, str>>) -> Self {
        Self::BearerOrCookie {
            cookie_name: cookie_name.into(),
        }
    }
}

/// Dual-class configuration shared by [`SignedTokenAuthenticator`] and
/// [`OpaqueSessionAuthenticator`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct AuthnConfig {
    /// Expected RFC 7519/8707 `(issuer, audience)` binding (`None` fails closed until set).
    pub expected_binding: Option<OwnedIdentityBinding>,
    /// Clock used to evaluate expiration and validity timestamps.
    pub clock: EpochClock,
    /// Extraction strategy (`BearerOnly` by default).
    pub strategy: TokenExtractionStrategy,
    /// Controls whether `401` sub-reasons are concealed (`concealed` by default).
    pub error_policy: AuthnErrorPolicy,
    /// Optional explicit [`ProblemPolicy`] applied to auth rejection responses.
    pub problem_policy: Option<ProblemPolicy>,
}

impl Default for AuthnConfig {
    fn default() -> Self {
        Self {
            expected_binding: None,
            clock: EpochClock::system(),
            strategy: TokenExtractionStrategy::BearerOnly,
            error_policy: AuthnErrorPolicy::concealed(),
            problem_policy: None,
        }
    }
}

impl AuthnConfig {
    /// Creates an [`AuthnConfig`] bound to `expected_binding` with fail-closed defaults.
    #[must_use]
    pub fn new(expected_binding: OwnedIdentityBinding) -> Self {
        Self {
            expected_binding: Some(expected_binding),
            ..Self::default()
        }
    }
}

impl ValidateConfig for AuthnConfig {
    fn validate(&self, issues: &mut ConfigIssues) {
        if self.expected_binding.is_none() {
            issues.push(
                "authn.expected_binding",
                "expected_binding (issuer, audience) must be configured",
            );
        }
        match &self.strategy {
            TokenExtractionStrategy::CookieOnly { cookie_name }
            | TokenExtractionStrategy::BearerOrCookie { cookie_name }
                if cookie_name.trim().is_empty() =>
            {
                issues.push(
                    "authn.strategy.cookie_name",
                    "cookie_name must not be empty",
                );
            }
            _ => {}
        }
    }
}

fn apply_problem_policy(mut err: ApiError, policy: Option<&ProblemPolicy>) -> ApiError {
    if let Some(pp) = policy {
        err = err.with_policy(pp.clone());
    }
    err.with_no_store()
}

fn split_cookie_pair(raw_pair: &[u8]) -> Option<(&[u8], &[u8])> {
    let pair = raw_pair.trim_ascii();
    let eq_idx = pair.iter().position(|&b| b == b'=')?;
    let name = pair.get(..eq_idx)?.trim_ascii();
    let val = pair.get(eq_idx + 1..)?.trim_ascii();
    Some((name, val))
}

fn has_cookie_named(headers: &HeaderMap, cookie_name: &str) -> bool {
    let target = cookie_name.trim();
    if target.is_empty() {
        return false;
    }
    let target_bytes = target.as_bytes();
    for value in headers.get_all(http::header::COOKIE) {
        for raw_pair in value.as_bytes().split(|&b| b == b';') {
            if let Some((name, _)) = split_cookie_pair(raw_pair)
                && name == target_bytes
            {
                return true;
            }
        }
    }
    false
}

fn has_credentials_for_strategy(headers: &HeaderMap, strategy: &TokenExtractionStrategy) -> bool {
    match strategy {
        TokenExtractionStrategy::BearerOnly => headers.contains_key(http::header::AUTHORIZATION),
        TokenExtractionStrategy::CookieOnly { cookie_name } => {
            has_cookie_named(headers, cookie_name)
        }
        TokenExtractionStrategy::BearerOrCookie { cookie_name } => {
            headers.contains_key(http::header::AUTHORIZATION)
                || has_cookie_named(headers, cookie_name)
        }
    }
}

fn missing_expected_binding_error(pp: Option<&ProblemPolicy>) -> ApiError {
    apply_problem_policy(
        ApiError::from(
            ApplicationError::internal("AUTH_CONFIG_ERROR", "Internal Server Error")
                .with_detail("authn.expected_binding (issuer, audience) must be configured"),
        ),
        pp,
    )
}

fn extract_cookie_token<'a>(headers: &'a HeaderMap, cookie_name: &str) -> Option<&'a str> {
    let target = cookie_name.trim();
    if target.is_empty() {
        return None;
    }
    let target_bytes = target.as_bytes();
    let mut found: Option<&'a str> = None;
    for value in headers.get_all(http::header::COOKIE) {
        for raw_pair in value.as_bytes().split(|&b| b == b';') {
            let Some((name, val)) = split_cookie_pair(raw_pair) else {
                continue;
            };
            if name == target_bytes {
                if found.is_some() {
                    return None;
                }
                let token = std::str::from_utf8(val).ok()?;
                if token.is_empty() {
                    return None;
                }
                found = Some(token);
            }
        }
    }
    found
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(http::header::AUTHORIZATION).iter();
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let raw = first.to_str().ok()?;
    parse_bearer_authorization(raw).ok()
}

fn extract_token<'a>(
    headers: &'a HeaderMap,
    strategy: &TokenExtractionStrategy,
) -> Option<&'a str> {
    match strategy {
        TokenExtractionStrategy::BearerOnly => extract_bearer_token(headers),
        TokenExtractionStrategy::CookieOnly { cookie_name } => {
            extract_cookie_token(headers, cookie_name)
        }
        TokenExtractionStrategy::BearerOrCookie { cookie_name } => {
            if headers.contains_key(http::header::AUTHORIZATION) {
                extract_bearer_token(headers)
            } else {
                extract_cookie_token(headers, cookie_name)
            }
        }
    }
}

/// Owned upstream-verified identity and session snapshot returned by [`OpaqueSessionLoader`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedIdentityFact {
    session: Option<AccessSessionRecord>,
    binding: OwnedIdentityBinding,
    principal_kind: PrincipalKind,
    source: PrincipalSource,
    revocation_watermark: Option<EpochMs>,
}

impl OwnedIdentityFact {
    #[must_use]
    pub const fn new(
        session: Option<AccessSessionRecord>,
        binding: OwnedIdentityBinding,
        principal_kind: PrincipalKind,
        source: PrincipalSource,
    ) -> Self {
        Self {
            session,
            binding,
            principal_kind,
            source,
            revocation_watermark: None,
        }
    }

    #[must_use]
    pub const fn with_revocation_watermark(
        mut self,
        revocation_watermark: Option<EpochMs>,
    ) -> Self {
        self.revocation_watermark = revocation_watermark;
        self
    }

    #[must_use]
    pub fn as_fact(&self) -> IdentityFact<'_> {
        IdentityFact::new(
            self.session.as_ref(),
            self.binding.as_binding(),
            self.principal_kind,
            self.source,
        )
        .with_revocation_watermark(self.revocation_watermark)
    }
}

/// Infrastructure error returned by [`OpaqueSessionLoader::load_access_session`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthLookupError {
    /// Backing store is temporarily unavailable (`503`).
    ServiceUnavailable,
    /// Unexpected internal or data integrity failure (`500`).
    Internal,
}

/// Read-only session lookup port used by [`OpaqueSessionAuthenticator`].
pub trait OpaqueSessionLoader: Send + Sync + 'static {
    /// Loads the authoritative [`OwnedIdentityFact`] for `access_token_hash`, or `Ok(None)` if
    /// unrecognized.
    fn load_access_session(
        &self,
        access_token_hash: String,
    ) -> BoxFuture<'static, Result<Option<OwnedIdentityFact>, AuthLookupError>>;
}

/// Standard RFC 7519 JSON claims payload verified by [`SignedTokenAuthenticator`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SignedTokenClaims {
    sub: String,
    sid: String,
    kind: PrincipalKind,
    iss: String,
    aud: String,
    iat_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    nbf_secs: Option<i64>,
    exp_secs: i64,
}

impl SignedTokenClaims {
    /// Constructs [`SignedTokenClaims`] bound to RFC 7519 `(iss, aud)`.
    #[must_use]
    pub fn new(
        sub: impl Into<String>,
        sid: impl Into<String>,
        kind: PrincipalKind,
        iss: impl Into<String>,
        aud: impl Into<String>,
        iat_ms: EpochMs,
        exp_secs: EpochSecs,
    ) -> Self {
        Self {
            sub: sub.into(),
            sid: sid.into(),
            kind,
            iss: iss.into(),
            aud: aud.into(),
            iat_ms: iat_ms.as_millis(),
            nbf_secs: None,
            exp_secs: exp_secs.as_secs(),
        }
    }

    #[must_use]
    pub const fn with_not_before(mut self, nbf_secs: EpochSecs) -> Self {
        self.nbf_secs = Some(nbf_secs.as_secs());
        self
    }

    #[must_use]
    pub fn subject(&self) -> &str {
        &self.sub
    }

    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.sid
    }

    #[must_use]
    pub const fn principal_kind(&self) -> PrincipalKind {
        self.kind
    }

    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.iss
    }

    #[must_use]
    pub fn audience(&self) -> &str {
        &self.aud
    }

    #[must_use]
    pub const fn issued_at(&self) -> EpochMs {
        EpochMs::from_millis(self.iat_ms)
    }

    #[must_use]
    pub const fn expires_at_secs(&self) -> EpochSecs {
        EpochSecs::from_secs(self.exp_secs)
    }
}

impl ExpiringClaims for SignedTokenClaims {
    fn exp_epoch_secs(&self) -> i64 {
        self.exp_secs
    }

    fn nbf_epoch_secs(&self) -> Option<i64> {
        self.nbf_secs
    }
}

/// Zero-allocation stateless HMAC-SHA256 [`Authenticator`] verifying [`SignedTokenClaims`] via
/// [`SignedTokenCodec`] and evaluating RFC 7519/8707 `(issuer, audience)` binding.
#[derive(Clone)]
pub struct SignedTokenAuthenticator {
    codec: SignedTokenCodec,
    config: AuthnConfig,
}

impl fmt::Debug for SignedTokenAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedTokenAuthenticator")
            .field("strategy", &self.config.strategy)
            .finish_non_exhaustive()
    }
}

impl SignedTokenAuthenticator {
    /// Creates a [`SignedTokenAuthenticator`] configured by `config`.
    #[must_use]
    pub const fn new(codec: SignedTokenCodec, config: AuthnConfig) -> Self {
        Self { codec, config }
    }

    /// Validates `config` via [`ValidateConfig::validate_all`] and creates a
    /// [`SignedTokenAuthenticator`].
    pub fn try_new(
        codec: SignedTokenCodec,
        config: AuthnConfig,
    ) -> Result<Self, ConfigValidationError> {
        config.validate_all()?;
        Ok(Self { codec, config })
    }

    fn verify_sync(&self, headers: &HeaderMap) -> Result<VerifiedIdentity, ApiError> {
        let pp = self.config.problem_policy.as_ref();
        let Some(expected_binding) = self.config.expected_binding.as_ref() else {
            return Err(missing_expected_binding_error(pp));
        };
        let Some(raw_token) = extract_token(headers, &self.config.strategy) else {
            return Err(apply_problem_policy(
                ApiError::unauthenticated("UNAUTHENTICATED", "Authentication required"),
                pp,
            ));
        };
        let now = self.config.clock.now_ms();
        let claims: SignedTokenClaims = match self.codec.decode(raw_token, now.to_secs()) {
            Ok(c) => c,
            Err(SignedTokenError::Expired) => {
                return Err(apply_problem_policy(
                    identity_reject_to_api_error(
                        IdentityRejectReason::Session(SessionRejectReason::Expired),
                        self.config.error_policy,
                    ),
                    pp,
                ));
            }
            Err(SignedTokenError::NotBefore) => {
                let err = if self.config.error_policy.conceals_auth_details() {
                    ApiError::unauthenticated("UNAUTHENTICATED", "Authentication required")
                } else {
                    ApiError::unauthenticated(
                        "TOKEN_NOT_YET_VALID",
                        "signed token is not yet valid",
                    )
                };
                return Err(apply_problem_policy(err, pp));
            }
            Err(_) => {
                return Err(apply_problem_policy(
                    ApiError::unauthenticated("UNAUTHENTICATED", "Authentication required"),
                    pp,
                ));
            }
        };

        let expires_at_ms = EpochMs::from_millis(claims.exp_secs.saturating_mul(1_000));
        let Ok(session) = AccessSessionRecord::try_new(
            claims.sid,
            claims.sub,
            EpochMs::from_millis(claims.iat_ms),
            expires_at_ms,
        ) else {
            return Err(apply_problem_policy(
                ApiError::unauthenticated("UNAUTHENTICATED", "Authentication required"),
                pp,
            ));
        };

        let Ok(presented_binding) = OwnedIdentityBinding::try_new(claims.iss, claims.aud) else {
            return Err(apply_problem_policy(
                identity_reject_to_api_error(
                    IdentityRejectReason::InvalidBinding,
                    self.config.error_policy,
                ),
                pp,
            ));
        };
        let fact = OwnedIdentityFact::new(
            Some(session),
            presented_binding,
            claims.kind,
            PrincipalSource::SignedToken,
        );
        evaluate_identity(&fact.as_fact(), expected_binding.as_binding(), now).map_err(|reason| {
            apply_problem_policy(
                identity_reject_to_api_error(reason, self.config.error_policy),
                pp,
            )
        })
    }
}

impl Authenticator for SignedTokenAuthenticator {
    type Claims = VerifiedIdentity;
    type Future = Ready<Result<VerifiedIdentity, ApiError>>;

    fn authenticate(&self, parts: &Parts) -> Self::Future {
        ready(self.verify_sync(&parts.headers))
    }

    fn has_credentials(&self, parts: &Parts) -> bool {
        has_credentials_for_strategy(&parts.headers, &self.config.strategy)
    }

    fn subject_id(claims: &Self::Claims) -> Option<&str> {
        Some(claims.principal().id().as_str())
    }
}

/// First-class [`Authenticator`] extracting an opaque bearer/cookie token, hashing it via SHA-256,
/// loading authoritative state from `L: OpaqueSessionLoader`, and evaluating `(issuer, audience)`.
#[derive(Clone)]
pub struct OpaqueSessionAuthenticator<L> {
    loader: Arc<L>,
    config: AuthnConfig,
}

impl<L> fmt::Debug for OpaqueSessionAuthenticator<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpaqueSessionAuthenticator")
            .field("strategy", &self.config.strategy)
            .finish_non_exhaustive()
    }
}

impl<L: OpaqueSessionLoader> OpaqueSessionAuthenticator<L> {
    #[must_use]
    pub fn new(loader: L, config: AuthnConfig) -> Self {
        Self {
            loader: Arc::new(loader),
            config,
        }
    }

    /// Validates `config` via [`ValidateConfig::validate_all`] and creates an
    /// [`OpaqueSessionAuthenticator`].
    pub fn try_new(loader: L, config: AuthnConfig) -> Result<Self, ConfigValidationError> {
        config.validate_all()?;
        Ok(Self::new(loader, config))
    }
}

impl<L: OpaqueSessionLoader> Authenticator for OpaqueSessionAuthenticator<L> {
    type Claims = VerifiedIdentity;
    type Future = BoxFuture<'static, Result<VerifiedIdentity, ApiError>>;

    fn authenticate(&self, parts: &Parts) -> Self::Future {
        let pp = self.config.problem_policy.as_ref();
        let Some(expected_binding) = self.config.expected_binding.clone() else {
            return Box::pin(ready(Err(missing_expected_binding_error(pp))));
        };
        let Some(raw_token) = extract_token(&parts.headers, &self.config.strategy) else {
            let err = apply_problem_policy(
                ApiError::unauthenticated("UNAUTHENTICATED", "Authentication required"),
                pp,
            );
            return Box::pin(ready(Err(err)));
        };
        let digest = hash_opaque_token(raw_token);
        let loader = Arc::clone(&self.loader);
        let config = self.config.clone();

        Box::pin(async move {
            let pp = config.problem_policy.as_ref();
            let now = config.clock.now_ms();
            match loader.load_access_session(digest).await {
                Ok(Some(fact)) => {
                    evaluate_identity(&fact.as_fact(), expected_binding.as_binding(), now).map_err(
                        |reason| {
                            apply_problem_policy(
                                identity_reject_to_api_error(reason, config.error_policy),
                                pp,
                            )
                        },
                    )
                }
                Ok(None) => Err(apply_problem_policy(
                    identity_reject_to_api_error(
                        IdentityRejectReason::Session(SessionRejectReason::Unrecognized),
                        config.error_policy,
                    ),
                    pp,
                )),
                Err(AuthLookupError::ServiceUnavailable) => Err(apply_problem_policy(
                    ApiError::new(ApplicationError::service_not_ready(
                        "Authentication service unavailable",
                    )),
                    pp,
                )),
                Err(AuthLookupError::Internal) => Err(apply_problem_policy(
                    ApiError::internal("INTERNAL_ERROR", "Internal Server Error"),
                    pp,
                )),
            }
        })
    }

    fn has_credentials(&self, parts: &Parts) -> bool {
        has_credentials_for_strategy(&parts.headers, &self.config.strategy)
    }

    fn subject_id(claims: &Self::Claims) -> Option<&str> {
        Some(claims.principal().id().as_str())
    }
}

/// Axum request extractor retrieving an authenticated [`Principal`] populated by
/// `RouterPolicyExt::with_auth` (`AuthClaims<VerifiedIdentity>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedPrincipal(pub Principal);

impl AuthenticatedPrincipal {
    #[must_use]
    pub fn into_inner(self) -> Principal {
        self.0
    }
}

impl Deref for AuthenticatedPrincipal {
    type Target = Principal;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<S> FromRequestParts<S> for AuthenticatedPrincipal
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    fn from_request_parts(
        parts: &mut Parts,
        _state: &S,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        let res = parts
            .extensions
            .get::<AuthClaims<VerifiedIdentity>>()
            .map(|claims| Self(claims.principal().clone()))
            .ok_or_else(|| {
                let mut err =
                    ApiError::unauthenticated("UNAUTHENTICATED", "Authentication required")
                        .with_no_store();
                if let Some(policy) = parts.extensions.get::<ProblemPolicy>() {
                    err = err.with_policy(policy.clone());
                }
                err
            });
        ready(res)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use axum::Router;
    use axum::body::{Body, to_bytes};
    use axum::http::{HeaderValue, Request, StatusCode, header};
    use axum::routing::get;
    use serde_json::Value;
    use svrkit_web::extract::OptionalAuthClaims;
    use svrkit_web::{HttpPolicyConfig, RouterPolicyExt as _};
    use tower::ServiceExt as _;

    use super::*;

    fn test_http_policy() -> HttpPolicyConfig {
        let mut hp = HttpPolicyConfig::default();
        if let Some(ctx) = hp.request_context.as_mut() {
            ctx.http_trace = false;
        }
        hp
    }

    #[derive(Clone)]
    struct MapSessionLoader {
        sessions: Arc<HashMap<String, OwnedIdentityFact>>,
    }

    impl OpaqueSessionLoader for MapSessionLoader {
        fn load_access_session(
            &self,
            access_token_hash: String,
        ) -> BoxFuture<'static, Result<Option<OwnedIdentityFact>, AuthLookupError>> {
            let hit = self.sessions.get(&access_token_hash).cloned();
            Box::pin(ready(Ok(hit)))
        }
    }

    #[tokio::test]
    async fn signed_token_authenticator_integrates_directly_with_router_with_auth()
    -> Result<(), Box<dyn std::error::Error>> {
        let now = EpochMs::from_millis(1_760_000_000_000);
        let codec = SignedTokenCodec::try_new("K1", b"authn-web-signing-key-32-bytes!!".to_vec())?;
        let mut cfg = AuthnConfig::new(OwnedIdentityBinding::try_new(
            "https://idp.test",
            "https://api.test",
        )?);
        cfg.clock = EpochClock::fixed(now);

        let auth = SignedTokenAuthenticator::try_new(codec.clone(), cfg)?;
        let app = Router::new()
            .route(
                "/whoami",
                get(
                    |AuthenticatedPrincipal(p): AuthenticatedPrincipal| async move {
                        p.id().as_str().to_owned()
                    },
                ),
            )
            .with_auth(auth)
            .with_http_policy(test_http_policy());

        let unauth = app
            .clone()
            .oneshot(Request::builder().uri("/whoami").body(Body::empty())?)
            .await?;
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        let token = codec.encode(&SignedTokenClaims::new(
            "user-99",
            "sess-99",
            PrincipalKind::User,
            "https://idp.test",
            "https://api.test",
            now,
            EpochSecs::from_secs(now.to_secs().as_secs() + 600),
        ))?;
        let ok = app
            .oneshot(
                Request::builder()
                    .uri("/whoami")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(ok.status(), StatusCode::OK);
        Ok(())
    }

    #[tokio::test]
    async fn optional_auth_supports_cookie_only_and_bearer_or_cookie_for_signed_and_opaque()
    -> Result<(), Box<dyn std::error::Error>> {
        let now = EpochMs::from_millis(1_760_000_000_000);
        let binding = OwnedIdentityBinding::try_new("https://idp.test", "https://api.test")?;
        let codec = SignedTokenCodec::try_new("K1", b"authn-cookie-signing-key-32byte!".to_vec())?;
        let valid_signed = codec.encode(&SignedTokenClaims::new(
            "cookie-user",
            "sess-cookie-1",
            PrincipalKind::User,
            "https://idp.test",
            "https://api.test",
            now,
            EpochSecs::from_secs(now.to_secs().as_secs() + 600),
        ))?;
        let expired_signed = codec.encode(&SignedTokenClaims::new(
            "cookie-user",
            "sess-cookie-2",
            PrincipalKind::User,
            "https://idp.test",
            "https://api.test",
            EpochMs::from_millis(now.as_millis() - 120_000),
            EpochSecs::from_secs(now.to_secs().as_secs() - 60),
        ))?;

        for strategy in [
            TokenExtractionStrategy::cookie_only("sid"),
            TokenExtractionStrategy::bearer_or_cookie("sid"),
        ] {
            let mut cfg = AuthnConfig::new(binding.clone());
            cfg.clock = EpochClock::fixed(now);
            cfg.strategy = strategy.clone();
            let auth = SignedTokenAuthenticator::try_new(codec.clone(), cfg)?;

            let app = Router::new()
                .route(
                    "/feed",
                    get(
                        |OptionalAuthClaims(id): OptionalAuthClaims<VerifiedIdentity>| async move {
                            id.map_or_else(
                                || "anon".to_owned(),
                                |v| v.principal().id().as_str().to_owned(),
                            )
                        },
                    ),
                )
                .with_optional_auth(auth)
                .with_http_policy(test_http_policy());

            // 1. No credentials (and unrelated cookie, including non-UTF-8 bytes across multiple
            //    Cookie headers) -> 200 anonymous.
            let anon = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/feed")
                        .header(header::COOKIE, "theme=dark")
                        .body(Body::empty())?,
                )
                .await?;
            assert_eq!(anon.status(), StatusCode::OK);
            assert_eq!(&to_bytes(anon.into_body(), 1024).await?[..], b"anon");

            let anon_non_utf8 = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/feed")
                        .header(
                            header::COOKIE,
                            HeaderValue::from_bytes(b"thirdparty=\xff\xfe")?,
                        )
                        .header(header::COOKIE, "theme=dark")
                        .body(Body::empty())?,
                )
                .await?;
            assert_eq!(anon_non_utf8.status(), StatusCode::OK);
            assert_eq!(
                &to_bytes(anon_non_utf8.into_body(), 1024).await?[..],
                b"anon"
            );

            // 2. Valid target cookie (including alongside a non-UTF-8 unrelated Cookie header) ->
            //    200 authenticated identity.
            let authed = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/feed")
                        .header(
                            header::COOKIE,
                            HeaderValue::from_bytes(b"thirdparty=\xff\xfe")?,
                        )
                        .header(header::COOKIE, format!("theme=dark; sid={valid_signed}"))
                        .body(Body::empty())?,
                )
                .await?;
            assert_eq!(authed.status(), StatusCode::OK);
            assert_eq!(
                &to_bytes(authed.into_body(), 1024).await?[..],
                b"cookie-user"
            );

            // 3. Invalid, empty, non-UTF-8, or expired target cookie -> 401 + Cache-Control: no-store.
            for bad_cookie in [
                HeaderValue::from_static("sid=tampered-garbage"),
                HeaderValue::from_static("sid="),
                HeaderValue::from_bytes(b"theme=dark; sid=\xff\xfe")?,
                HeaderValue::from_str(&format!("sid={expired_signed}"))?,
            ] {
                let bad = app
                    .clone()
                    .oneshot(
                        Request::builder()
                            .uri("/feed")
                            .header(header::COOKIE, bad_cookie)
                            .body(Body::empty())?,
                    )
                    .await?;
                assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);
                assert_eq!(
                    bad.headers().get(header::CACHE_CONTROL),
                    Some(&HeaderValue::from_static("no-store"))
                );
            }

            // 4. For BearerOrCookie, valid Bearer also authenticates and invalid Bearer fails closed.
            if matches!(strategy, TokenExtractionStrategy::BearerOrCookie { .. }) {
                let bearer_ok = app
                    .clone()
                    .oneshot(
                        Request::builder()
                            .uri("/feed")
                            .header(header::AUTHORIZATION, format!("Bearer {valid_signed}"))
                            .body(Body::empty())?,
                    )
                    .await?;
                assert_eq!(bearer_ok.status(), StatusCode::OK);
                assert_eq!(
                    &to_bytes(bearer_ok.into_body(), 1024).await?[..],
                    b"cookie-user"
                );

                let bearer_bad = app
                    .oneshot(
                        Request::builder()
                            .uri("/feed")
                            .header(header::AUTHORIZATION, "Bearer invalid")
                            .body(Body::empty())?,
                    )
                    .await?;
                assert_eq!(bearer_bad.status(), StatusCode::UNAUTHORIZED);
                assert_eq!(
                    bearer_bad.headers().get(header::CACHE_CONTROL),
                    Some(&HeaderValue::from_static("no-store"))
                );
            }
        }

        // Verify OpaqueSessionAuthenticator with CookieOnly under optional auth.
        let raw_opaque = "opaque-session-secret-token-123";
        let session = AccessSessionRecord::try_new(
            "osess-1",
            "opaque-user",
            now,
            EpochMs::from_millis(now.as_millis() + 60_000),
        )?;
        let fact = OwnedIdentityFact::new(
            Some(session),
            binding.clone(),
            PrincipalKind::User,
            PrincipalSource::OpaqueSession,
        );
        let mut map = HashMap::new();
        map.insert(hash_opaque_token(raw_opaque), fact);
        let loader = MapSessionLoader {
            sessions: Arc::new(map),
        };
        let mut opaque_cfg = AuthnConfig::new(binding);
        opaque_cfg.clock = EpochClock::fixed(now);
        opaque_cfg.strategy = TokenExtractionStrategy::cookie_only("osid");
        let opaque_auth = OpaqueSessionAuthenticator::try_new(loader, opaque_cfg)?;

        let opaque_app = Router::new()
            .route(
                "/feed",
                get(
                    |OptionalAuthClaims(id): OptionalAuthClaims<VerifiedIdentity>| async move {
                        id.map_or_else(
                            || "anon".to_owned(),
                            |v| v.principal().id().as_str().to_owned(),
                        )
                    },
                ),
            )
            .with_optional_auth(opaque_auth)
            .with_http_policy(test_http_policy());

        let anon = opaque_app
            .clone()
            .oneshot(Request::builder().uri("/feed").body(Body::empty())?)
            .await?;
        assert_eq!(anon.status(), StatusCode::OK);
        assert_eq!(&to_bytes(anon.into_body(), 1024).await?[..], b"anon");

        let ok = opaque_app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/feed")
                    .header(header::COOKIE, format!("osid={raw_opaque}"))
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(ok.status(), StatusCode::OK);
        assert_eq!(&to_bytes(ok.into_body(), 1024).await?[..], b"opaque-user");

        let bad = opaque_app
            .oneshot(
                Request::builder()
                    .uri("/feed")
                    .header(header::COOKIE, "osid=unknown-token")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            bad.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );
        Ok(())
    }

    #[tokio::test]
    async fn not_before_detailed_policy_try_new_validation_and_missing_binding_500()
    -> Result<(), Box<dyn std::error::Error>> {
        let now = EpochMs::from_millis(1_760_000_000_000);
        let binding = OwnedIdentityBinding::try_new("https://idp.test", "https://api.test")?;
        let codec = SignedTokenCodec::try_new("K1", b"authn-nbf-signing-key-32-bytes!!".to_vec())?;

        // 1. try_new rejects missing expected_binding and blank cookie_name.
        let missing_binding_cfg = AuthnConfig::default();
        assert!(SignedTokenAuthenticator::try_new(codec.clone(), missing_binding_cfg).is_err());

        let mut blank_cookie_cfg = AuthnConfig::new(binding.clone());
        blank_cookie_cfg.strategy = TokenExtractionStrategy::cookie_only("   ");
        assert!(
            SignedTokenAuthenticator::try_new(codec.clone(), blank_cookie_cfg.clone()).is_err()
        );

        let empty_loader = MapSessionLoader {
            sessions: Arc::new(HashMap::new()),
        };
        assert!(
            OpaqueSessionAuthenticator::try_new(empty_loader.clone(), blank_cookie_cfg).is_err()
        );
        assert!(
            OpaqueSessionAuthenticator::try_new(empty_loader.clone(), AuthnConfig::default())
                .is_err()
        );

        // 2. SignedTokenError::NotBefore returns detailed TOKEN_NOT_YET_VALID under detailed policy,
        //    and generic UNAUTHENTICATED under concealed policy.
        let future_token = codec.encode(
            &SignedTokenClaims::new(
                "user-nbf",
                "sess-nbf",
                PrincipalKind::User,
                "https://idp.test",
                "https://api.test",
                now,
                EpochSecs::from_secs(now.to_secs().as_secs() + 600),
            )
            .with_not_before(EpochSecs::from_secs(now.to_secs().as_secs() + 120)),
        )?;

        for (policy, expected_code) in [
            (AuthnErrorPolicy::detailed(), "TOKEN_NOT_YET_VALID"),
            (AuthnErrorPolicy::concealed(), "UNAUTHENTICATED"),
        ] {
            let mut cfg = AuthnConfig::new(binding.clone());
            cfg.clock = EpochClock::fixed(now);
            cfg.error_policy = policy;
            let auth = SignedTokenAuthenticator::try_new(codec.clone(), cfg)?;
            let app = Router::new()
                .route("/me", get(|| async { "ok" }))
                .with_auth(auth)
                .with_http_policy(test_http_policy());

            let resp = app
                .oneshot(
                    Request::builder()
                        .uri("/me")
                        .header(header::AUTHORIZATION, format!("Bearer {future_token}"))
                        .body(Body::empty())?,
                )
                .await?;
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(
                resp.headers().get(header::CACHE_CONTROL),
                Some(&HeaderValue::from_static("no-store"))
            );
            let bytes = to_bytes(resp.into_body(), 4096).await?;
            let json: Value = serde_json::from_slice(&bytes)?;
            assert_eq!(
                json.get("code").and_then(Value::as_str),
                Some(expected_code)
            );
        }

        // 3. Unconfigured expected_binding (constructed via legacy `new`) fails closed with 500,
        //    never masquerading as a client 401 InvalidBinding.
        let signed_misconfigured = Router::new()
            .route("/me", get(|| async { "ok" }))
            .with_auth(SignedTokenAuthenticator::new(
                codec.clone(),
                AuthnConfig::default(),
            ))
            .with_http_policy(test_http_policy());
        let signed_500 = signed_misconfigured
            .oneshot(
                Request::builder()
                    .uri("/me")
                    .header(header::AUTHORIZATION, format!("Bearer {future_token}"))
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(signed_500.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let opaque_misconfigured = Router::new()
            .route("/me", get(|| async { "ok" }))
            .with_auth(OpaqueSessionAuthenticator::new(
                empty_loader,
                AuthnConfig::default(),
            ))
            .with_http_policy(test_http_policy());
        let opaque_500 = opaque_misconfigured
            .oneshot(
                Request::builder()
                    .uri("/me")
                    .header(header::AUTHORIZATION, "Bearer any-token")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(opaque_500.status(), StatusCode::INTERNAL_SERVER_ERROR);

        Ok(())
    }
}
