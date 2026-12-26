//! Axum HTTP integration for `svrkit-iam`: fail-closed error mapping ([`IamErrorPolicy`]),
//! authenticated identity/principal extractors, and pluggable Tower authentication middleware.
//!
//! # Security Invariants
//!
//! - [`IamErrorPolicy::default`] defaults to [`IamErrorPolicy::concealed`], collapsing `401`
//!   identity/session sub-reasons to `"UNAUTHENTICATED"` and `403` authorization sub-reasons to
//!   `"FORBIDDEN"` so untrusted callers cannot enumerate account, session, or grant state.
//! - Server invariant violations (`SnapshotPrincipalMismatch`, `VersionOverflow`,
//!   `AuthLookupOutcome::Internal`) fail closed as sanitized `500 INTERNAL_ERROR` responses without
//!   leaking internal details.
//! - All IAM/auth failure responses rendered as [`ApiError`] carry `Cache-Control: no-store`.

use svrkit_core::ApplicationError;

use svrkit_axum::response::ApiError;

#[cfg(feature = "access")]
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(feature = "access")]
use crate::access::{DenyReason, Scope};
#[cfg(feature = "access")]
use crate::audit::AuthzAuditRecord;
#[cfg(feature = "access")]
use crate::engine::{AccessEngine, AccessRequireError};
#[cfg(feature = "access")]
use crate::execution::TaskDenyReason;
#[cfg(feature = "access")]
use crate::port::{AuditSink, GrantStore};
#[cfg(any(feature = "access", feature = "identity"))]
use crate::principal::Principal;
#[cfg(feature = "access")]
use svrkit_axum::observation::current_correlation_id;
#[cfg(feature = "access")]
use svrkit_core::Clock;

#[cfg(feature = "identity")]
use std::fmt;
#[cfg(feature = "identity")]
use std::future::Future;
#[cfg(feature = "identity")]
use std::ops::Deref;
#[cfg(feature = "identity")]
use std::pin::Pin;
#[cfg(feature = "identity")]
use std::sync::Arc;
#[cfg(feature = "identity")]
use std::task::{Context, Poll};

#[cfg(feature = "identity")]
use crate::account::AccountError;
#[cfg(feature = "identity")]
use crate::identity::{IdentityRejectReason, VerifiedIdentity, evaluate_identity};
#[cfg(feature = "identity")]
pub use crate::tower::{
    AuthLookupOutcome, AuthRejection, AuthenticateLayer, AuthenticateService,
    DynIdentityAuthenticator, ErasedAuthenticator, IdentityAuthenticator,
    OpaqueSessionAuthenticator, OwnedIdentityBinding, OwnedIdentityFact, SignedTokenAuthenticator,
    SignedTokenClaims, TokenExtractionStrategy,
};
#[cfg(feature = "identity")]
use ::axum::Router;
#[cfg(feature = "identity")]
use ::axum::extract::FromRequestParts;
#[cfg(feature = "identity")]
use ::axum::http::request::Parts;
#[cfg(feature = "identity")]
use ::axum::response::Response;
#[cfg(feature = "identity")]
use svrkit_core::EpochMs;
#[cfg(feature = "identity")]
use svrkit_http::ProblemPolicy;
#[cfg(feature = "identity")]
use svrkit_runtime::clock::EpochClock;
#[cfg(feature = "identity")]
use tower::{Layer, Service};

/// Controls whether IAM authentication (`401`) and authorization (`403`) failure responses
/// conceal granular sub-reasons behind generic error codes.
///
/// Defaults to [`Self::concealed`] (fail-closed) to prevent external callers from enumerating
/// account existence, session state, or authorization grant state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IamErrorPolicy {
    /// When `true` (default), collapses `401` reasons to `"UNAUTHENTICATED"` and `403` reasons to
    /// `"FORBIDDEN"`. When `false`, emits each `svrkit-iam` error enum's machine-readable
    /// `reason_code()`.
    pub conceal_auth_details: bool,
}

impl Default for IamErrorPolicy {
    fn default() -> Self {
        Self::concealed()
    }
}

impl IamErrorPolicy {
    /// Fail-closed default policy concealing `401`/`403` sub-reasons.
    #[must_use]
    pub const fn concealed() -> Self {
        Self {
            conceal_auth_details: true,
        }
    }

    /// Detailed policy emitting each `svrkit-iam` error enum's `reason_code()` on `401`/`403`
    /// responses (suitable for trusted internal callers or debugging).
    #[must_use]
    pub const fn detailed() -> Self {
        Self {
            conceal_auth_details: false,
        }
    }

    /// Configures [`Self::conceal_auth_details`].
    #[must_use]
    pub const fn with_conceal_auth_details(mut self, conceal: bool) -> Self {
        self.conceal_auth_details = conceal;
        self
    }
}

// ---------- Access Error Mapping (`iam-access`) ----------

/// Maps a `svrkit-iam` [`DenyReason`] into an [`ApplicationError`] under `policy`.
///
/// - [`DenyReason::InvalidRequest`] -> `400` (`INVALID_REQUEST`)
/// - [`DenyReason::SnapshotPrincipalMismatch`] -> `500` fail-closed internal error
/// - [`DenyReason::ActorDisabled`] | [`DenyReason::ActorRevoked`] -> `401` (`UNAUTHENTICATED` when
///   concealed, else `reason.reason_code()`)
/// - All other variants -> `403` (`FORBIDDEN` when concealed, else `reason.reason_code()`)
#[cfg(feature = "access")]
#[must_use]
pub fn deny_reason_to_error(reason: DenyReason, policy: IamErrorPolicy) -> ApplicationError {
    match reason {
        DenyReason::InvalidRequest => {
            ApplicationError::bad_request(reason.reason_code(), "Invalid access request")
        }
        DenyReason::SnapshotPrincipalMismatch => {
            ApplicationError::internal("INTERNAL_ERROR", "Internal Server Error")
        }
        DenyReason::ActorDisabled | DenyReason::ActorRevoked => {
            if policy.conceal_auth_details {
                ApplicationError::unauthenticated("UNAUTHENTICATED", "Authentication required")
            } else {
                ApplicationError::unauthenticated(reason.reason_code(), reason.to_string())
            }
        }
        other => {
            if policy.conceal_auth_details {
                ApplicationError::forbidden("FORBIDDEN", "Access denied")
            } else {
                ApplicationError::forbidden(other.reason_code(), other.to_string())
            }
        }
    }
}

/// Maps a `svrkit-iam` [`DenyReason`] into an HTTP [`ApiError`] carrying `Cache-Control: no-store`.
#[cfg(feature = "access")]
#[must_use]
pub fn deny_reason_to_api_error(reason: DenyReason, policy: IamErrorPolicy) -> ApiError {
    ApiError::new(deny_reason_to_error(reason, policy)).with_no_store()
}

/// Maps a `svrkit-iam` [`TaskDenyReason`] into an [`ApplicationError`] under `policy`.
///
/// - [`TaskDenyReason::InvalidLease`] -> `400` (`TASK_LEASE_INVALID`)
/// - [`TaskDenyReason::Access`] -> delegates to [`deny_reason_to_error`]
/// - All other variants -> `403` (`FORBIDDEN` when concealed, else `reason.reason_code()`)
#[cfg(feature = "access")]
#[must_use]
pub fn task_deny_reason_to_error(
    reason: TaskDenyReason,
    policy: IamErrorPolicy,
) -> ApplicationError {
    match reason {
        TaskDenyReason::InvalidLease => {
            ApplicationError::bad_request(reason.reason_code(), "Invalid task execution lease")
        }
        TaskDenyReason::Access(deny) => deny_reason_to_error(deny, policy),
        other => {
            if policy.conceal_auth_details {
                ApplicationError::forbidden("FORBIDDEN", "Access denied")
            } else {
                ApplicationError::forbidden(other.reason_code(), other.to_string())
            }
        }
    }
}

/// Maps a `svrkit-iam` [`TaskDenyReason`] into an HTTP [`ApiError`] carrying
/// `Cache-Control: no-store`.
#[cfg(feature = "access")]
#[must_use]
pub fn task_deny_reason_to_api_error(reason: TaskDenyReason, policy: IamErrorPolicy) -> ApiError {
    ApiError::new(task_deny_reason_to_error(reason, policy)).with_no_store()
}

/// Evaluates authorization via [`AccessEngine::require_access`], automatically reading the active
/// [`svrkit_axum::observation::current_correlation_id`] (if inside an observed request), generating
/// a monotonic audit event identifier, persisting the audit record, and mapping denials into a
/// `Cache-Control: no-store` [`ApiError`] governed by `policy`.
#[cfg(feature = "access")]
pub async fn require_access_for_request<G, Au, C>(
    engine: &AccessEngine<G, Au, C>,
    actor: &Principal,
    target: Scope<'_>,
    action: &str,
    oauth_allowed_actions: Option<&[&str]>,
    policy: IamErrorPolicy,
) -> Result<AuthzAuditRecord, ApiError>
where
    G: GrantStore,
    Au: AuditSink,
    C: Clock,
{
    static EVENT_SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = EVENT_SEQ.fetch_add(1, Ordering::Relaxed);
    let corr = current_correlation_id();
    let event_id = match corr.as_deref() {
        Some(c) => format!("authz-{c}-{seq}"),
        None => format!("authz-{seq}"),
    };
    match engine
        .require_access(
            &event_id,
            actor,
            target,
            action,
            oauth_allowed_actions,
            corr.as_deref(),
        )
        .await
    {
        Ok(record) => Ok(record),
        Err(AccessRequireError::Denied { reason, .. }) => {
            Err(deny_reason_to_api_error(reason, policy))
        }
        Err(AccessRequireError::Store(err)) => Err(ApiError::new(err.into()).with_no_store()),
    }
}

// ---------- Identity Error Mapping, Extractors & Auth Middleware (`iam-identity`) ----------

/// Maps a `svrkit-iam` [`IdentityRejectReason`] into a `401` [`ApplicationError`] under `policy`.
///
/// Emits `"UNAUTHENTICATED"` when `policy.conceal_auth_details` is `true`, otherwise emits
/// `reason.reason_code()`.
#[cfg(feature = "identity")]
#[must_use]
pub fn identity_reject_to_error(
    reason: IdentityRejectReason,
    policy: IamErrorPolicy,
) -> ApplicationError {
    if policy.conceal_auth_details {
        ApplicationError::unauthenticated("UNAUTHENTICATED", "Authentication required")
    } else {
        ApplicationError::unauthenticated(reason.reason_code(), reason.to_string())
    }
}

/// Maps a `svrkit-iam` [`IdentityRejectReason`] into a `401` [`ApiError`] carrying
/// `Cache-Control: no-store`.
#[cfg(feature = "identity")]
#[must_use]
pub fn identity_reject_to_api_error(
    reason: IdentityRejectReason,
    policy: IamErrorPolicy,
) -> ApiError {
    ApiError::new(identity_reject_to_error(reason, policy)).with_no_store()
}

/// Maps a `svrkit-iam` [`AccountError`] into an [`ApplicationError`] under `policy`.
///
/// - [`AccountError::InvalidField`] | [`AccountError::NonMonotonicWatermark`] -> `400`
/// - [`AccountError::VersionConflict`] -> `409` (`ACCOUNT_VERSION_CONFLICT`)
/// - [`AccountError::VersionOverflow`] -> `500` fail-closed internal error
/// - [`AccountError::AccountInactive`] | [`AccountError::AuthVersionMismatch`] |
///   [`AccountError::RevokedByWatermark`] -> `401` (`UNAUTHENTICATED` when concealed, else
///   `err.reason_code()`)
#[cfg(feature = "identity")]
#[must_use]
pub fn account_error_to_error(err: AccountError, policy: IamErrorPolicy) -> ApplicationError {
    match err {
        AccountError::InvalidField { field } => {
            ApplicationError::bad_request(err.reason_code(), "Invalid account field")
                .with_detail(format!("field `{field}` is invalid"))
        }
        AccountError::NonMonotonicWatermark { .. } => ApplicationError::bad_request(
            err.reason_code(),
            "Revocation watermark must not move backward",
        ),
        AccountError::VersionConflict { .. } => {
            ApplicationError::conflict(err.reason_code(), "Account version conflict")
        }
        AccountError::VersionOverflow => {
            ApplicationError::internal("INTERNAL_ERROR", "Internal Server Error")
        }
        AccountError::AccountInactive { .. }
        | AccountError::AuthVersionMismatch { .. }
        | AccountError::RevokedByWatermark { .. } => {
            if policy.conceal_auth_details {
                ApplicationError::unauthenticated("UNAUTHENTICATED", "Authentication required")
            } else {
                let title = match err {
                    AccountError::AccountInactive { .. } => "Account is not active",
                    AccountError::AuthVersionMismatch { .. } => {
                        "Account authentication version mismatch"
                    }
                    AccountError::RevokedByWatermark { .. } => {
                        "Session revoked by account watermark"
                    }
                    _ => "Authentication required",
                };
                ApplicationError::unauthenticated(err.reason_code(), title)
            }
        }
    }
}

/// Maps a `svrkit-iam` [`AccountError`] into an HTTP [`ApiError`] carrying
/// `Cache-Control: no-store`.
#[cfg(feature = "identity")]
#[must_use]
pub fn account_error_to_api_error(err: AccountError, policy: IamErrorPolicy) -> ApiError {
    ApiError::new(account_error_to_error(err, policy)).with_no_store()
}

#[cfg(feature = "identity")]
fn missing_authentication_api_error(parts: &Parts) -> ApiError {
    let mut err = ApiError::new(ApplicationError::unauthenticated(
        "UNAUTHENTICATED",
        "Authentication required",
    ))
    .with_no_store();
    if let Some(policy) = parts.extensions.get::<ProblemPolicy>() {
        err = err.with_policy(policy.clone());
    }
    err
}

/// Axum request extractor retrieving a verified [`VerifiedIdentity`] from request extensions.
///
/// Fails closed with `401 UNAUTHENTICATED` (`Cache-Control: no-store`) when no upstream
/// authentication middleware (such as [`IdentityAuthLayer`]) inserted a [`VerifiedIdentity`].
#[cfg(feature = "identity")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedIdentity(pub VerifiedIdentity);

#[cfg(feature = "identity")]
impl AuthenticatedIdentity {
    /// Unwraps the inner [`VerifiedIdentity`].
    #[must_use]
    pub fn into_inner(self) -> VerifiedIdentity {
        self.0
    }
}

#[cfg(feature = "identity")]
impl Deref for AuthenticatedIdentity {
    type Target = VerifiedIdentity;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[cfg(feature = "identity")]
impl<S> FromRequestParts<S> for AuthenticatedIdentity
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<VerifiedIdentity>()
            .cloned()
            .map(Self)
            .ok_or_else(|| missing_authentication_api_error(parts))
    }
}

/// Axum request extractor retrieving an authenticated [`Principal`] from request extensions.
///
/// Checks `extensions.get::<Principal>()` first and falls back to
/// `extensions.get::<VerifiedIdentity>().map(|v| v.principal().clone())`. Fails closed with
/// `401 UNAUTHENTICATED` (`Cache-Control: no-store`) if neither is present.
#[cfg(feature = "identity")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedPrincipal(pub Principal);

#[cfg(feature = "identity")]
impl AuthenticatedPrincipal {
    /// Unwraps the inner [`Principal`].
    #[must_use]
    pub fn into_inner(self) -> Principal {
        self.0
    }
}

#[cfg(feature = "identity")]
impl Deref for AuthenticatedPrincipal {
    type Target = Principal;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[cfg(feature = "identity")]
impl<S> FromRequestParts<S> for AuthenticatedPrincipal
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<Principal>()
            .cloned()
            .or_else(|| {
                parts
                    .extensions
                    .get::<VerifiedIdentity>()
                    .map(|verified| verified.principal().clone())
            })
            .map(Self)
            .ok_or_else(|| missing_authentication_api_error(parts))
    }
}

/// Configuration for [`IdentityAuthLayer`] and [`IdentityAuthService`].
#[cfg(feature = "identity")]
#[derive(Debug, Clone)]
pub struct IdentityAuthConfig {
    expected_binding: OwnedIdentityBinding,
    clock: EpochClock,
    error_policy: IamErrorPolicy,
    problem_policy: ProblemPolicy,
    explicit_problem_policy: bool,
}

#[cfg(feature = "identity")]
impl IdentityAuthConfig {
    /// Creates an [`IdentityAuthConfig`] expecting `expected_binding` with [`EpochClock::system`],
    /// [`IamErrorPolicy::concealed`], and [`ProblemPolicy::default`].
    #[must_use]
    pub fn new(expected_binding: OwnedIdentityBinding) -> Self {
        Self {
            expected_binding,
            clock: EpochClock::system(),
            error_policy: IamErrorPolicy::concealed(),
            problem_policy: ProblemPolicy::default(),
            explicit_problem_policy: false,
        }
    }

    /// Configures the [`EpochClock`] used to evaluate session expiration and validity timestamps.
    #[must_use]
    pub fn with_clock(mut self, clock: EpochClock) -> Self {
        self.clock = clock;
        self
    }

    /// Configures the [`IamErrorPolicy`] controlling `401` sub-reason concealment.
    #[must_use]
    pub const fn with_error_policy(mut self, error_policy: IamErrorPolicy) -> Self {
        self.error_policy = error_policy;
        self
    }

    /// Configures an explicit [`ProblemPolicy`] for RFC 9457 rejection responses produced by
    /// [`IdentityAuthLayer`].
    #[must_use]
    pub fn with_problem_policy(mut self, problem_policy: ProblemPolicy) -> Self {
        self.problem_policy = problem_policy;
        self.explicit_problem_policy = true;
        self
    }

    /// Returns the expected deployment identity binding.
    #[must_use]
    pub const fn expected_binding(&self) -> &OwnedIdentityBinding {
        &self.expected_binding
    }

    /// Returns the configured [`EpochClock`].
    #[must_use]
    pub const fn clock(&self) -> &EpochClock {
        &self.clock
    }

    /// Returns the configured [`IamErrorPolicy`].
    #[must_use]
    pub const fn error_policy(&self) -> IamErrorPolicy {
        self.error_policy
    }

    /// Returns the configured [`ProblemPolicy`].
    #[must_use]
    pub const fn problem_policy(&self) -> &ProblemPolicy {
        &self.problem_policy
    }
}

/// Tower [`Layer`] authenticating requests via an [`IdentityAuthenticator`] and
/// [`crate::identity::evaluate_identity`], inserting [`VerifiedIdentity`] into request
/// extensions on success and rendering fail-closed RFC 9457 `no-store` rejections on failure.
#[cfg(feature = "identity")]
#[derive(Clone)]
pub struct IdentityAuthLayer {
    authenticator: Arc<dyn DynIdentityAuthenticator>,
    config: Arc<IdentityAuthConfig>,
}

#[cfg(feature = "identity")]
impl fmt::Debug for IdentityAuthLayer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityAuthLayer")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "identity")]
impl IdentityAuthLayer {
    /// Creates a new [`IdentityAuthLayer`] from `authenticator` and `config`.
    #[must_use]
    pub fn new(
        authenticator: Arc<dyn DynIdentityAuthenticator>,
        config: IdentityAuthConfig,
    ) -> Self {
        Self {
            authenticator,
            config: Arc::new(config),
        }
    }

    /// Creates a new [`IdentityAuthLayer`] from any concrete [`IdentityAuthenticator`] (such as
    /// [`OpaqueSessionAuthenticator`] or [`SignedTokenAuthenticator`]).
    #[must_use]
    pub fn from_authenticator<A: IdentityAuthenticator + 'static>(
        authenticator: A,
        config: IdentityAuthConfig,
    ) -> Self {
        Self::new(Arc::new(authenticator), config)
    }
}

#[cfg(feature = "identity")]
impl<S> Layer<S> for IdentityAuthLayer {
    type Service = IdentityAuthService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        IdentityAuthService {
            inner,
            authenticator: Arc::clone(&self.authenticator),
            config: Arc::clone(&self.config),
        }
    }
}

/// Tower [`Service`] produced by [`IdentityAuthLayer`].
#[cfg(feature = "identity")]
#[derive(Clone)]
pub struct IdentityAuthService<S> {
    inner: S,
    authenticator: Arc<dyn DynIdentityAuthenticator>,
    config: Arc<IdentityAuthConfig>,
}

#[cfg(feature = "identity")]
impl<S: fmt::Debug> fmt::Debug for IdentityAuthService<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityAuthService")
            .field("inner", &self.inner)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "identity")]
fn render_auth_rejection(
    mut err: ApiError,
    config: &IdentityAuthConfig,
    extensions: &::axum::http::Extensions,
) -> Response {
    if config.explicit_problem_policy {
        err = err.with_policy(config.problem_policy.clone());
    }
    err.into_response_for_extensions(extensions)
}

#[cfg(feature = "identity")]
impl<S, ReqBody> Service<::axum::http::Request<ReqBody>> for IdentityAuthService<S>
where
    S: Service<::axum::http::Request<ReqBody>, Response = Response> + Clone + Send + 'static,
    S::Future: Send + 'static,
    ReqBody: Send + 'static,
{
    type Response = Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: ::axum::http::Request<ReqBody>) -> Self::Future {
        let authenticator = Arc::clone(&self.authenticator);
        let config = Arc::clone(&self.config);
        let mut inner = self.inner.clone();
        std::mem::swap(&mut self.inner, &mut inner);

        Box::pin(async move {
            match authenticator.authenticate(req.headers()).await {
                AuthLookupOutcome::Verified(fact) => {
                    let now = EpochMs::from_millis(config.clock.now_millis());
                    match evaluate_identity(
                        &fact.as_fact(),
                        config.expected_binding.as_binding(),
                        now,
                    ) {
                        Ok(verified) => {
                            req.extensions_mut().insert(verified);
                            inner.call(req).await
                        }
                        Err(reason) => {
                            let extensions = req.into_parts().0.extensions;
                            let err = identity_reject_to_api_error(reason, config.error_policy);
                            Ok(render_auth_rejection(err, &config, &extensions))
                        }
                    }
                }
                AuthLookupOutcome::Unauthenticated => {
                    let extensions = req.into_parts().0.extensions;
                    let err = ApiError::new(ApplicationError::unauthenticated(
                        "UNAUTHENTICATED",
                        "Authentication required",
                    ))
                    .with_no_store();
                    Ok(render_auth_rejection(err, &config, &extensions))
                }
                AuthLookupOutcome::ServiceUnavailable => {
                    let extensions = req.into_parts().0.extensions;
                    let err = ApiError::new(ApplicationError::service_not_ready(
                        "Authentication service unavailable",
                    ))
                    .with_no_store();
                    Ok(render_auth_rejection(err, &config, &extensions))
                }
                AuthLookupOutcome::Internal => {
                    let extensions = req.into_parts().0.extensions;
                    let err = ApiError::new(ApplicationError::internal(
                        "INTERNAL_ERROR",
                        "Internal Server Error",
                    ))
                    .with_no_store();
                    Ok(render_auth_rejection(err, &config, &extensions))
                }
            }
        })
    }
}

/// Wraps `router` with [`IdentityAuthLayer`] (type-erased authenticator).
#[cfg(feature = "identity")]
pub fn with_identity_auth<S>(
    router: Router<S>,
    authenticator: Arc<dyn DynIdentityAuthenticator>,
    config: IdentityAuthConfig,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router.layer(IdentityAuthLayer::new(authenticator, config))
}

/// Wraps `router` with static-generic [`AuthenticateLayer`] backed by `A: IdentityAuthenticator`
/// without per-request vtable dispatch on the authenticator.
#[cfg(feature = "identity")]
pub fn with_static_identity_auth<S, A>(
    router: Router<S>,
    authenticator: A,
    config: IdentityAuthConfig,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
    A: IdentityAuthenticator + Clone,
{
    let binding = config.expected_binding.clone();
    let clock = config.clock.clone();
    let cfg = Arc::new(config);
    router.layer(AuthenticateLayer::new(
        authenticator,
        binding,
        clock,
        move |rejection: AuthRejection, extensions: &::axum::http::Extensions| {
            let err = match rejection {
                AuthRejection::IdentityRejected(reason) => {
                    identity_reject_to_api_error(reason, cfg.error_policy)
                }
                AuthRejection::Unauthenticated => ApiError::new(ApplicationError::unauthenticated(
                    "UNAUTHENTICATED",
                    "Authentication required",
                ))
                .with_no_store(),
                AuthRejection::ServiceUnavailable => ApiError::new(
                    ApplicationError::service_not_ready("Authentication service unavailable"),
                )
                .with_no_store(),
                AuthRejection::Internal => ApiError::new(ApplicationError::internal(
                    "INTERNAL_ERROR",
                    "Internal Server Error",
                ))
                .with_no_store(),
            };
            render_auth_rejection(err, &cfg, extensions)
        },
    ))
}
