//! Axum HTTP integration for `svrkit-iam`: fail-closed error mapping ([`IamErrorPolicy`]),
//! authenticated identity/principal extractors, unified [`AuthenticateLayer`] wiring (zero
//! duplicate middleware), and deterministic UUIDv7 access audit helpers.
//!
//! # Security Invariants
//!
//! - [`IamErrorPolicy::default`] defaults to [`IamErrorPolicy::concealed`], collapsing `401`
//!   identity/session sub-reasons to `"UNAUTHENTICATED"` and `403` authorization sub-reasons to
//!   `"FORBIDDEN"` so untrusted callers cannot enumerate account, session, or grant state.
//! - [`IamErrorPolicy::detailed`] preserves exact `reason_code()` on `401`/`403` responses while
//!   still failing closed as sanitized `500 INTERNAL_ERROR` on server invariant violations.
//! - All IAM/auth failure responses rendered as [`ApiError`] carry `Cache-Control: no-store`.

use std::ops::Deref;
use std::sync::Arc;

use ::axum::Router;
use ::axum::extract::FromRequestParts;
use ::axum::http::Extensions;
use ::axum::http::request::Parts;
use ::axum::response::Response;
use svrkit_axum::auth::Authenticator;
use svrkit_axum::response::ApiError;
use svrkit_core::{ApplicationError, Clock, IdGenerator};
use svrkit_http::ProblemPolicy;
use svrkit_runtime::clock::EpochClock;

use crate::access::{AccessEvidence, AccessRequest, DenyReason, evaluate_access};
use crate::account::AccountError;
use crate::audit::{AuthzAuditEvent, AuthzAuditRecord};
use crate::execution::TaskDenyReason;
use crate::identity::{
    IdentityRejectReason, OwnedIdentityBinding, VerifiedIdentity, evaluate_identity,
};
use crate::principal::Principal;
pub use crate::tower::{
    AuthLookupError, AuthLookupOutcome, AuthRejection, AuthRejectionResponder, AuthenticateLayer,
    AuthenticateService, DynIdentityAuthenticator, ErasedAuthenticator, IdentityAuthenticator,
    OpaqueSessionAuthenticator, OpaqueSessionLoader, OwnedIdentityFact, SignedTokenAuthenticator,
    SignedTokenClaims, TokenExtractionStrategy, correlation_id_from_extensions,
};

/// Controls whether IAM authentication (`401`) and authorization (`403`) failure responses
/// conceal granular sub-reasons behind generic error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IamErrorPolicy {
    conceal_auth_details: bool,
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

    /// Configures whether `401`/`403` sub-reasons are concealed.
    #[must_use]
    pub const fn with_conceal_auth_details(mut self, conceal: bool) -> Self {
        self.conceal_auth_details = conceal;
        self
    }

    /// Returns `true` when `401`/`403` sub-reasons are concealed behind generic codes.
    #[must_use]
    pub const fn conceals_auth_details(self) -> bool {
        self.conceal_auth_details
    }
}

// ---------- Access Error Mapping & Audited Request Evaluation ----------

/// Maps a `svrkit-iam` [`DenyReason`] into an [`ApplicationError`] under `policy`.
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
#[must_use]
pub fn deny_reason_to_api_error(reason: DenyReason, policy: IamErrorPolicy) -> ApiError {
    ApiError::new(deny_reason_to_error(reason, policy)).with_no_store()
}

/// Maps a `svrkit-iam` [`TaskDenyReason`] into an [`ApplicationError`] under `policy`.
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
#[must_use]
pub fn task_deny_reason_to_api_error(reason: TaskDenyReason, policy: IamErrorPolicy) -> ApiError {
    ApiError::new(task_deny_reason_to_error(reason, policy)).with_no_store()
}

/// Result of [`evaluate_access_for_request`], always pairing the authorization decision with its
/// collision-free UUIDv7 [`AuthzAuditEvent`] for persistence in the caller's transaction.
#[derive(Debug)]
pub struct EvaluatedRequestAccess<'a> {
    decision: Result<AccessEvidence<'a>, ApiError>,
    audit_event: AuthzAuditEvent,
}

impl<'a> EvaluatedRequestAccess<'a> {
    /// Borrows the generated UUIDv7 [`AuthzAuditEvent`] (present on both allow and deny).
    #[must_use]
    pub const fn audit_event(&self) -> &AuthzAuditEvent {
        &self.audit_event
    }

    /// Returns `true` when access was allowed.
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        self.decision.is_ok()
    }

    /// Consumes this outcome into `(decision, audit_event)` so callers can persist `audit_event`
    /// unconditionally on both allow and deny before propagating `decision?`.
    pub fn into_parts(self) -> (Result<AccessEvidence<'a>, ApiError>, AuthzAuditEvent) {
        (self.decision, self.audit_event)
    }
}

/// Evaluates `request` at `clock.now_ms()`, generates a deterministic multi-pod-safe UUIDv7
/// [`AuthzAuditEvent`] via `id_gen` (zero process-local sequence counters), and maps denials to a
/// `Cache-Control: no-store` [`ApiError`] governed by `policy`.
#[must_use]
pub fn evaluate_access_for_request<'a>(
    request: &AccessRequest<'a>,
    id_gen: &dyn IdGenerator,
    clock: &dyn Clock,
    correlation_id: Option<&str>,
    policy: IamErrorPolicy,
) -> EvaluatedRequestAccess<'a> {
    let now = clock.now_ms();
    match evaluate_access(request, now) {
        Ok(evidence) => {
            let record = AuthzAuditRecord::from_access_allow(&evidence, now, correlation_id);
            let audit_event = AuthzAuditEvent::generate(id_gen, record);
            EvaluatedRequestAccess {
                decision: Ok(evidence),
                audit_event,
            }
        }
        Err(reason) => {
            let record = AuthzAuditRecord::from_access_deny(request, reason, now, correlation_id);
            let audit_event = AuthzAuditEvent::generate(id_gen, record);
            EvaluatedRequestAccess {
                decision: Err(deny_reason_to_api_error(reason, policy)),
                audit_event,
            }
        }
    }
}

// ---------- Identity Error Mapping, Extractors & Unified AuthenticateLayer Wiring ----------

/// Maps a `svrkit-iam` [`IdentityRejectReason`] into a `401` [`ApplicationError`] under `policy`.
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
#[must_use]
pub fn identity_reject_to_api_error(
    reason: IdentityRejectReason,
    policy: IamErrorPolicy,
) -> ApiError {
    ApiError::new(identity_reject_to_error(reason, policy)).with_no_store()
}

/// Maps a `svrkit-iam` [`AccountError`] into an [`ApplicationError`] under `policy`.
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
#[must_use]
pub fn account_error_to_api_error(err: AccountError, policy: IamErrorPolicy) -> ApiError {
    ApiError::new(account_error_to_error(err, policy)).with_no_store()
}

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
/// [`AuthenticateLayer`] inserted a [`VerifiedIdentity`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedIdentity(pub VerifiedIdentity);

impl AuthenticatedIdentity {
    /// Unwraps the inner [`VerifiedIdentity`].
    #[must_use]
    pub fn into_inner(self) -> VerifiedIdentity {
        self.0
    }
}

impl Deref for AuthenticatedIdentity {
    type Target = VerifiedIdentity;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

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
/// `extensions.get::<VerifiedIdentity>().map(|v| v.principal().clone())`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedPrincipal(pub Principal);

impl AuthenticatedPrincipal {
    /// Unwraps the inner [`Principal`].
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

/// Configuration for Axum [`AuthenticateLayer`] wiring.
#[derive(Debug, Clone)]
pub struct IdentityAuthConfig {
    expected_binding: OwnedIdentityBinding,
    clock: EpochClock,
    error_policy: IamErrorPolicy,
    problem_policy: ProblemPolicy,
    explicit_problem_policy: bool,
}

impl IdentityAuthConfig {
    /// Creates an [`IdentityAuthConfig`] expecting `expected_binding` `(issuer, audience)` with
    /// [`EpochClock::system`], [`IamErrorPolicy::concealed`], and [`ProblemPolicy::default`].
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

    /// Configures an explicit [`ProblemPolicy`] for RFC 9457 rejection responses.
    #[must_use]
    pub fn with_problem_policy(mut self, problem_policy: ProblemPolicy) -> Self {
        self.problem_policy = problem_policy;
        self.explicit_problem_policy = true;
        self
    }

    /// Returns the expected `(issuer, audience)` binding.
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

/// Axum RFC 9457 rejection responder plugged into [`AuthenticateLayer`].
#[derive(Debug, Clone)]
pub struct AxumAuthRejector {
    config: Arc<IdentityAuthConfig>,
}

impl AuthRejectionResponder<Response> for AxumAuthRejector {
    fn respond(&self, rejection: AuthRejection, extensions: &Extensions) -> Response {
        let mut err = match rejection {
            AuthRejection::IdentityRejected(reason) => {
                identity_reject_to_api_error(reason, self.config.error_policy)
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
        if self.config.explicit_problem_policy {
            err = err.with_policy(self.config.problem_policy.clone());
        }
        err.into_response_for_extensions(extensions)
    }
}

/// Constructs a unified static-generic [`AuthenticateLayer`] configured for Axum RFC 9457
/// `Cache-Control: no-store` rejection responses.
#[must_use]
pub fn authenticate_layer<A>(
    authenticator: A,
    config: IdentityAuthConfig,
) -> AuthenticateLayer<A, AxumAuthRejector>
where
    A: IdentityAuthenticator + Clone,
{
    let binding = config.expected_binding.clone();
    let clock = config.clock.clone();
    let rejector = AxumAuthRejector {
        config: Arc::new(config),
    };
    AuthenticateLayer::new(authenticator, binding, clock, rejector)
}

/// Wraps `router` with the unified static-generic [`AuthenticateLayer`] (zero vtable dispatch on
/// the authenticator).
pub fn with_identity_auth<S, A>(
    router: Router<S>,
    authenticator: A,
    config: IdentityAuthConfig,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
    A: IdentityAuthenticator + Clone,
{
    router.layer(authenticate_layer(authenticator, config))
}

/// Wraps `router` with the unified [`AuthenticateLayer`] using a type-erased
/// [`DynIdentityAuthenticator`].
pub fn with_erased_identity_auth<S>(
    router: Router<S>,
    authenticator: Arc<dyn DynIdentityAuthenticator>,
    config: IdentityAuthConfig,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    with_identity_auth(router, ErasedAuthenticator::new(authenticator), config)
}

/// Adapter implementing `svrkit-axum`'s standard [`Authenticator`] slot for any `svrkit-iam`
/// [`IdentityAuthenticator`] + [`IdentityAuthConfig`], allowing uniform composition with
/// `RouterPolicyExt::with_auth` and `AuthClaims<VerifiedIdentity>`.
#[derive(Debug, Clone)]
pub struct IamAuthenticatorBridge<A> {
    authenticator: A,
    config: IdentityAuthConfig,
}

impl<A: IdentityAuthenticator> IamAuthenticatorBridge<A> {
    /// Creates an [`IamAuthenticatorBridge`] evaluating credentials against `config`.
    #[must_use]
    pub const fn new(authenticator: A, config: IdentityAuthConfig) -> Self {
        Self {
            authenticator,
            config,
        }
    }
}

impl<A: IdentityAuthenticator> Authenticator for IamAuthenticatorBridge<A> {
    type Claims = VerifiedIdentity;

    fn authenticate<'a>(
        &'a self,
        parts: &'a Parts,
    ) -> impl std::future::Future<Output = Result<Self::Claims, ApiError>> + Send + 'a {
        let now = self.config.clock.now_ms();
        let binding = self.config.expected_binding.clone();
        let error_policy = self.config.error_policy;
        let problem_policy = self
            .config
            .explicit_problem_policy
            .then(|| self.config.problem_policy.clone());
        let lookup = self.authenticator.authenticate(&parts.headers);

        async move {
            let outcome = lookup.await;
            let mut api_err = match outcome {
                AuthLookupOutcome::Verified(fact) => {
                    match evaluate_identity(&fact.as_fact(), binding.as_binding(), now) {
                        Ok(verified) => return Ok(verified),
                        Err(reason) => identity_reject_to_api_error(reason, error_policy),
                    }
                }
                AuthLookupOutcome::Rejected(reason) => {
                    identity_reject_to_api_error(reason, error_policy)
                }
                AuthLookupOutcome::Unauthenticated => {
                    ApiError::unauthenticated("UNAUTHENTICATED", "Authentication required")
                }
                AuthLookupOutcome::ServiceUnavailable => ApiError::new(
                    ApplicationError::service_not_ready("Authentication service unavailable"),
                )
                .with_no_store(),
                AuthLookupOutcome::Internal => {
                    ApiError::internal("INTERNAL_ERROR", "Internal Server Error").with_no_store()
                }
            };
            if let Some(pp) = problem_policy {
                api_err = api_err.with_policy(pp);
            }
            Err(api_err)
        }
    }

    fn subject_id(claims: &Self::Claims) -> Option<&str> {
        Some(claims.principal().id().as_str())
    }
}
