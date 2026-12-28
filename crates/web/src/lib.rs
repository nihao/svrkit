#![forbid(unsafe_code)]
//! Cohesive HTTP web foundation for `svrkit` organized along a strict unidirectional module DAG:
//! `protocol` (pure zero-I/O) -> `layer` (Tower 0.5) -> `response` / `extract` / `routing` (Axum 0.8)
//! -> `server` (`hyper-util` H1/H2 hardened host & `RuntimeScope`).

pub mod extract;
pub mod layer;
pub mod protocol;
pub mod response;
pub mod routing;
pub mod server;

pub use axum::Router;
pub use axum::extract::State;
pub use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
pub use axum::routing::{delete, get, patch, post, put};

pub use extract::{
    AuthClaims, AuthLayer, AuthService, Authenticator, BearerAuth, ClientIp, CursorQuery,
    CursorRequest, Idempotent, Json, NumberedQuery, NumberedRequest, OptionalAuthClaims,
    OptionalClientIp, OptionalIdempotencyKey, ParsedJson, Path, PreconditionHeaders, Query,
    RequiredIdempotencyKey, TrustedProxyPolicyLayer, VerifiedWebhook, WebhookVerifyLayer,
    WebhookVerifyPolicy,
};
pub use layer::{
    ConcurrencyLimitBodyLayer, CorsLayer, CorsPolicy, CsrfOriginGuardLayer, CsrfOriginGuardPolicy,
    HttpMetricsCollector, OriginGuardLayer, OriginGuardPolicy, RateLimitKeyExtractor,
    RateLimitPolicy, RequestBodyLimitLayer, RequestContext, RequestContextConfig,
    RequestContextHook, RequestContextLayer, SecurityHeadersConfig, SecurityHeadersLayer,
    ShardedGcraRateLimitLayer, ShardedGcraRateLimiter, TrustedProxyPolicy,
};
pub use protocol::{
    EntityTag, HostCookieAttributes, IdempotencyMismatchPolicy, ProblemDetails, ProblemPolicy,
    SseFrame, SseItem, WebOrigin,
};
pub use response::{
    ApiError, IntoApiResult, ProblemPolicyLayer, Reply, ReplyWithEtag, SequencedSseHub,
    project_idempotent_execution,
};
pub use routing::{
    DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_IN_FLIGHT, DEFAULT_MAX_STREAM_SUBSCRIPTIONS,
    DEFAULT_REQUEST_TIMEOUT, DEFAULT_TIMEOUT_STATUS, HealthReadyResponse, HttpPolicyConfig,
    RouterPolicyExt, health_router, liveness_router, readiness_router,
};
pub use server::{
    BoxError, GRACEFUL_SHUTDOWN_TIMEOUT, RuntimeScope, ServeError, Server, ServerConfig,
    ServerError, ServerParts, StartupContext, serve_with_graceful_shutdown,
};
