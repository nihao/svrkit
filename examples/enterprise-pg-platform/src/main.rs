#![forbid(unsafe_code)]
//! Enterprise PostgreSQL modular platform benchmark example built on [`svrkit_kit_pg`].
//!
//! Demonstrates:
//! - Modular [`PgAppModule`] + [`PgServiceApp`] assembly with schema-qualified migrations.
//! - `utoipa` OpenAPI 3.1 generation + [`OpenApiAuditPolicy::strict`] + [`audit_security_closure`]
//!   + offline CSP-safe Scalar UI (`/_openapi/scalar.js`, zero external CDN).
//! - `svrkit-iam` `(iss, aud)`-bound [`SignedTokenCodec`] + [`svrkit_iam::tower::AuthenticateLayer`] (`401` RFC 9457
//!   with `Cache-Control: no-store`).
//! - [`ShardedGcraRateLimitLayer`] (`429 RATE_LIMITED` RFC 9457 + `Retry-After`).
//! - Domain write handler composing `PgTxContext` (`tx.workflow()`, `tx.ledger()`,
//!   `tx.enqueue_notification(...)`, `tx.audit()`) inside principal-scoped
//!   [`svrkit_pg::idempotent_write_tx`].

use std::fmt;
use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::time::Duration;

use axum::extract::{Extension, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::IntoResponse as _;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;
use svrkit_axum::headers::HEADER_IDEMPOTENCY_KEY;
use svrkit_axum::observation::{RequestContext, RequestContextConfig};
use svrkit_axum::response::conditional::HEADER_IDEMPOTENCY_REPLAYED;
use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};
use svrkit_core::{
    ApplicationError, CommitPhase, IdempotencyPolicy, IdempotencyReceipt, IdempotentExecution,
    RetryClass, SafeDiagnosticError,
};
use svrkit_http::ProblemPolicy;
use svrkit_iam::SignedTokenCodec;
use svrkit_iam::axum::{
    AuthenticatedPrincipal, IdentityAuthConfig, SignedTokenAuthenticator, TokenExtractionStrategy,
    with_identity_auth,
};
use svrkit_iam::identity::OwnedIdentityBinding;
use svrkit_kit_pg::prelude::*;
use svrkit_ledger::{
    AccountBalancePolicy, JournalDraft, NormalBalance, PgLedgerError, PgLedgerTxExt as _,
    PostingLine, ledger_migration,
};
use svrkit_notify::{NotificationMessage, PgNotifyOutboxExt as _};
use svrkit_openapi::{
    OpenApiAuditPolicy, PublicOpenApiPath, ScalarConfig, audit_openapi_31_with_policy,
    audit_security_closure, scalar_docs_router_with_policy,
};
use svrkit_pg::{
    AuditEntryDraft, IdempotencyPrincipal, IdempotentTxConfig, IdempotentTxRequest, PgAuditError,
    PgAuditTxExt as _, PgOutboxError, PgTx, audit_migration, idempotent_write_tx, outbox_migration,
};
use svrkit_runtime::EpochClock;
use svrkit_runtime::outbox::OutboxTopic;
use svrkit_tower::{
    RateLimitConfig, RateLimitKeyExtractor, ShardedGcraRateLimitLayer, ShardedGcraRateLimiter,
};
use svrkit_workflow::{
    ApprovalPolicy, ApprovalStepMode, ApprovalStepSpec, PgWorkflowTxExt as _, SubjectBinding,
    WorkflowPgError, workflow_migration,
};
use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::{Modify, OpenApi, ToSchema};
use uuid::Uuid;

const TOKEN_ISSUER: &str = "https://auth.enterprise.internal";
const TOKEN_AUDIENCE: &str = "enterprise-pg-platform";
const PROBLEM_BASE_URI: &str = "urn:enterprise-pg:problem:";

/// Request payload for submitting a governed disbursement order.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreateOrderRequest {
    pub reference: String,
    pub currency: String,
    pub amount_minor: i64,
    pub approver_id: String,
    pub notify_recipient: String,
}

/// Receipt returned after an order commits atomically across workflow, ledger, notify, and audit.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct CreateOrderResponse {
    pub reference: String,
    #[schema(value_type = String, format = "uuid")]
    pub workflow_id: Uuid,
    #[schema(value_type = String, format = "uuid")]
    pub journal_id: Uuid,
    #[schema(value_type = String, format = "uuid")]
    pub notification_job_id: Uuid,
    pub audit_seq: i64,
}

/// Public service metadata returned by `GET /v1/meta`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ServiceMetaResponse {
    pub service: String,
    pub version: String,
}

struct BearerSecurityAddon;

impl Modify for BearerSecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "bearerAuth",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .bearer_format("SignedToken")
                    .build(),
            ),
        );
    }
}

#[derive(OpenApi)]
#[openapi(
    info(
        title = "Enterprise PG Platform API",
        version = "0.7.0",
        description = "Modular PostgreSQL service demonstrating svrkit-kit-pg, IAM, GCRA rate limiting, and single-TX multi-mechanism composition"
    ),
    paths(get_meta, create_order),
    components(schemas(CreateOrderRequest, CreateOrderResponse, ServiceMetaResponse)),
    modifiers(&BearerSecurityAddon),
    security(("bearerAuth" = []))
)]
struct PlatformApiDoc;

/// Builds the OpenAPI 3.1 JSON document and verifies strict structural + security closure rules.
pub fn build_audited_openapi_doc() -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let mut doc = serde_json::to_value(PlatformApiDoc::openapi())?;
    // Ensure strict OpenAPI 3.1.0 version header.
    if let Some(obj) = doc.as_object_mut() {
        obj.insert("openapi".to_owned(), json!("3.1.0"));
    }
    audit_openapi_31_with_policy(&doc, &OpenApiAuditPolicy::strict())?;
    let public_paths = [PublicOpenApiPath::new("GET", "/v1/meta")?];
    audit_security_closure(&doc, &public_paths)?;
    Ok(doc)
}

#[derive(Clone)]
struct EnterpriseState {
    pool: Option<PgPoolHandle>,
    schema: PgSchema,
}

#[derive(Debug)]
enum OrderTxError {
    Pg(PgError),
    Workflow(WorkflowPgError),
    Ledger(PgLedgerError),
    Outbox(PgOutboxError),
    Audit(PgAuditError),
    Validation(String),
}

impl fmt::Display for OrderTxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pg(e) => write!(f, "{e}"),
            Self::Workflow(e) => write!(f, "{e}"),
            Self::Ledger(e) => write!(f, "{e}"),
            Self::Outbox(e) => write!(f, "{e}"),
            Self::Audit(e) => write!(f, "{e}"),
            Self::Validation(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for OrderTxError {}

impl From<PgError> for OrderTxError {
    fn from(err: PgError) -> Self {
        Self::Pg(err)
    }
}

impl From<WorkflowPgError> for OrderTxError {
    fn from(err: WorkflowPgError) -> Self {
        Self::Workflow(err)
    }
}

impl From<PgLedgerError> for OrderTxError {
    fn from(err: PgLedgerError) -> Self {
        Self::Ledger(err)
    }
}

impl From<PgOutboxError> for OrderTxError {
    fn from(err: PgOutboxError) -> Self {
        Self::Outbox(err)
    }
}

impl From<PgAuditError> for OrderTxError {
    fn from(err: PgAuditError) -> Self {
        Self::Audit(err)
    }
}

impl SafeDiagnosticError for OrderTxError {
    fn retry_class(&self, phase: CommitPhase) -> RetryClass {
        match self {
            Self::Pg(e) => e.retry_class(phase),
            Self::Workflow(e) => e.retry_class(phase),
            Self::Ledger(e) => e.retry_class(phase),
            Self::Outbox(e) => e.retry_class(phase),
            Self::Audit(e) => e.retry_class(phase),
            Self::Validation(_) => RetryClass::Permanent,
        }
    }
}

impl From<OrderTxError> for ApplicationError {
    fn from(err: OrderTxError) -> Self {
        match err {
            OrderTxError::Pg(e) => e.into(),
            OrderTxError::Workflow(e) => e.into(),
            OrderTxError::Ledger(e) => e.into(),
            OrderTxError::Outbox(e) => e.into(),
            OrderTxError::Audit(e) => e.into(),
            OrderTxError::Validation(msg) => Self::bad_request("INVALID_ORDER", msg),
        }
    }
}

/// Composes `tx.workflow()`, `tx.ledger()`, `tx.enqueue_notification(...)`, and `tx.audit()`
/// atomically over a single `&mut PgTxContext<'_>`.
async fn execute_order_in_tx_context(
    tx: &mut PgTxContext<'_>,
    actor_id: &str,
    cmd: &CreateOrderRequest,
) -> Result<CreateOrderResponse, OrderTxError> {
    execute_order_in_env(tx, actor_id, cmd).await
}

/// Public service metadata endpoint (explicitly anonymous via `security()`).
#[utoipa::path(
    get,
    path = "/v1/meta",
    operation_id = "getMeta",
    security(),
    responses(
        (status = 200, description = "Service metadata", body = ServiceMetaResponse)
    )
)]
async fn get_meta() -> Json<ServiceMetaResponse> {
    Json(ServiceMetaResponse {
        service: "enterprise-pg-platform".to_owned(),
        version: "0.7.0".to_owned(),
    })
}

/// Authenticated, rate-limited, principal-scoped idempotent order disbursement endpoint.
#[utoipa::path(
    post,
    path = "/v1/orders",
    operation_id = "createOrder",
    request_body = CreateOrderRequest,
    responses(
        (status = 201, description = "Order committed atomically", body = CreateOrderResponse),
        (status = 401, description = "Authentication required"),
        (status = 422, description = "Idempotency payload conflict"),
        (status = 429, description = "Rate limit exceeded")
    )
)]
async fn create_order(
    State(state): State<EnterpriseState>,
    Extension(ctx): Extension<RequestContext>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    headers: HeaderMap,
    Json(cmd): Json<CreateOrderRequest>,
) -> Result<axum::response::Response, ApiError> {
    let raw_key = headers
        .get(HEADER_IDEMPOTENCY_KEY)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            ApiError::new(ApplicationError::bad_request(
                "IDEMPOTENCY_KEY_REQUIRED",
                "Idempotency-Key header is required",
            ))
        })?;
    let idem_key = IdempotencyPolicy::REQUIRED_160_SAFE
        .parse_key(raw_key)
        .map_err(|_| {
            ApiError::new(ApplicationError::bad_request(
                "INVALID_IDEMPOTENCY_KEY",
                "Idempotency-Key header is invalid",
            ))
        })?;

    let pool = state.pool.as_ref().ok_or_else(|| {
        ApiError::new(
            ApplicationError::internal("PG_POOL_UNAVAILABLE", "Database connection unavailable")
                .with_detail("internal_pg_dsn=postgres://secret:pw@10.0.0.1/enterprise"),
        )
    })?;

    let actor_id = principal.id().clone();
    let req = IdempotentTxRequest::new(
        &state.schema,
        IdempotencyPrincipal::Authenticated(&actor_id),
        "orders.create",
        &cmd,
    )
    .with_idempotency_key(Some(&idem_key))
    .with_config(IdempotentTxConfig::new().with_ttl(Duration::from_secs(3600)))
    .with_correlation_id(Some(ctx.correlation_id()));

    let actor_str = actor_id.as_str().to_owned();
    let cmd_clone = cmd.clone();
    let exec = idempotent_write_tx(pool, &req, async move |tx: &mut PgTx<'_>| {
        // Re-borrow the underlying connection inside PgTxContext? Here PgTx implements PgTxEnv
        // directly; we also provide `execute_order_in_tx_context(&mut PgTxContext<'_>, ...)` for
        // direct `PgTxContext::begin_for_request` callers.
        let receipt = execute_order_in_env(tx, &actor_str, &cmd_clone).await?;
        Ok::<_, OrderTxError>(IdempotencyReceipt::with_code(201, receipt))
    })
    .await
    .map_err(|err| ApiError::new(ApplicationError::from(err)))?;

    let (receipt, replayed) = match exec {
        IdempotentExecution::Executed(receipt) => (receipt, false),
        IdempotentExecution::Replayed(receipt) => (receipt, true),
        IdempotentExecution::Mismatch => {
            return Err(ApiError::new(ApplicationError::validation(
                "IDEMPOTENCY_CONFLICT",
                "Idempotency-Key was previously used with a different request payload",
            )));
        }
    };
    let status = StatusCode::from_u16(receipt.code).unwrap_or(StatusCode::CREATED);
    let mut resp = (status, Json(receipt.payload)).into_response();
    if replayed {
        resp.headers_mut().insert(
            HEADER_IDEMPOTENCY_REPLAYED,
            HeaderValue::from_static("true"),
        );
    }
    Ok(resp)
}

async fn execute_order_in_env<E: PgTxEnv>(
    tx: &mut E,
    actor_id: &str,
    cmd: &CreateOrderRequest,
) -> Result<CreateOrderResponse, OrderTxError> {
    let now = tx.clock().now_ms();
    let currency =
        CurrencyCode::parse(&cmd.currency).map_err(|e| OrderTxError::Validation(e.to_string()))?;
    let amount = NonNegativeMinorAmount::new(cmd.amount_minor)
        .map_err(|e| OrderTxError::Validation(e.to_string()))?;

    let subject =
        SubjectBinding::from_json(1, cmd).map_err(|e| OrderTxError::Validation(e.to_string()))?;
    let policy = ApprovalPolicy::new(vec![ApprovalStepSpec::new(
        "finance_review",
        ApprovalStepMode::AnyOf,
        vec![cmd.approver_id.clone()],
    )]);
    let wf = tx
        .workflow()
        .create_instance(
            "order_disbursement",
            &cmd.reference,
            subject,
            actor_id,
            policy,
        )
        .await?;
    let workflow_id = wf.next().instance_id();

    let debit_acct = tx
        .ledger()
        .open_account(
            currency,
            NormalBalance::Debit,
            AccountBalancePolicy::Unrestricted,
        )
        .await?;
    let credit_acct = tx
        .ledger()
        .open_account(
            currency,
            NormalBalance::Credit,
            AccountBalancePolicy::Unrestricted,
        )
        .await?;
    let journal_id = tx.id_generator().next_uuid_v7(now);
    let draft = JournalDraft::new(
        journal_id,
        format!("order-{}", cmd.reference),
        currency,
        vec![
            PostingLine::debit(debit_acct.account_id(), amount)
                .map_err(|e| OrderTxError::Validation(e.to_string()))?,
            PostingLine::credit(credit_acct.account_id(), amount)
                .map_err(|e| OrderTxError::Validation(e.to_string()))?,
        ],
        now,
    )
    .map_err(|e| OrderTxError::Validation(e.to_string()))?;
    let _ = tx.ledger().post_journal(&draft).await?;

    let topic = OutboxTopic::parse("notify.order_created")
        .map_err(|e| OrderTxError::Validation(e.to_string()))?;
    let msg = NotificationMessage::new(
        format!("notif-{}", cmd.reference),
        &cmd.notify_recipient,
        format!("Order {} pending approval", cmd.reference),
        format!(
            "Workflow {workflow_id} awaiting approval by {}",
            cmd.approver_id
        ),
        now,
    )
    .map_err(|e| OrderTxError::Validation(e.to_string()))?;
    let (notification_job_id, _) = tx.enqueue_notification(topic, &msg, now).await?;

    let audit_draft = AuditEntryDraft::new(
        "orders",
        "order.created",
        "order",
        &cmd.reference,
        json!({
            "workflow_id": workflow_id,
            "journal_id": journal_id,
            "notification_job_id": notification_job_id,
        }),
    )?;
    let audit_entry = tx.audit().append(&audit_draft).await?;

    Ok(CreateOrderResponse {
        reference: cmd.reference.clone(),
        workflow_id,
        journal_id,
        notification_job_id,
        audit_seq: audit_entry.seq,
    })
}

/// Modular [`PgAppModule`] registering infrastructure + mechanism migrations and protected routes.
struct OrdersModule {
    codec: SignedTokenCodec,
    clock: EpochClock,
    limiter: ShardedGcraRateLimiter,
    openapi_doc: serde_json::Value,
}

impl PgAppModule<EnterpriseState> for OrdersModule {
    fn name(&self) -> &'static str {
        "orders-platform"
    }

    fn migrations(&self, schema: &PgSchema) -> Result<Vec<PgMigration>, PgError> {
        Ok(vec![
            outbox_migration(schema, 2)?,
            audit_migration(schema, 3)?,
            workflow_migration(schema, 4)?,
            ledger_migration(schema, 5)?,
        ])
    }

    fn register_routes(&self, router: Router<EnterpriseState>) -> Router<EnterpriseState> {
        let auth = SignedTokenAuthenticator::new(
            self.codec.clone(),
            self.clock.clone(),
            TokenExtractionStrategy::bearer_only(),
        );
        let auth_cfg =
            IdentityAuthConfig::new(OwnedIdentityBinding::new(TOKEN_ISSUER, TOKEN_AUDIENCE))
                .with_clock(self.clock.clone())
                .with_problem_policy(ProblemPolicy::new(PROBLEM_BASE_URI));

        let protected = with_identity_auth(
            Router::<EnterpriseState>::new()
                .route("/v1/orders", post(create_order))
                .layer(ShardedGcraRateLimitLayer::new(self.limiter.clone())),
            auth,
            auth_cfg,
        );

        let public = Router::<EnterpriseState>::new().route("/v1/meta", get(get_meta));
        let docs = ScalarConfig::new("/openapi.json")
            .map(|cfg| cfg.with_title("Enterprise PG Platform API"))
            .and_then(|cfg| {
                scalar_docs_router_with_policy::<EnterpriseState>(
                    "/docs",
                    "/openapi.json",
                    &self.openapi_doc,
                    &OpenApiAuditPolicy::strict(),
                    cfg,
                )
            });

        let mut merged = router.merge(public).merge(protected);
        if let Ok(docs_router) = docs {
            merged = merged.merge(docs_router);
        }
        merged
    }
}

#[cfg(test)]
fn build_demo_router(
    state: EnterpriseState,
    codec: SignedTokenCodec,
    clock: EpochClock,
    limiter: ShardedGcraRateLimiter,
) -> Result<Router, Box<dyn std::error::Error>> {
    let openapi_doc = build_audited_openapi_doc()?;
    let module = OrdersModule {
        codec,
        clock: clock.clone(),
        limiter,
        openapi_doc,
    };
    let router = module
        .register_routes(Router::new())
        .with_state(state)
        .with_http_policy(
            HttpPolicyConfig::default().with_request_context(Some(
                RequestContextConfig::new()
                    .with_clock(clock)
                    .with_problem_policy(
                        ProblemPolicy::new(PROBLEM_BASE_URI)
                            .with_fallback_5xx_title("Enterprise Platform Error"),
                    ),
            )),
        );
    Ok(router)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _ = tracing_subscriber::fmt().json().try_init();

    // Compile-time anchor confirming `execute_order_in_tx_context` composes over `PgTxContext`.
    let _ = execute_order_in_tx_context;

    let pg_url = std::env::var("DATABASE_URL")
        .map_err(|_| "set DATABASE_URL to start enterprise-pg-platform")?;
    let schema_name = std::env::var("PG_SCHEMA").unwrap_or_else(|_| "enterprise_app".to_owned());
    let schema = PgSchema::parse(&schema_name)?;
    let bind: SocketAddr = std::env::var("BIND_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8080".to_owned())
        .parse()?;

    let clock = EpochClock::system();
    let pool = PgPoolHandle::connect(
        &pg_url,
        PgPoolConfig::hardened(8, schema.clone()).with_clock(clock.clone()),
    )
    .await?;

    let secret = std::env::var("TOKEN_SIGNING_SECRET")
        .unwrap_or_else(|_| "dev-only-32-byte-signing-secret!!".to_owned());
    let codec = SignedTokenCodec::new("ENT1", secret.into_bytes())?;
    let rate_cfg = RateLimitConfig::try_new(
        NonZeroU32::new(20).ok_or("non-zero rate")?,
        NonZeroU32::new(40).ok_or("non-zero burst")?,
    )?;
    let limiter = ShardedGcraRateLimiter::new(rate_cfg, RateLimitKeyExtractor::Global);
    let openapi_doc = build_audited_openapi_doc()?;

    let module = OrdersModule {
        codec,
        clock: clock.clone(),
        limiter,
        openapi_doc,
    };

    tracing::info!(%bind, schema = schema.as_str(), "starting enterprise-pg-platform");
    let state = EnterpriseState {
        pool: Some(pool.clone()),
        schema,
    };
    PgServiceApp::new("enterprise-pg-platform", "0.7.0", pool)
        .with_module(module)
        .with_request_context(
            RequestContextConfig::new()
                .with_clock(clock)
                .with_problem_policy(ProblemPolicy::new(PROBLEM_BASE_URI)),
        )
        .serve(bind, state)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;
    use std::sync::Arc;

    use axum::http::{StatusCode, header};
    use serde_json::{Value, json};
    use svrkit_core::{EpochMs, EpochSecs};
    use svrkit_iam::PrincipalKind;
    use svrkit_iam::axum::SignedTokenClaims;
    use svrkit_testing::TestClient;
    use svrkit_tower::ManualMonotonicClock;

    use super::*;

    fn test_codec() -> Result<SignedTokenCodec, Box<dyn std::error::Error>> {
        Ok(SignedTokenCodec::new(
            "ENT1",
            b"enterprise-test-signing-key-32b!".to_vec(),
        )?)
    }

    fn test_limiter(burst: u32) -> Result<ShardedGcraRateLimiter, Box<dyn std::error::Error>> {
        let mono = Arc::new(ManualMonotonicClock::new(1_000_000_000));
        let cfg = RateLimitConfig::try_new(
            NonZeroU32::new(1).ok_or("non-zero")?,
            NonZeroU32::new(burst).ok_or("non-zero")?,
        )?
        .with_clock(mono);
        Ok(ShardedGcraRateLimiter::new(
            cfg,
            RateLimitKeyExtractor::Global,
        ))
    }

    fn build_offline_client(
        burst: u32,
    ) -> Result<(TestClient, SignedTokenCodec, EpochMs), Box<dyn std::error::Error>> {
        let now = EpochMs::from_millis(1_760_000_000_000);
        let clock = EpochClock::fixed(now);
        let codec = test_codec()?;
        let limiter = test_limiter(burst)?;
        let state = EnterpriseState {
            pool: None,
            schema: PgSchema::parse("enterprise_app")?,
        };
        let router = build_demo_router(state, codec.clone(), clock, limiter)?;
        Ok((TestClient::with_clock(router, now), codec, now))
    }

    #[tokio::test]
    async fn openapi_spec_passes_strict_audit_security_closure_and_scalar_csp_route()
    -> Result<(), Box<dyn std::error::Error>> {
        let doc = build_audited_openapi_doc()?;
        assert_eq!(doc.get("openapi").and_then(Value::as_str), Some("3.1.0"));

        let (client, _, _) = build_offline_client(10)?;

        // Public metadata endpoint requires no auth.
        let meta = client.get("/v1/meta").send().await;
        meta.check_status(StatusCode::OK)?;
        let meta_json: ServiceMetaResponse = meta.json()?;
        assert_eq!(meta_json.service, "enterprise-pg-platform");

        // Audited OpenAPI JSON endpoint works offline.
        let spec_resp = client.get("/openapi.json").send().await;
        spec_resp.check_status(StatusCode::OK)?;
        let spec_json: Value = spec_resp.json()?;
        assert_eq!(
            spec_json.get("openapi").and_then(Value::as_str),
            Some("3.1.0")
        );

        // Offline CSP-safe Scalar UI route serves self-hosted script with strict CSP header.
        let docs_resp = client.get("/docs").send().await;
        docs_resp.check_status(StatusCode::OK)?;
        let csp = docs_resp
            .header_str("content-security-policy")
            .ok_or("missing CSP header")?;
        assert!(csp.contains("script-src 'self'"));
        let html = docs_resp.text()?;
        assert!(html.contains("/_openapi/scalar.js"));
        assert!(!html.contains("cdn.jsdelivr.net"));
        Ok(())
    }

    #[tokio::test]
    async fn auth_rejection_returns_401_rfc9457_no_store() -> Result<(), Box<dyn std::error::Error>>
    {
        let (client, codec, now) = build_offline_client(10)?;
        let sample_order = json!({
            "reference": "ord-1",
            "currency": "USD",
            "amount_minor": 1000,
            "approver_id": "bob",
            "notify_recipient": "ops@example.com"
        });

        // 1. Missing bearer token -> 401 RFC 9457 with Cache-Control: no-store.
        let missing = client
            .post_json("/v1/orders", &sample_order)?
            .idempotency_key("idem-1")
            .correlation_id("corr-unauth-1")
            .send()
            .await;
        let prob = missing.check_problem(StatusCode::UNAUTHORIZED, "UNAUTHENTICATED")?;
        assert_eq!(prob.correlation_id, "corr-unauth-1");
        assert_eq!(
            missing.header_str(header::CACHE_CONTROL.as_str()),
            Some("no-store")
        );

        // 2. Token signed with wrong audience -> 401 RFC 9457 (iss/aud binding enforced).
        let wrong_aud = codec.encode(&SignedTokenClaims::new(
            "alice",
            "sess-1",
            PrincipalKind::User,
            TOKEN_ISSUER,
            "wrong-audience",
            now,
            EpochSecs::from_secs(now.to_secs().as_secs() + 600),
        ))?;
        let rejected = client
            .post_json("/v1/orders", &sample_order)?
            .bearer(&wrong_aud)
            .idempotency_key("idem-2")
            .send()
            .await;
        rejected.check_problem(StatusCode::UNAUTHORIZED, "UNAUTHENTICATED")?;
        Ok(())
    }

    #[tokio::test]
    async fn rate_limiter_enforces_429_rfc9457_and_fail_safe_api_error_strips_secrets()
    -> Result<(), Box<dyn std::error::Error>> {
        // Burst = 1 so request #1 passes auth + rate limiter and hits handler (offline 500),
        // and request #2 is rejected with 429 RATE_LIMITED!
        let (client, codec, now) = build_offline_client(1)?;
        let valid_token = codec.encode(&SignedTokenClaims::new(
            "alice",
            "sess-ok",
            PrincipalKind::User,
            TOKEN_ISSUER,
            TOKEN_AUDIENCE,
            now,
            EpochSecs::from_secs(now.to_secs().as_secs() + 600),
        ))?;
        let sample_order = json!({
            "reference": "ord-2",
            "currency": "USD",
            "amount_minor": 2500,
            "approver_id": "bob",
            "notify_recipient": "ops@example.com"
        });

        // Request #1: authenticated + admitted -> hits offline pool-unavailable ApiError (500).
        // Verifies fail-safe ApiError correlation rendering strips secret DSN detail!
        let r1 = client
            .post_json("/v1/orders", &sample_order)?
            .bearer(&valid_token)
            .idempotency_key("idem-fail-safe")
            .correlation_id("corr-500-safe")
            .send()
            .await;
        let prob500 = r1.check_problem(StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL_ERROR")?;
        assert_eq!(prob500.correlation_id, "corr-500-safe");
        assert_eq!(prob500.title, "Enterprise Platform Error");
        assert!(prob500.detail.is_none());
        let raw_body = r1.text()?;
        assert!(!raw_body.contains("internal_pg_dsn"));
        assert!(!raw_body.contains("secret:pw"));

        // Request #2 within same frozen monotonic instant -> 429 RATE_LIMITED + Retry-After!
        let r2 = client
            .post_json("/v1/orders", &sample_order)?
            .bearer(&valid_token)
            .idempotency_key("idem-rate-2")
            .correlation_id("corr-429")
            .send()
            .await;
        let prob429 = r2.check_problem(StatusCode::TOO_MANY_REQUESTS, "RATE_LIMITED")?;
        assert_eq!(prob429.correlation_id, "corr-429");
        assert!(r2.header_str(header::RETRY_AFTER.as_str()).is_some());
        assert_eq!(
            r2.header_str(header::CACHE_CONTROL.as_str()),
            Some("no-store")
        );
        Ok(())
    }
}
