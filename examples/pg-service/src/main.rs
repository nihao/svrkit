#![forbid(unsafe_code)]
//! Reference PostgreSQL service built on the `svrkit` 0.9.0 foundation
//! (`svrkit-core` + `svrkit-web` + `svrkit-db` + `svrkit-authn` + `svrkit-openapi`).
//!
//! Demonstrates One Canonical Way end-to-end:
//! - `SignedTokenAuthenticator` + `AuthenticatedPrincipal`
//! - `RequiredIdempotencyKey` + `ExtractedIdempotencyMismatchPolicy` + `Option<RequestContext>`
//! - `idempotent_write_tx` + `Reply::from_idempotent_receipt` (canonical JSON, 422 mismatch)
//! - Single-transaction ACID composition via `PgTxEnv` (`sqlx::query` + `tx.outbox().enqueue_typed` + `tx.audit()`)
//! - Unified `ApplicationError` `?` propagation with zero custom Error enum boilerplate
//! - Assembly-time audited OpenAPI 3.1 + security closure (`svrkit_openapi::openapi_audited_router`)
//! - `Server::from_config(&cfg)?.init_tracing()?.run(|rt| assemble_service(...))` with `rt.manage`

use std::net::SocketAddr;
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::routing::post;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use svrkit_authn::SignedTokenCodec;
use svrkit_authn::identity::OwnedIdentityBinding;
use svrkit_authn::web::{AuthenticatedPrincipal, AuthnConfig, SignedTokenAuthenticator};
use svrkit_core::runtime::{EpochClock, ReadinessRegistry};
use svrkit_core::{
    ApplicationError, IdempotencyPolicy, IdempotencyPrincipal, IdempotencyReceipt,
    NamespacedMigration,
};
use svrkit_db::pg::{
    AuditEntryDraft, IdempotentTxRequest, PgAuditTxExt as _, PgError, PgOutboxStore,
    PgOutboxTxExt as _, PgPoolConfig, PgPoolHandle, PgSchema, PgTimestamptz, PgTx, PgTxEnv as _,
    apply_migrations, audit_migration, idempotency_migration, idempotent_write_tx,
    pg_outbox_migration,
};
use svrkit_db::{
    OutboxDispatchOutcome, OutboxJob, OutboxWakeup, OutboxWorker, OutboxWorkerConfig,
    TypedOutboxJob,
};
use svrkit_openapi::{OpenApiAuditPolicy, PublicOpenApiPath, openapi_audited_router};
use svrkit_web::{
    ApiError, BoxError, ExtractedIdempotencyMismatchPolicy, HttpPolicyConfig, Json, ProblemPolicy,
    Reply, RequestContext, RequestContextConfig, RequiredIdempotencyKey, RouterPolicyExt as _,
    RuntimeScope, Server, ServerConfig, ServerParts,
};

const TOKEN_ISSUER: &str = "https://auth.example.com";
const TOKEN_AUDIENCE: &str = "pg-service";
const PROBLEM_BASE_URI: &str = "urn:pg-service:problem:";

#[derive(Clone)]
struct OrderState {
    pool: PgPoolHandle,
    wakeup: OutboxWakeup,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct CreateOrderRequest {
    sku: String,
    amount_cents: i64,
}

impl CreateOrderRequest {
    fn validate(&self) -> Result<(), ApplicationError> {
        if self.sku.trim().is_empty() || self.amount_cents <= 0 {
            return Err(ApplicationError::validation(
                "INVALID_ORDER",
                "Order sku must be non-empty and amount_cents must be positive",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct CreateOrderResponse {
    order_id: String,
    outbox_job_id: String,
    audit_seq: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct OrderCreatedEvent {
    order_id: String,
    sku: String,
    amount_cents: i64,
}

impl TypedOutboxJob for OrderCreatedEvent {
    const TOPIC: &'static str = "orders.created";

    fn dedup_key(&self) -> Option<String> {
        Some(format!("order:{}", self.order_id))
    }
}

fn openapi_document() -> Value {
    json!({
        "openapi": "3.1.0",
        "info": { "title": "pg-service Orders API", "version": "0.9.0" },
        "security": [{ "bearerAuth": [] }],
        "components": {
            "securitySchemes": {
                "bearerAuth": { "type": "http", "scheme": "bearer" }
            },
            "schemas": {
                "CreateOrderRequest": {
                    "type": "object",
                    "required": ["sku", "amount_cents"],
                    "properties": {
                        "sku": { "type": "string" },
                        "amount_cents": { "type": "integer", "format": "int64" }
                    }
                },
                "CreateOrderResponse": {
                    "type": "object",
                    "required": ["order_id", "outbox_job_id", "audit_seq"],
                    "properties": {
                        "order_id": { "type": "string" },
                        "outbox_job_id": { "type": "string" },
                        "audit_seq": { "type": "integer", "format": "int64" }
                    }
                }
            }
        },
        "paths": {
            "/v1/orders": {
                "post": {
                    "operationId": "createOrder",
                    "parameters": [
                        {
                            "name": "Idempotency-Key",
                            "in": "header",
                            "required": true,
                            "schema": { "type": "string", "minLength": 1, "maxLength": 160 }
                        }
                    ],
                    "requestBody": {
                        "required": true,
                        "content": {
                            "application/json": {
                                "schema": { "$ref": "#/components/schemas/CreateOrderRequest" }
                            }
                        }
                    },
                    "responses": {
                        "201": {
                            "description": "Order created",
                            "content": {
                                "application/json": {
                                    "schema": { "$ref": "#/components/schemas/CreateOrderResponse" }
                                }
                            }
                        }
                    }
                }
            },
            "/health/live": {
                "get": {
                    "operationId": "healthLive",
                    "security": [],
                    "responses": { "200": { "description": "Service liveness probe" } }
                }
            },
            "/health/ready": {
                "get": {
                    "operationId": "healthReady",
                    "security": [],
                    "responses": {
                        "200": { "description": "Service readiness probe healthy" },
                        "503": { "description": "Service readiness probe unhealthy" }
                    }
                }
            }
        }
    })
}

fn orders_migration(schema: &PgSchema) -> Result<NamespacedMigration, PgError> {
    let table = schema.qualify_table("orders")?;
    Ok(NamespacedMigration::new(
        10,
        "orders_table",
        format!(
            "CREATE TABLE IF NOT EXISTS {table} (\
                 order_id TEXT PRIMARY KEY, \
                 owner_id TEXT NOT NULL, \
                 sku TEXT NOT NULL, \
                 amount_cents BIGINT NOT NULL CHECK (amount_cents > 0), \
                 created_at TIMESTAMPTZ NOT NULL\
             );"
        ),
    ))
}

fn service_migrations(schema: &PgSchema) -> Result<Vec<NamespacedMigration>, PgError> {
    Ok(vec![
        idempotency_migration(schema, 1)?,
        pg_outbox_migration(schema, 2)?,
        audit_migration(schema, 3)?,
        orders_migration(schema)?,
    ])
}

async fn write_order_in_tx(
    tx: &mut PgTx<'_>,
    owner_id: &str,
    cmd: &CreateOrderRequest,
) -> Result<CreateOrderResponse, ApplicationError> {
    let now = tx.clock().now_ms();
    let order_id = tx.id_generator().next_uuid_v7(now).to_string();
    let table = tx.default_schema().qualify_table("orders")?;
    let sql = format!(
        "INSERT INTO {table} (order_id, owner_id, sku, amount_cents, created_at) \
         VALUES ($1, $2, $3, $4, $5)"
    );
    sqlx::query(&sql)
        .bind(&order_id)
        .bind(owner_id)
        .bind(&cmd.sku)
        .bind(cmd.amount_cents)
        .bind(PgTimestamptz::from_epoch_ms(now))
        .execute(tx.conn())
        .await
        .map_err(PgError::Database)?;

    let event = OrderCreatedEvent {
        order_id: order_id.clone(),
        sku: cmd.sku.clone(),
        amount_cents: cmd.amount_cents,
    };
    let (outbox_job_id, _) = tx.outbox().enqueue_typed(&event).await?;
    let draft = AuditEntryDraft::try_new(
        "orders",
        "order.created",
        "order",
        &order_id,
        json!({ "sku": &cmd.sku, "amount_cents": cmd.amount_cents }),
    )?;
    let audit = tx.audit().append(&draft).await?;

    Ok(CreateOrderResponse {
        order_id,
        outbox_job_id: outbox_job_id.to_string(),
        audit_seq: audit.seq,
    })
}

async fn create_order(
    State(state): State<OrderState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    RequiredIdempotencyKey(idem_key): RequiredIdempotencyKey,
    ExtractedIdempotencyMismatchPolicy(mismatch_policy): ExtractedIdempotencyMismatchPolicy,
    req_ctx: Option<RequestContext>,
    Json(cmd): Json<CreateOrderRequest>,
) -> Result<Reply<CreateOrderResponse>, ApiError> {
    cmd.validate()?;
    let schema = state.pool.default_schema();
    let scope = IdempotencyPrincipal::Authenticated(principal.id());
    let tx_req = IdempotentTxRequest::new(schema, scope, "orders.create", &cmd)
        .with_idempotency_key(Some(&idem_key))
        .with_correlation_id(req_ctx.as_ref().map(RequestContext::correlation_id));
    let (owner_id, cmd_owned) = (principal.id().as_str().to_owned(), cmd.clone());
    let exec = idempotent_write_tx(&state.pool, &tx_req, async move |tx| {
        let created = write_order_in_tx(tx, &owner_id, &cmd_owned).await?;
        Ok::<_, ApplicationError>(IdempotencyReceipt::with_code(201, created))
    })
    .await?;
    if exec.is_executed() {
        state.wakeup.notify();
    }
    Reply::from_idempotent_receipt(exec, mismatch_policy)
}

fn build_router(
    state: OrderState,
    codec: SignedTokenCodec,
    clock: EpochClock,
    readiness: &ReadinessRegistry,
) -> Result<Router, BoxError> {
    let mut auth_cfg =
        AuthnConfig::new(OwnedIdentityBinding::try_new(TOKEN_ISSUER, TOKEN_AUDIENCE)?);
    auth_cfg.clock = clock.clone();

    let mut ctx_cfg = RequestContextConfig::new();
    ctx_cfg.clock = clock;
    ctx_cfg.problem_policy = ProblemPolicy::new(PROBLEM_BASE_URI);
    let mut http_policy = HttpPolicyConfig::default();
    http_policy.idempotency_policy = Some(IdempotencyPolicy::REQUIRED_160_SAFE);
    http_policy.request_context = Some(ctx_cfg);

    let public_paths = [
        PublicOpenApiPath::try_new("GET", "/health/live")?,
        PublicOpenApiPath::try_new("GET", "/health/ready")?,
    ];
    let openapi = openapi_audited_router(
        "/openapi.json",
        &openapi_document(),
        &OpenApiAuditPolicy::strict(),
        &public_paths,
    )?;

    Ok(Router::<OrderState>::new()
        .route("/v1/orders", post(create_order))
        .with_auth(SignedTokenAuthenticator::new(codec, auth_cfg))
        .with_state(state)
        .merge(openapi)
        .with_health_routes("pg-service", "0.9.0", readiness)
        .with_http_policy(http_policy))
}

async fn assemble_service(
    rt: &RuntimeScope,
    database_url: &str,
    schema: PgSchema,
    secret: Vec<u8>,
) -> Result<ServerParts<BoxError>, BoxError> {
    let clock = rt.clock().clone();
    let mut pool_cfg = PgPoolConfig::hardened(16, schema.clone());
    pool_cfg.clock = clock.clone();
    let pool = rt.manage(
        "postgres",
        Duration::from_secs(2),
        PgPoolHandle::connect(database_url, pool_cfg).await?,
        |p| async move { p.ping().await },
        |p| async move { p.close().await },
    )?;
    apply_migrations(&pool, &schema, &service_migrations(&schema)?).await?;

    let wakeup = OutboxWakeup::new();
    let mut worker_cfg = OutboxWorkerConfig::try_new("pg-order-worker")?;
    worker_cfg.batch_size = 32;
    let worker = OutboxWorker::new(
        PgOutboxStore::new(pool.clone()),
        |job: OutboxJob| async move {
            tracing::info!(job_id = %job.id, topic = %job.topic.as_str(), "processed pg outbox job");
            OutboxDispatchOutcome::Ack
        },
        clock.clone(),
        worker_cfg,
    )
    .with_wakeup(wakeup.clone());

    let mut supervisor = rt.supervisor::<BoxError>();
    rt.spawn_worker(&mut supervisor, "outbox-worker", move |s| async move {
        worker.run_until_shutdown(s).await;
    });
    let codec = SignedTokenCodec::try_new("ORD1", secret)?;
    let router = build_router(OrderState { pool, wakeup }, codec, clock, &rt.readiness)?;
    Ok(ServerParts::new(router, supervisor))
}

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    let database_url = std::env::var("DATABASE_URL")?;
    let schema = PgSchema::parse(&std::env::var("PG_SCHEMA").unwrap_or_else(|_| "app".to_owned()))?;
    let bind: SocketAddr = std::env::var("BIND_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8080".to_owned())
        .parse()?;
    let secret = std::env::var("TOKEN_SIGNING_SECRET")
        .unwrap_or_else(|_| "dev-only-32-byte-pg-secret-key!!".to_owned());

    Server::from_config(&ServerConfig::new(bind.to_string()))?
        .init_tracing()?
        .run(move |rt| async move {
            assemble_service(&rt, &database_url, schema, secret.into_bytes()).await
        })
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use sqlx::postgres::PgPoolOptions;
    use svrkit_authn::web::SignedTokenClaims;
    use svrkit_core::{EpochMs, EpochSecs, PrincipalKind};
    use svrkit_db::OutboxStatus;
    use svrkit_db::pg::{PgSearchPath, verify_audit_chain};
    use svrkit_testing::TestContext;

    use super::*;

    fn sign_token(codec: &SignedTokenCodec, sub: &str, now: EpochMs) -> Result<String, BoxError> {
        let claims = SignedTokenClaims::new(
            sub,
            format!("sess-{sub}"),
            PrincipalKind::User,
            TOKEN_ISSUER,
            TOKEN_AUDIENCE,
            now,
            EpochSecs::from_secs(now.to_secs().as_secs() + 600),
        );
        Ok(codec.encode(&claims)?)
    }

    #[tokio::test]
    async fn pg_service_router_auth_validation_openapi_and_schema_qualified_migrations()
    -> Result<(), BoxError> {
        let schema = PgSchema::parse("app")?;
        let migrations = service_migrations(&schema)?;
        assert_eq!(migrations.len(), 4);
        for mig in &migrations {
            assert!(
                mig.sql().contains("\"app\"."),
                "migration `{}` must schema-qualify all objects",
                mig.description()
            );
        }

        let now = EpochMs::from_millis(1_760_000_000_000);
        let ctx = TestContext::new(now);
        let lazy_pg = PgPoolOptions::new()
            .connect_lazy("postgres://postgres:postgres@127.0.0.1:1/svrkit_unused")?;
        let pool = PgPoolHandle::from_pool(
            lazy_pg,
            schema,
            PgSearchPath::CatalogOnly,
            ctx.clock().clone(),
        );
        let codec =
            SignedTokenCodec::try_new("ORD1", b"pg-example-signing-secret-32byt!".to_vec())?;
        let router = build_router(
            OrderState {
                pool,
                wakeup: OutboxWakeup::new(),
            },
            codec.clone(),
            ctx.clock().clone(),
            ctx.readiness(),
        )?;
        let client = ctx.client_for_router(router);

        client
            .get("/health/live")
            .send()
            .await
            .check_status(StatusCode::OK)?;

        // Audited OpenAPI 3.1 endpoint is publicly served with deterministic canonical JSON.
        let spec_resp = client.get("/openapi.json").send().await;
        spec_resp.check_status(StatusCode::OK)?;
        let spec_json: Value = spec_resp.json()?;
        assert_eq!(
            spec_json.get("openapi").and_then(Value::as_str),
            Some("3.1.0")
        );
        assert!(
            spec_json
                .pointer("/paths/~1v1~1orders/post/parameters/0/name")
                .and_then(Value::as_str)
                == Some("Idempotency-Key")
        );
        assert!(
            spec_json
                .pointer("/paths/~1health~1ready/get/responses/503")
                .is_some_and(Value::is_object)
        );

        let valid_cmd = CreateOrderRequest {
            sku: "SKU-001".to_owned(),
            amount_cents: 4_200,
        };
        let unauth = client
            .post_json("/v1/orders", &valid_cmd)?
            .idempotency_key("order-key-1")
            .send()
            .await
            .check_problem(StatusCode::UNAUTHORIZED, "UNAUTHENTICATED")?;
        assert!(unauth.problem_type.starts_with(PROBLEM_BASE_URI));

        let token = sign_token(&codec, "alice", now)?;
        let invalid_cmd = CreateOrderRequest {
            sku: "   ".to_owned(),
            amount_cents: -10,
        };
        client
            .post_json("/v1/orders", &invalid_cmd)?
            .bearer(&token)
            .idempotency_key("order-key-1")
            .send()
            .await
            .check_problem(StatusCode::UNPROCESSABLE_ENTITY, "INVALID_ORDER")?;

        // Malformed JSON must return sanitized RFC 9457 application/problem+json (via svrkit_web::Json).
        client
            .post("/v1/orders")
            .header(axum::http::header::CONTENT_TYPE, "application/json")
            .body_bytes("{not-valid-json")
            .bearer(&token)
            .idempotency_key("order-key-malformed")
            .send()
            .await
            .check_problem(StatusCode::BAD_REQUEST, "INVALID_JSON")?;
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires SVRKIT_TEST_PG_URL pointing to a disposable PostgreSQL database"]
    async fn live_pg_service_idempotent_order_outbox_and_audit_end_to_end() -> Result<(), BoxError>
    {
        use sqlx::Executor as _;
        use svrkit_core::Clock as _;

        let Ok(url) = std::env::var("SVRKIT_TEST_PG_URL") else {
            return Ok(());
        };
        let schema = PgSchema::parse(&format!(
            "svrkit_pg_ex_{}",
            EpochClock::system().now_micros().as_micros()
        ))?;
        let setup_pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&url)
            .await?;
        let create_sql = format!("CREATE SCHEMA {}", schema.quoted());
        setup_pool.execute(create_sql.as_str()).await?;

        let now = EpochMs::from_millis(1_760_000_000_000);
        let ctx = TestContext::new(now);

        let test_res: Result<(), BoxError> = async {
            let rt = ctx.runtime_scope();
            let mut pool_cfg = PgPoolConfig::hardened(8, schema.clone());
            pool_cfg.clock = rt.clock().clone();
            let pool = rt.manage(
                "postgres",
                Duration::from_secs(2),
                PgPoolHandle::connect(&url, pool_cfg).await?,
                |p| async move { p.ping().await },
                |p| async move { p.close().await },
            )?;
            apply_migrations(&pool, &schema, &service_migrations(&schema)?).await?;

            let codec =
                SignedTokenCodec::try_new("ORD1", b"pg-example-live-signing-key-32b!".to_vec())?;
            let router = build_router(
                OrderState {
                    pool: pool.clone(),
                    wakeup: OutboxWakeup::new(),
                },
                codec.clone(),
                rt.clock().clone(),
                &rt.readiness,
            )?;
            let report = rt.readiness.refresh_all().await;
            assert!(report.public.ready);

            let token = sign_token(&codec, "alice", now)?;
            let client = ctx.client_for_router(router);

            let cmd = CreateOrderRequest {
                sku: "SKU-LIVE-1".to_owned(),
                amount_cents: 9_900,
            };
            let r1 = client
                .post_json("/v1/orders", &cmd)?
                .bearer(&token)
                .idempotency_key("pg-live-key-1")
                .correlation_id("corr-pg-live-1")
                .send()
                .await;
            r1.check_status(StatusCode::CREATED)?;
            assert!(!r1.is_idempotency_replayed());
            assert_eq!(r1.correlation_id(), Some("corr-pg-live-1"));
            let body1: CreateOrderResponse = r1.json()?;
            assert!(body1.audit_seq >= 1);

            // Replay with identical key and payload returns cached 201 + Idempotency-Replayed: true.
            let r2 = client
                .post_json("/v1/orders", &cmd)?
                .bearer(&token)
                .idempotency_key("pg-live-key-1")
                .send()
                .await;
            r2.check_status(StatusCode::CREATED)?;
            assert!(r2.is_idempotency_replayed());
            let body2: CreateOrderResponse = r2.json()?;
            assert_eq!(body1, body2);

            // Reusing the same key with a tampered payload fails closed with 422 IDEMPOTENCY_KEY_REUSED.
            let tampered = CreateOrderRequest {
                sku: "SKU-TAMPERED".to_owned(),
                amount_cents: 1,
            };
            client
                .post_json("/v1/orders", &tampered)?
                .bearer(&token)
                .idempotency_key("pg-live-key-1")
                .send()
                .await
                .check_problem(StatusCode::UNPROCESSABLE_ENTITY, "IDEMPOTENCY_KEY_REUSED")?;

            // Outbox worker consumes the typed OrderCreatedEvent and marks it Completed.
            let store = PgOutboxStore::new(pool.clone());
            let mut worker_cfg = OutboxWorkerConfig::try_new("test-pg-worker")?;
            worker_cfg.batch_size = 10;
            let worker = OutboxWorker::new(
                store.clone(),
                |job: OutboxJob| async move {
                    match OrderCreatedEvent::from_outbox_job(&job) {
                        Ok(ev) if ev.sku == "SKU-LIVE-1" => OutboxDispatchOutcome::Ack,
                        Ok(_) => OutboxDispatchOutcome::DeadLetter {
                            reason: "unexpected sku".to_owned(),
                        },
                        Err(err) => OutboxDispatchOutcome::DeadLetter {
                            reason: err.to_string(),
                        },
                    }
                },
                ctx.clock().clone(),
                worker_cfg,
            );
            let summary = worker.run_once().await?;
            assert_eq!(summary.claimed, 1);
            assert_eq!(summary.acked, 1);
            let job_uuid: sqlx::types::Uuid = body1.outbox_job_id.parse()?;
            let job = store
                .load_job(job_uuid)
                .await?
                .ok_or("missing pg outbox job")?;
            assert_eq!(job.status, OutboxStatus::Completed);

            // Verify cryptographic hash-chain integrity of the persisted audit ledger.
            let mut tx = pool.begin().await?;
            let entries = tx.audit().load_chain("orders").await?;
            tx.rollback().await?;
            assert_eq!(entries.len(), 1);
            verify_audit_chain(&entries)?;

            ctx.shutdown_and_close().await;
            Ok(())
        }
        .await;

        let drop_sql = format!("DROP SCHEMA IF EXISTS {} CASCADE", schema.quoted());
        let _ = setup_pool.execute(drop_sql.as_str()).await;
        setup_pool.close().await;
        test_res
    }
}
