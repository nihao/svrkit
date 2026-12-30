#![forbid(unsafe_code)]
//! Reference PostgreSQL service built on the `svrkit` 0.9.0 four-crate foundation
//! (`svrkit-core` + `svrkit-web` + `svrkit-db` + `svrkit-authn`).
//!
//! Demonstrates One Canonical Way end-to-end:
//! - `SignedTokenAuthenticator` + `AuthenticatedPrincipal`
//! - `RequiredIdempotencyKey` + `Json<Cmd>` + `idempotent_write_tx` (canonical JSON, 422 mismatch)
//! - Single-transaction ACID composition via `PgTxEnv` (`sqlx::query` + `tx.outbox()` + `tx.audit()`)
//! - Unified `ApplicationError` `?` propagation with zero custom Error enum boilerplate
//! - `Server::from_config(&cfg)?.init_tracing()?.run(|rt| assemble_service(...))` with `rt.manage`

use std::net::SocketAddr;
use std::time::Duration;

use axum::Router;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::routing::post;
use serde::{Deserialize, Serialize};
use serde_json::json;
use svrkit_authn::SignedTokenCodec;
use svrkit_authn::identity::OwnedIdentityBinding;
use svrkit_authn::web::{AuthenticatedPrincipal, AuthnConfig, SignedTokenAuthenticator};
use svrkit_core::runtime::{EpochClock, ReadinessRegistry};
use svrkit_core::{
    ApplicationError, IdempotencyPolicy, IdempotencyPrincipal, IdempotencyReceipt,
    IdempotentExecution, IdempotentTxConfig, NamespacedMigration,
};
use svrkit_db::pg::{
    AuditEntryDraft, IdempotentTxRequest, PgAuditTxExt as _, PgError, PgOutboxStore,
    PgOutboxTxExt as _, PgPoolConfig, PgPoolHandle, PgSchema, PgTimestamptz, PgTx, PgTxEnv as _,
    apply_migrations, audit_migration, idempotency_migration, idempotent_write_tx,
    pg_outbox_migration,
};
use svrkit_db::{
    OutboxDispatchOutcome, OutboxJob, OutboxJobSpec, OutboxTopic, OutboxWakeup, OutboxWorker,
    OutboxWorkerConfig,
};
use svrkit_web::{
    ApiError, BoxError, HttpPolicyConfig, IdempotencyMismatchPolicy, Json, ProblemPolicy, Reply,
    RequestContext, RequestContextConfig, RequiredIdempotencyKey, RouterPolicyExt as _,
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct CreateOrderResponse {
    order_id: String,
    outbox_job_id: String,
    audit_seq: i64,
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
    let table = tx
        .default_schema()
        .qualify_table("orders")
        .map_err(PgError::from)?;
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

    let topic = OutboxTopic::parse("orders.created").map_err(PgError::from)?;
    let spec = OutboxJobSpec::new(
        topic,
        json!({ "order_id": &order_id, "sku": &cmd.sku, "amount_cents": cmd.amount_cents }),
        now,
    )
    .with_dedup_key(format!("order:{order_id}"))
    .map_err(PgError::from)?;
    let (outbox_job_id, _) = tx.outbox().enqueue(&spec).await?;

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
    req_ctx: Option<Extension<RequestContext>>,
    Json(cmd): Json<CreateOrderRequest>,
) -> Result<Reply<CreateOrderResponse>, ApiError> {
    if cmd.sku.trim().is_empty() || cmd.amount_cents <= 0 {
        return Err(ApiError::unprocessable(
            "INVALID_ORDER",
            "Order sku must be non-empty and amount_cents must be positive",
        ));
    }
    let tx_req = IdempotentTxRequest::new(
        state.pool.default_schema(),
        IdempotencyPrincipal::Authenticated(principal.id()),
        "orders.create",
        &cmd,
    )
    .with_idempotency_key(Some(&idem_key))
    .with_correlation_id(req_ctx.as_ref().map(|c| c.correlation_id()))
    .with_config(IdempotentTxConfig::default());
    let (owner_id, cmd_owned) = (principal.id().as_str().to_owned(), cmd.clone());
    let exec = idempotent_write_tx(&state.pool, &tx_req, async move |tx| {
        let created = write_order_in_tx(tx, &owner_id, &cmd_owned).await?;
        Ok::<_, ApplicationError>(IdempotencyReceipt::with_code(201, created))
    })
    .await?;
    if matches!(exec, IdempotentExecution::Executed(_)) {
        state.wakeup.notify();
    }
    Reply::from_idempotent(exec, IdempotencyMismatchPolicy::Rejected422, |r| {
        Reply::new(
            StatusCode::from_u16(r.code).unwrap_or(StatusCode::CREATED),
            r.payload,
        )
    })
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
    auth_cfg.problem_policy = Some(ProblemPolicy::new(PROBLEM_BASE_URI));

    let mut ctx_cfg = RequestContextConfig::new();
    ctx_cfg.clock = clock;
    ctx_cfg.problem_policy = ProblemPolicy::new(PROBLEM_BASE_URI);
    let mut http_policy = HttpPolicyConfig::default();
    http_policy.idempotency_policy = Some(IdempotencyPolicy::REQUIRED_160_SAFE);
    http_policy.request_context = Some(ctx_cfg);

    Ok(Router::<OrderState>::new()
        .route("/v1/orders", post(create_order))
        .with_auth(SignedTokenAuthenticator::new(codec, auth_cfg))
        .with_state(state)
        .with_health_routes("pg-service", "0.9.0", readiness)
        .with_http_policy(http_policy))
}

async fn assemble_service(
    rt: &RuntimeScope,
    database_url: &str,
    schema: PgSchema,
    secret: Vec<u8>,
    clock: EpochClock,
) -> Result<ServerParts<BoxError>, BoxError> {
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
            assemble_service(
                &rt,
                &database_url,
                schema,
                secret.into_bytes(),
                EpochClock::system(),
            )
            .await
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
    use svrkit_db::pg::PgSearchPath;
    use svrkit_testing::TestClient;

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
    async fn pg_service_router_auth_validation_and_schema_qualified_migrations()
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
        let clock = EpochClock::fixed(now);
        let lazy_pg = PgPoolOptions::new()
            .connect_lazy("postgres://postgres:postgres@127.0.0.1:1/svrkit_unused")?;
        let pool =
            PgPoolHandle::from_pool(lazy_pg, schema, PgSearchPath::CatalogOnly, clock.clone());
        let rt = RuntimeScope::new();
        let codec =
            SignedTokenCodec::try_new("ORD1", b"pg-example-signing-secret-32byt!".to_vec())?;
        let router = build_router(
            OrderState {
                pool,
                wakeup: OutboxWakeup::new(),
            },
            codec.clone(),
            clock,
            &rt.readiness,
        )?;
        let client = TestClient::with_clock(router, now);

        client
            .get("/health/live")
            .send()
            .await
            .check_status(StatusCode::OK)?;

        let valid_cmd = CreateOrderRequest {
            sku: "SKU-001".to_owned(),
            amount_cents: 4_200,
        };
        client
            .post_json("/v1/orders", &valid_cmd)?
            .idempotency_key("order-key-1")
            .send()
            .await
            .check_problem(StatusCode::UNAUTHORIZED, "UNAUTHENTICATED")?;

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
        let clock = EpochClock::fixed(now);
        let rt = RuntimeScope::new();

        let test_res: Result<(), BoxError> = async {
            let mut parts = assemble_service(
                &rt,
                &url,
                schema.clone(),
                b"pg-example-live-signing-key-32b!".to_vec(),
                clock,
            )
            .await?;
            let report = rt.readiness.refresh_all().await;
            assert!(report.public.ready);

            let codec =
                SignedTokenCodec::try_new("ORD1", b"pg-example-live-signing-key-32b!".to_vec())?;
            let token = sign_token(&codec, "alice", now)?;
            let client = TestClient::with_clock(parts.router, now);

            let cmd = CreateOrderRequest {
                sku: "SKU-LIVE-1".to_owned(),
                amount_cents: 9_900,
            };
            let r1 = client
                .post_json("/v1/orders", &cmd)?
                .bearer(&token)
                .idempotency_key("pg-live-key-1")
                .send()
                .await;
            r1.check_status(StatusCode::CREATED)?;
            let body1: CreateOrderResponse = r1.json()?;
            assert!(body1.audit_seq >= 1);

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

            rt.lifecycle.begin_shutdown();
            let _ = parts.supervisor.join_all().await;
            Ok(())
        }
        .await;

        let drop_sql = format!("DROP SCHEMA IF EXISTS {} CASCADE", schema.quoted());
        let _ = setup_pool.execute(drop_sql.as_str()).await;
        setup_pool.close().await;
        test_res
    }
}
