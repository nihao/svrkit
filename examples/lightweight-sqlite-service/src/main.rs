#![forbid(unsafe_code)]
//! Lightweight single-node SQLite service built directly on `svrkit-db`, `svrkit-server`,
//! `svrkit-axum`, and `svrkit-authn` (zero `*ServiceApp` / `*TxContext` / custom Error boilerplate).

use std::net::SocketAddr;
use std::time::Duration;

use axum::extract::{Extension, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use svrkit_authn::SignedTokenCodec;
use svrkit_authn::axum::{
    AuthenticatedPrincipal, IdentityAuthConfig, SignedTokenAuthenticator, TokenExtractionStrategy,
    with_identity_auth,
};
use svrkit_authn::identity::OwnedIdentityBinding;
use svrkit_axum::headers::HEADER_IDEMPOTENCY_KEY;
use svrkit_axum::observation::{RequestContext, RequestContextConfig};
use svrkit_axum::{ApiError, HttpPolicyConfig, Reply, RouterPolicyExt as _};
use svrkit_core::runtime::EpochClock;
use svrkit_core::{
    ApplicationError, IdempotencyPolicy, IdempotencyPrincipal, IdempotencyReceipt,
    IdempotentExecution, IdempotentTxConfig, NamespacedMigration,
};
use svrkit_db::sqlite::{
    IdempotentTxRequest, SqliteError, SqliteOutboxStore, SqliteOutboxTxExt as _, SqlitePoolConfig,
    SqlitePoolHandle, SqliteTxEnv as _, apply_migrations, idempotency_migration,
    idempotent_write_tx, sqlite_outbox_migration,
};
use svrkit_db::{
    OutboxDispatchOutcome, OutboxJob, OutboxJobSpec, OutboxTopic, OutboxWakeup, OutboxWorker,
    OutboxWorkerConfig,
};
use svrkit_http::ProblemPolicy;
use svrkit_server::{BoxError, RuntimeScope, Server, ServerConfig, ServerParts};

const TOKEN_ISSUER: &str = "https://auth.edge.local";
const TOKEN_AUDIENCE: &str = "lightweight-sqlite-service";
const PROBLEM_BASE_URI: &str = "urn:lightweight-sqlite:problem:";

#[derive(Clone)]
struct TaskState {
    pool: SqlitePoolHandle,
    wakeup: OutboxWakeup,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct CreateTaskRequest {
    title: String,
    priority: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct CreateTaskResponse {
    task_id: String,
    title: String,
    priority: i64,
    outbox_job_id: String,
}

fn tasks_migration() -> NamespacedMigration {
    NamespacedMigration::new(
        10,
        "tasks_table",
        "CREATE TABLE IF NOT EXISTS tasks (\
             task_id TEXT PRIMARY KEY, \
             owner_id TEXT NOT NULL, \
             title TEXT NOT NULL, \
             priority INTEGER NOT NULL, \
             created_at_ms INTEGER NOT NULL\
         );",
    )
}

async fn create_task(
    State(state): State<TaskState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    req_ctx: Option<Extension<RequestContext>>,
    headers: HeaderMap,
    Json(cmd): Json<CreateTaskRequest>,
) -> Result<Reply<CreateTaskResponse>, ApiError> {
    if cmd.title.trim().is_empty() || !(1..=5).contains(&cmd.priority) {
        return Err(ApiError::unprocessable(
            "INVALID_TASK",
            "Task title must be non-empty and priority must be in 1..=5",
        ));
    }

    let raw_key = headers
        .get(HEADER_IDEMPOTENCY_KEY)
        .and_then(|v| v.to_str().ok());
    let idem_key = IdempotencyPolicy::REQUIRED_160_SAFE
        .parse_optional_key(raw_key)
        .map_err(ApplicationError::from)?;
    let corr_id = req_ctx.as_ref().map(|c| c.correlation_id());

    let mut tx_cfg = IdempotentTxConfig::default();
    tx_cfg.ttl = Duration::from_secs(600);
    let tx_req = IdempotentTxRequest::new(
        IdempotencyPrincipal::Authenticated(principal.id()),
        "tasks.create",
        &cmd,
    )
    .with_idempotency_key(idem_key.as_ref())
    .with_correlation_id(corr_id)
    .with_config(tx_cfg);

    let owner_id = principal.id().as_str().to_owned();
    let title = cmd.title.clone();
    let priority = cmd.priority;

    // Zero hand-written aggregate Error enum: ApplicationError preserves SQLITE_BUSY retry class!
    let exec = idempotent_write_tx(&state.pool, &tx_req, async move |tx| {
        let now = tx.clock().now_ms();
        let task_id = tx.id_generator().next_uuid_v7(now).to_string();

        sqlx::query(
            "INSERT INTO tasks (task_id, owner_id, title, priority, created_at_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )
        .bind(&task_id)
        .bind(&owner_id)
        .bind(&title)
        .bind(priority)
        .bind(now.as_millis())
        .execute(tx.conn())
        .await
        .map_err(SqliteError::Database)?;

        let topic = OutboxTopic::parse("tasks.created").map_err(SqliteError::from)?;
        let spec = OutboxJobSpec::new(
            topic,
            json!({ "task_id": &task_id, "owner_id": &owner_id, "priority": priority }),
            now,
        )
        .with_dedup_key(format!("task:{task_id}"))
        .map_err(SqliteError::from)?;
        let (outbox_job_id, _) = tx.outbox().enqueue(&spec).await?;

        Ok::<_, ApplicationError>(IdempotencyReceipt::with_code(
            201,
            CreateTaskResponse {
                task_id,
                title: title.clone(),
                priority,
                outbox_job_id,
            },
        ))
    })
    .await?;

    let (receipt, replayed) = match exec {
        IdempotentExecution::Executed(receipt) => {
            state.wakeup.notify();
            (receipt, false)
        }
        IdempotentExecution::Replayed(receipt) => (receipt, true),
        IdempotentExecution::Mismatch => {
            return Err(ApiError::unprocessable(
                "IDEMPOTENCY_CONFLICT",
                "Idempotency-Key was previously used with a different request payload",
            ));
        }
    };
    let status = StatusCode::from_u16(receipt.code).unwrap_or(StatusCode::CREATED);
    Ok(Reply::new(status, receipt.payload).with_idempotency_replayed(replayed))
}

async fn task_stats(
    State(state): State<TaskState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
) -> Result<Json<Value>, ApiError> {
    let mut tx = state.pool.begin_read().await?;
    let owned_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM tasks WHERE owner_id = ?1")
        .bind(principal.id().as_str())
        .fetch_one(tx.conn())
        .await
        .map_err(SqliteError::Database)?;
    Ok(Json(json!({
        "owner_id": principal.id().as_str(),
        "owned_tasks": owned_count,
    })))
}

fn build_router(
    state: TaskState,
    codec: SignedTokenCodec,
    clock: EpochClock,
    readiness: &svrkit_core::runtime::ReadinessRegistry,
) -> Router {
    let auth =
        SignedTokenAuthenticator::new(codec, clock.clone(), TokenExtractionStrategy::bearer_only());
    let auth_cfg = IdentityAuthConfig::new(OwnedIdentityBinding::new(TOKEN_ISSUER, TOKEN_AUDIENCE))
        .with_clock(clock.clone())
        .with_problem_policy(ProblemPolicy::new(PROBLEM_BASE_URI));

    let protected = with_identity_auth(
        Router::<TaskState>::new()
            .route("/v1/tasks", post(create_task))
            .route("/v1/tasks/stats", get(task_stats)),
        auth,
        auth_cfg,
    );

    protected
        .with_state(state)
        .with_health_routes("lightweight-sqlite-service", "0.8.0", readiness)
        .with_http_policy(
            HttpPolicyConfig::default().with_request_context(Some(
                RequestContextConfig::new()
                    .with_clock(clock)
                    .with_problem_policy(ProblemPolicy::new(PROBLEM_BASE_URI)),
            )),
        )
}

async fn assemble_service(
    rt: &RuntimeScope,
    db_uri: String,
    secret: Vec<u8>,
    clock: EpochClock,
) -> Result<ServerParts<BoxError>, BoxError> {
    let pool = rt.manage(
        "sqlite",
        Duration::from_secs(2),
        SqlitePoolHandle::connect(SqlitePoolConfig::new(db_uri).with_clock(clock.clone())).await?,
        |p| async move { p.ping().await },
        |p| async move { p.close().await },
    )?;
    apply_migrations(
        &pool,
        &[
            idempotency_migration(1),
            sqlite_outbox_migration(2),
            tasks_migration(),
        ],
    )
    .await?;

    let codec = SignedTokenCodec::new("SQL1", secret)?;
    let wakeup = OutboxWakeup::new();
    let worker = OutboxWorker::new(
        SqliteOutboxStore::new(pool.clone()),
        |job: OutboxJob| async move {
            tracing::info!(
                job_id = %job.id,
                topic = %job.topic.as_str(),
                "processed outbox task"
            );
            OutboxDispatchOutcome::Ack
        },
        clock.clone(),
        OutboxWorkerConfig::new("sqlite-edge-worker")?.with_batch_size(16),
    )
    .with_wakeup(wakeup.clone());

    let mut supervisor = rt.supervisor::<BoxError>();
    rt.spawn_worker(
        &mut supervisor,
        "outbox-worker",
        move |shutdown| async move {
            worker.run_until_shutdown(shutdown).await;
        },
    );

    let router = build_router(TaskState { pool, wakeup }, codec, clock, &rt.readiness);
    Ok(ServerParts::new(router, supervisor))
}

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    let db_uri = std::env::var("SQLITE_URI").unwrap_or_else(|_| ":memory:".to_owned());
    let bind: SocketAddr = std::env::var("BIND_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8081".to_owned())
        .parse()?;
    let secret = std::env::var("TOKEN_SIGNING_SECRET")
        .unwrap_or_else(|_| "dev-only-32-byte-sqlite-secret!!".to_owned());

    let clock = EpochClock::system();
    let server_cfg = ServerConfig::new(bind.to_string());
    let server = Server::from_config(&server_cfg)?.init_tracing()?;

    tracing::info!(%bind, "starting lightweight-sqlite-service");
    server
        .run(move |rt: RuntimeScope| async move {
            assemble_service(&rt, db_uri, secret.into_bytes(), clock).await
        })
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::http::StatusCode;
    use serde_json::Value;
    use svrkit_authn::PrincipalKind;
    use svrkit_authn::axum::SignedTokenClaims;
    use svrkit_core::{DeterministicIdGenerator, EpochMs, EpochSecs};
    use svrkit_db::OutboxStatus;
    use svrkit_testing::TestClient;

    use super::*;

    fn sign_token(
        codec: &SignedTokenCodec,
        sub: &str,
        now: EpochMs,
    ) -> Result<String, Box<dyn std::error::Error>> {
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
    async fn end_to_end_sqlite_service_auth_idempotency_replay_mismatch_outbox_and_health()
    -> Result<(), Box<dyn std::error::Error>> {
        let now = EpochMs::from_millis(1_760_000_000_000);
        let clock = EpochClock::fixed(now);
        let id_gen = Arc::new(DeterministicIdGenerator::new(123));
        let rt = RuntimeScope::new();
        let pool = rt.manage(
            "sqlite",
            Duration::from_secs(2),
            SqlitePoolHandle::connect(SqlitePoolConfig::in_memory().with_clock(clock.clone()))
                .await?
                .with_id_generator(Arc::clone(&id_gen) as Arc<dyn svrkit_core::IdGenerator>),
            |p| async move { p.ping().await },
            |p| async move { p.close().await },
        )?;
        let mig_report = apply_migrations(
            &pool,
            &[
                idempotency_migration(1),
                sqlite_outbox_migration(2),
                tasks_migration(),
            ],
        )
        .await?;
        assert_eq!(mig_report.newly_applied, vec![1, 2, 10]);

        let codec = SignedTokenCodec::new("SQL1", b"sqlite-example-signing-key-32b!!".to_vec())?;
        let router = build_router(
            TaskState {
                pool: pool.clone(),
                wakeup: OutboxWakeup::new(),
            },
            codec.clone(),
            clock.clone(),
            &rt.readiness,
        );
        let ready_report = rt.readiness.refresh_all().await;
        assert!(ready_report.public.ready);

        let client = TestClient::with_clock(router, now);
        let alice_token = sign_token(&codec, "alice", now)?;
        let bob_token = sign_token(&codec, "bob", now)?;

        client
            .get("/health/live")
            .send()
            .await
            .check_status(StatusCode::OK)?;
        client
            .get("/health/ready")
            .send()
            .await
            .check_status(StatusCode::OK)?;

        let task_cmd = CreateTaskRequest {
            title: "Ship v0.8.0".to_owned(),
            priority: 1,
        };
        client
            .post_json("/v1/tasks", &task_cmd)?
            .idempotency_key("task-key-1")
            .send()
            .await
            .check_problem(StatusCode::UNAUTHORIZED, "UNAUTHENTICATED")?;

        let r1 = client
            .post_json("/v1/tasks", &task_cmd)?
            .bearer(&alice_token)
            .idempotency_key("task-key-1")
            .correlation_id("corr-task-1")
            .send()
            .await;
        r1.check_status(StatusCode::CREATED)?;
        assert!(!r1.is_idempotency_replayed());
        assert_eq!(r1.correlation_id(), Some("corr-task-1"));
        let created1: CreateTaskResponse = r1.json()?;
        assert_eq!(created1.title, "Ship v0.8.0");

        let r2 = client
            .post_json("/v1/tasks", &task_cmd)?
            .bearer(&alice_token)
            .idempotency_key("task-key-1")
            .send()
            .await;
        r2.check_status(StatusCode::CREATED)?;
        assert!(r2.is_idempotency_replayed());
        let replayed: CreateTaskResponse = r2.json()?;
        assert_eq!(replayed, created1);

        let tampered = CreateTaskRequest {
            title: "Tampered Task".to_owned(),
            priority: 5,
        };
        client
            .post_json("/v1/tasks", &tampered)?
            .bearer(&alice_token)
            .idempotency_key("task-key-1")
            .send()
            .await
            .check_problem(StatusCode::UNPROCESSABLE_ENTITY, "IDEMPOTENCY_CONFLICT")?;

        let r_bob = client
            .post_json("/v1/tasks", &task_cmd)?
            .bearer(&bob_token)
            .idempotency_key("task-key-1")
            .send()
            .await;
        r_bob.check_status(StatusCode::CREATED)?;
        let bob_created: CreateTaskResponse = r_bob.json()?;
        assert_ne!(bob_created.task_id, created1.task_id);

        let stats: Value = client
            .get("/v1/tasks/stats")
            .bearer(&alice_token)
            .send()
            .await
            .check_status(StatusCode::OK)?
            .json()?;
        assert_eq!(stats.get("owned_tasks").and_then(Value::as_i64), Some(1));

        let delivered = Arc::new(Mutex::new(Vec::<String>::new()));
        let delivered_cl = Arc::clone(&delivered);
        let store = SqliteOutboxStore::new(pool.clone());
        let worker = OutboxWorker::new(
            store.clone(),
            move |job: OutboxJob| {
                let delivered = Arc::clone(&delivered_cl);
                async move {
                    if let Ok(mut guard) = delivered.lock() {
                        guard.push(job.id);
                    }
                    OutboxDispatchOutcome::Ack
                }
            },
            clock,
            OutboxWorkerConfig::new("test-sqlite-worker")?.with_batch_size(10),
        );
        let summary = worker.run_once().await?;
        assert_eq!(summary.claimed, 2);
        assert_eq!(summary.acked, 2);

        let job1 = store
            .load_job(&created1.outbox_job_id)
            .await?
            .ok_or("missing alice outbox job")?;
        assert_eq!(job1.status, OutboxStatus::Completed);
        let job2 = store
            .load_job(&bob_created.outbox_job_id)
            .await?
            .ok_or("missing bob outbox job")?;
        assert_eq!(job2.status, OutboxStatus::Completed);

        rt.lifecycle.begin_shutdown();
        client
            .get("/health/ready")
            .send()
            .await
            .check_problem(StatusCode::SERVICE_UNAVAILABLE, "SERVICE_NOT_READY")?;

        pool.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn startup_assembly_registers_single_sqlite_probe_and_ready_check_passes()
    -> Result<(), BoxError> {
        let now = EpochMs::from_millis(1_760_000_000_000);
        let clock = EpochClock::fixed(now);
        let rt = RuntimeScope::new();

        let mut parts = assemble_service(
            &rt,
            ":memory:".to_owned(),
            b"sqlite-smoke-signing-secret-32b!".to_vec(),
            clock,
        )
        .await?;
        let report = rt.readiness.refresh_all().await;
        assert!(report.public.ready);

        let client = TestClient::with_clock(parts.router, now);
        client
            .get("/health/ready")
            .send()
            .await
            .check_status(StatusCode::OK)?;

        rt.lifecycle.begin_shutdown();
        let _ = parts.supervisor.join_all().await;
        Ok(())
    }
}
