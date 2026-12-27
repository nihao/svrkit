#![forbid(unsafe_code)]
//! Lightweight single-node SQLite service benchmark example built on [`svrkit_kit_sqlite`].
//!
//! Demonstrates:
//! - [`SqliteServiceApp`] + [`SqliteAppModule`] assembly with hardened 1-writer + N-reader SQLite
//!   pool, startup migrations, `/health/live`, and `/health/ready`.
//! - Authenticated principal-scoped [`svrkit_sqlite::idempotent_write_tx`] persisting domain rows
//!   and atomically enqueuing transactional outbox jobs via `tx.outbox().enqueue(...)`.
//! - Background [`OutboxWorker`] claiming and completing jobs from [`SqliteOutboxStore`].

use std::fmt;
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
use svrkit_axum::Reply;
use svrkit_axum::headers::HEADER_IDEMPOTENCY_KEY;
use svrkit_axum::observation::{RequestContext, RequestContextConfig};
use svrkit_core::runtime::EpochClock;
use svrkit_core::{
    ApplicationError, CommitPhase, IdempotencyPolicy, IdempotencyReceipt, IdempotentExecution,
    RetryClass, SafeDiagnosticError,
};
use svrkit_http::ProblemPolicy;
use svrkit_kit_sqlite::prelude::*;
use svrkit_outbox::{
    OutboxDispatchOutcome, OutboxJob, OutboxJobSpec, OutboxTopic, OutboxWakeup, OutboxWorker,
    OutboxWorkerConfig, SqliteOutboxError, SqliteOutboxStore, SqliteOutboxTxExt as _,
    sqlite_outbox_migration,
};
use svrkit_server::{BoxError, RuntimeScope, Server, ServerConfig, ServerParts};
use svrkit_sqlite::{
    IdempotencyPrincipal, IdempotentTxConfig, IdempotentTxRequest, idempotent_write_tx,
};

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
    priority: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct CreateTaskResponse {
    task_id: String,
    outbox_job_id: String,
    title: String,
    priority: u8,
}

#[derive(Debug)]
enum TaskWriteError {
    Sqlite(SqliteError),
    Outbox(SqliteOutboxError),
    Validation(String),
}

impl fmt::Display for TaskWriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite(e) => write!(f, "{e}"),
            Self::Outbox(e) => write!(f, "{e}"),
            Self::Validation(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for TaskWriteError {}

impl From<SqliteError> for TaskWriteError {
    fn from(err: SqliteError) -> Self {
        Self::Sqlite(err)
    }
}

impl From<SqliteOutboxError> for TaskWriteError {
    fn from(err: SqliteOutboxError) -> Self {
        Self::Outbox(err)
    }
}

impl SafeDiagnosticError for TaskWriteError {
    fn retry_class(&self, phase: CommitPhase) -> RetryClass {
        match self {
            Self::Sqlite(e) => e.retry_class(phase),
            Self::Outbox(e) => e.retry_class(phase),
            Self::Validation(_) => RetryClass::Permanent,
        }
    }
}

impl From<TaskWriteError> for ApplicationError {
    fn from(err: TaskWriteError) -> Self {
        match err {
            TaskWriteError::Sqlite(e) => e.into(),
            TaskWriteError::Outbox(e) => e.into(),
            TaskWriteError::Validation(msg) => Self::bad_request("INVALID_TASK", msg),
        }
    }
}

struct TasksModule {
    codec: SignedTokenCodec,
    clock: EpochClock,
}

impl SqliteAppModule<TaskState> for TasksModule {
    fn name(&self) -> &'static str {
        "tasks"
    }

    fn migrations(&self) -> Vec<SqliteMigration> {
        vec![SqliteMigration::new(
            10,
            "create_tasks_table",
            "CREATE TABLE IF NOT EXISTS tasks (\
                task_id TEXT PRIMARY KEY, \
                owner_id TEXT NOT NULL, \
                title TEXT NOT NULL, \
                priority INTEGER NOT NULL, \
                created_at_ms INTEGER NOT NULL\
            );",
        )]
    }

    fn register_routes(&self, router: Router<TaskState>) -> Router<TaskState> {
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
            Router::<TaskState>::new()
                .route("/v1/tasks", post(create_task))
                .route("/v1/tasks/stats", get(task_stats)),
            auth,
            auth_cfg,
        );
        router.merge(protected)
    }
}

async fn create_task(
    State(state): State<TaskState>,
    Extension(ctx): Extension<RequestContext>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    headers: HeaderMap,
    Json(cmd): Json<CreateTaskRequest>,
) -> Result<Reply<CreateTaskResponse>, ApiError> {
    if cmd.title.trim().is_empty() {
        return Err(ApiError::bad_request(
            "EMPTY_TITLE",
            "Task title must not be empty",
        ));
    }
    let raw_key = headers
        .get(HEADER_IDEMPOTENCY_KEY)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            ApiError::bad_request(
                "IDEMPOTENCY_KEY_REQUIRED",
                "Idempotency-Key header is required",
            )
        })?;
    let idem_key = IdempotencyPolicy::REQUIRED_160_SAFE.parse_key(raw_key)?;

    let actor_id = principal.id().clone();
    let req = IdempotentTxRequest::new(
        IdempotencyPrincipal::Authenticated(&actor_id),
        "tasks.create",
        &cmd,
    )
    .with_idempotency_key(Some(&idem_key))
    .with_config(IdempotentTxConfig::new().with_ttl(Duration::from_secs(600)))
    .with_correlation_id(Some(ctx.correlation_id()));

    let owner = actor_id.as_str().to_owned();
    let title = cmd.title.clone();
    let priority = cmd.priority;
    let exec = idempotent_write_tx(&state.pool, &req, async move |tx| {
        let now = tx.clock().now_ms();
        let task_id = tx.id_generator().next_uuid_v7(now).to_string();
        sqlx::query(
            "INSERT INTO tasks (task_id, owner_id, title, priority, created_at_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )
        .bind(&task_id)
        .bind(&owner)
        .bind(&title)
        .bind(i64::from(priority))
        .bind(now.as_millis())
        .execute(tx.conn())
        .await
        .map_err(SqliteError::Database)?;

        let topic = OutboxTopic::parse("tasks.dispatch")
            .map_err(|e| TaskWriteError::Validation(e.to_string()))?;
        let spec = OutboxJobSpec::new(
            topic,
            json!({
                "task_id": &task_id,
                "owner_id": &owner,
                "title": &title,
                "priority": priority,
            }),
            now,
        )
        .with_dedup_key(format!("task:{task_id}"))
        .map_err(|e| TaskWriteError::Validation(e.to_string()))?;
        let (outbox_job_id, _) = tx.outbox().enqueue(&spec).await?;

        Ok::<_, TaskWriteError>(IdempotencyReceipt::with_code(
            201,
            CreateTaskResponse {
                task_id,
                outbox_job_id,
                title: title.clone(),
                priority,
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
    let mut tx = SqliteTxContext::begin_read(&state.pool).await?;
    let owned_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM tasks WHERE owner_id = ?1")
        .bind(principal.id().as_str())
        .fetch_one(&mut *tx)
        .await
        .map_err(SqliteError::Database)?;
    Ok(Json(json!({
        "owner_id": principal.id().as_str(),
        "owned_tasks": owned_count,
    })))
}

async fn assemble_service(
    rt: &RuntimeScope,
    db_uri: String,
    secret: Vec<u8>,
    clock: EpochClock,
) -> Result<ServerParts<BoxError>, BoxError> {
    let pool = rt.manage_without_probe(
        SqlitePoolHandle::connect(SqlitePoolConfig::new(db_uri).with_clock(clock.clone())).await?,
        |pool| async move {
            pool.close().await;
        },
    );
    let codec = SignedTokenCodec::new("SQL1", secret)?;
    let wakeup = OutboxWakeup::new();

    let app = SqliteServiceApp::new("lightweight-sqlite-service", "0.7.0", pool.clone())
        .with_extra_migrations([sqlite_outbox_migration(2)])
        .with_module(TasksModule {
            codec,
            clock: clock.clone(),
        })
        .with_request_context(
            RequestContextConfig::new()
                .with_clock(clock.clone())
                .with_problem_policy(ProblemPolicy::new(PROBLEM_BASE_URI)),
        );
    app.run_migrations().await?;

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
        clock,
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

    let router = app.build_router_with_readiness(TaskState { pool, wakeup }, &rt.readiness)?;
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
    use svrkit_outbox::OutboxStatus;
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
        let pool =
            SqlitePoolHandle::connect(SqlitePoolConfig::in_memory().with_clock(clock.clone()))
                .await?
                .with_id_generator(Arc::clone(&id_gen) as Arc<dyn svrkit_core::IdGenerator>);
        let codec = SignedTokenCodec::new("SQL1", b"sqlite-example-signing-key-32b!!".to_vec())?;

        let app = SqliteServiceApp::new("lightweight-sqlite-service", "0.7.0", pool.clone())
            .with_extra_migrations([sqlite_outbox_migration(2)])
            .with_module(TasksModule {
                codec: codec.clone(),
                clock: clock.clone(),
            })
            .with_request_context(
                RequestContextConfig::new()
                    .with_clock(clock.clone())
                    .with_id_generator(id_gen)
                    .with_problem_policy(ProblemPolicy::new(PROBLEM_BASE_URI)),
            );

        let mig_report = app.run_migrations().await?;
        assert_eq!(mig_report.newly_applied, vec![1, 2, 10]);

        let (router, readiness, lifecycle) = app.build_router(TaskState {
            pool: pool.clone(),
            wakeup: OutboxWakeup::new(),
        })?;
        let ready_report = readiness.refresh_all().await;
        assert!(ready_report.public.ready);

        let client = TestClient::with_clock(router, now);
        let alice_token = sign_token(&codec, "alice", now)?;
        let bob_token = sign_token(&codec, "bob", now)?;

        // 1. Health & readiness endpoints return 200 OK.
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

        // 2. Unauthenticated write rejected with 401 RFC 9457.
        let task_cmd = CreateTaskRequest {
            title: "Ship v0.7.0".to_owned(),
            priority: 1,
        };
        client
            .post_json("/v1/tasks", &task_cmd)?
            .idempotency_key("task-key-1")
            .send()
            .await
            .check_problem(StatusCode::UNAUTHORIZED, "UNAUTHENTICATED")?;

        // 3. Authenticated idempotent write commits task + outbox job atomically.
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
        assert_eq!(created1.title, "Ship v0.7.0");

        // 4. Replay with same principal + key + payload returns identical receipt & replay header!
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

        // 5. Same principal + key with DIFFERENT payload returns 422 IDEMPOTENCY_CONFLICT!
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

        // 6. Different principal ("bob") using same key creates an isolated task.
        let r_bob = client
            .post_json("/v1/tasks", &task_cmd)?
            .bearer(&bob_token)
            .idempotency_key("task-key-1")
            .send()
            .await;
        r_bob.check_status(StatusCode::CREATED)?;
        let bob_created: CreateTaskResponse = r_bob.json()?;
        assert_ne!(bob_created.task_id, created1.task_id);

        // 7. Reader-pool query confirms Alice owns exactly 1 task.
        let stats: Value = client
            .get("/v1/tasks/stats")
            .bearer(&alice_token)
            .send()
            .await
            .check_status(StatusCode::OK)?
            .json()?;
        assert_eq!(stats.get("owned_tasks").and_then(Value::as_i64), Some(1));

        // 8. OutboxWorker claims & completes both enqueued jobs asynchronously!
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

        // 9. Initiating shutdown transitions `/health/ready` immediately to 503.
        lifecycle.begin_shutdown();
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
