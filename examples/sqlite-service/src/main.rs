#![forbid(unsafe_code)]
//! Reference single-node SQLite service built on the `svrkit` 0.9.0 foundation
//! (`svrkit-core` + `svrkit-web` + `svrkit-db` + `svrkit-authn` + `svrkit-openapi`).

use std::net::SocketAddr;
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::routing::{get, post};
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
use svrkit_db::sqlite::{
    IdempotentTxRequest, SqliteError, SqliteOutboxStore, SqliteOutboxTxExt as _, SqlitePoolConfig,
    SqlitePoolHandle, SqliteTx, SqliteTxEnv as _, apply_migrations, idempotency_migration,
    idempotent_write_tx, sqlite_outbox_migration,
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

const TOKEN_ISSUER: &str = "https://auth.edge.local";
const TOKEN_AUDIENCE: &str = "sqlite-service";
const PROBLEM_BASE_URI: &str = "urn:sqlite-service:problem:";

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

impl CreateTaskRequest {
    fn validate(&self) -> Result<(), ApplicationError> {
        if self.title.trim().is_empty() || !(1..=5).contains(&self.priority) {
            return Err(ApplicationError::validation(
                "INVALID_TASK",
                "Task title must be non-empty and priority must be in 1..=5",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct CreateTaskResponse {
    task_id: String,
    title: String,
    priority: i64,
    outbox_job_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct TaskCreatedEvent {
    task_id: String,
    owner_id: String,
    priority: i64,
}

impl TypedOutboxJob for TaskCreatedEvent {
    const TOPIC: &'static str = "tasks.created";

    fn dedup_key(&self) -> Option<String> {
        Some(format!("task:{}", self.task_id))
    }
}

fn openapi_document() -> Value {
    json!({
        "openapi": "3.1.0",
        "info": { "title": "sqlite-service Tasks API", "version": "0.9.0" },
        "security": [{ "bearerAuth": [] }],
        "components": {
            "securitySchemes": {
                "bearerAuth": { "type": "http", "scheme": "bearer" }
            },
            "schemas": {
                "CreateTaskRequest": {
                    "type": "object",
                    "required": ["title", "priority"],
                    "properties": {
                        "title": { "type": "string" },
                        "priority": { "type": "integer", "format": "int64" }
                    }
                },
                "CreateTaskResponse": {
                    "type": "object",
                    "required": ["task_id", "title", "priority", "outbox_job_id"],
                    "properties": {
                        "task_id": { "type": "string" },
                        "title": { "type": "string" },
                        "priority": { "type": "integer", "format": "int64" },
                        "outbox_job_id": { "type": "string" }
                    }
                },
                "TaskStatsResponse": {
                    "type": "object",
                    "required": ["owner_id", "owned_tasks"],
                    "properties": {
                        "owner_id": { "type": "string" },
                        "owned_tasks": { "type": "integer", "format": "int64" }
                    }
                }
            }
        },
        "paths": {
            "/v1/tasks": {
                "post": {
                    "operationId": "createTask",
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
                                "schema": { "$ref": "#/components/schemas/CreateTaskRequest" }
                            }
                        }
                    },
                    "responses": {
                        "201": {
                            "description": "Task created",
                            "content": {
                                "application/json": {
                                    "schema": { "$ref": "#/components/schemas/CreateTaskResponse" }
                                }
                            }
                        }
                    }
                }
            },
            "/v1/tasks/stats": {
                "get": {
                    "operationId": "getTaskStats",
                    "responses": {
                        "200": {
                            "description": "Task counts for caller",
                            "content": {
                                "application/json": {
                                    "schema": { "$ref": "#/components/schemas/TaskStatsResponse" }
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

async fn insert_task_and_outbox(
    tx: &mut SqliteTx<'_>,
    owner_id: &str,
    cmd: &CreateTaskRequest,
) -> Result<CreateTaskResponse, ApplicationError> {
    let now = tx.clock().now_ms();
    let task_id = tx.id_generator().next_uuid_v7(now).to_string();
    sqlx::query(
        "INSERT INTO tasks (task_id, owner_id, title, priority, created_at_ms) \
         VALUES (?1, ?2, ?3, ?4, ?5)",
    )
    .bind(&task_id)
    .bind(owner_id)
    .bind(&cmd.title)
    .bind(cmd.priority)
    .bind(now.as_millis())
    .execute(tx.conn())
    .await
    .map_err(SqliteError::Database)?;

    let event = TaskCreatedEvent {
        task_id: task_id.clone(),
        owner_id: owner_id.to_owned(),
        priority: cmd.priority,
    };
    let (outbox_job_id, _) = tx.outbox().enqueue_typed(&event).await?;
    Ok(CreateTaskResponse {
        task_id,
        title: cmd.title.clone(),
        priority: cmd.priority,
        outbox_job_id,
    })
}

async fn create_task(
    State(state): State<TaskState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    RequiredIdempotencyKey(idem_key): RequiredIdempotencyKey,
    ExtractedIdempotencyMismatchPolicy(mismatch_policy): ExtractedIdempotencyMismatchPolicy,
    req_ctx: Option<RequestContext>,
    Json(cmd): Json<CreateTaskRequest>,
) -> Result<Reply<CreateTaskResponse>, ApiError> {
    cmd.validate()?;
    let scope = IdempotencyPrincipal::Authenticated(principal.id());
    let tx_req = IdempotentTxRequest::new(scope, "tasks.create", &cmd)
        .with_idempotency_key(Some(&idem_key))
        .with_correlation_id(req_ctx.as_ref().map(RequestContext::correlation_id));
    let (owner_id, cmd_owned) = (principal.id().as_str().to_owned(), cmd.clone());
    let exec = idempotent_write_tx(&state.pool, &tx_req, async move |tx| {
        let created = insert_task_and_outbox(tx, &owner_id, &cmd_owned).await?;
        Ok::<_, ApplicationError>(IdempotencyReceipt::with_code(201, created))
    })
    .await?;
    if exec.is_executed() {
        state.wakeup.notify();
    }
    Reply::from_idempotent_receipt(exec, mismatch_policy)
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

    Ok(Router::<TaskState>::new()
        .route("/v1/tasks", post(create_task))
        .route("/v1/tasks/stats", get(task_stats))
        .with_auth(SignedTokenAuthenticator::new(codec, auth_cfg))
        .with_state(state)
        .merge(openapi)
        .with_health_routes("sqlite-service", "0.9.0", readiness)
        .with_http_policy(http_policy))
}

async fn assemble_service(
    rt: &RuntimeScope,
    db_uri: String,
    secret: Vec<u8>,
) -> Result<ServerParts<BoxError>, BoxError> {
    let clock = rt.clock().clone();
    let mut pool_cfg = SqlitePoolConfig::new(db_uri);
    pool_cfg.clock = clock.clone();
    let pool = rt.manage(
        "sqlite",
        Duration::from_secs(2),
        SqlitePoolHandle::connect(pool_cfg).await?,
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

    let wakeup = OutboxWakeup::new();
    let mut worker_cfg = OutboxWorkerConfig::try_new("sqlite-edge-worker")?;
    worker_cfg.batch_size = 16;
    let worker = OutboxWorker::new(
        SqliteOutboxStore::new(pool.clone()),
        |job: OutboxJob| async move {
            tracing::info!(job_id = %job.id, topic = %job.topic.as_str(), "processed outbox task");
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
    let codec = SignedTokenCodec::try_new("SQL1", secret)?;
    let router = build_router(TaskState { pool, wakeup }, codec, clock, &rt.readiness)?;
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

    Server::from_config(&ServerConfig::new(bind.to_string()))?
        .init_tracing()?
        .run(move |rt| async move { assemble_service(&rt, db_uri, secret.into_bytes()).await })
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::http::StatusCode;
    use serde_json::Value;
    use svrkit_authn::web::SignedTokenClaims;
    use svrkit_core::{DeterministicIdGenerator, EpochMs, EpochSecs, PrincipalKind};
    use svrkit_db::OutboxStatus;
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
    async fn end_to_end_sqlite_service_auth_idempotency_replay_mismatch_outbox_openapi_and_health()
    -> Result<(), BoxError> {
        let now = EpochMs::from_millis(1_760_000_000_000);
        let ctx = TestContext::new(now);
        let rt = ctx.runtime_scope();
        let id_gen = Arc::new(DeterministicIdGenerator::new(123));
        let mut pool_cfg = SqlitePoolConfig::in_memory();
        pool_cfg.clock = rt.clock().clone();
        let pool = rt.manage(
            "sqlite",
            Duration::from_secs(2),
            SqlitePoolHandle::connect(pool_cfg)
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

        let codec =
            SignedTokenCodec::try_new("SQL1", b"sqlite-example-signing-key-32b!!".to_vec())?;
        let router = build_router(
            TaskState {
                pool: pool.clone(),
                wakeup: OutboxWakeup::new(),
            },
            codec.clone(),
            rt.clock().clone(),
            &rt.readiness,
        )?;
        let ready_report = rt.readiness.refresh_all().await;
        assert!(ready_report.public.ready);

        let client = ctx.client_for_router(router);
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
                .pointer("/paths/~1v1~1tasks/post/parameters/0/name")
                .and_then(Value::as_str)
                == Some("Idempotency-Key")
        );
        assert!(
            spec_json
                .pointer("/paths/~1v1~1tasks~1stats/get/responses/200/content/application~1json/schema/$ref")
                .and_then(Value::as_str)
                == Some("#/components/schemas/TaskStatsResponse")
        );
        assert!(
            spec_json
                .pointer("/paths/~1health~1ready/get/responses/503")
                .is_some_and(Value::is_object)
        );

        let task_cmd = CreateTaskRequest {
            title: "Ship v0.9.0".to_owned(),
            priority: 1,
        };
        let unauth = client
            .post_json("/v1/tasks", &task_cmd)?
            .idempotency_key("task-key-1")
            .send()
            .await
            .check_problem(StatusCode::UNAUTHORIZED, "UNAUTHENTICATED")?;
        assert!(unauth.problem_type.starts_with(PROBLEM_BASE_URI));

        // Malformed JSON must return sanitized RFC 9457 application/problem+json (via svrkit_web::Json).
        client
            .post("/v1/tasks")
            .header(axum::http::header::CONTENT_TYPE, "application/json")
            .body_bytes("{not-valid-json")
            .bearer(&alice_token)
            .idempotency_key("task-key-malformed")
            .send()
            .await
            .check_problem(StatusCode::BAD_REQUEST, "INVALID_JSON")?;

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
        assert_eq!(created1.title, "Ship v0.9.0");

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
            .check_problem(StatusCode::UNPROCESSABLE_ENTITY, "IDEMPOTENCY_KEY_REUSED")?;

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

        let delivered = Arc::new(Mutex::new(Vec::<TaskCreatedEvent>::new()));
        let delivered_cl = Arc::clone(&delivered);
        let store = SqliteOutboxStore::new(pool.clone());
        let worker = OutboxWorker::new(
            store.clone(),
            move |job: OutboxJob| {
                let delivered = Arc::clone(&delivered_cl);
                async move {
                    match TaskCreatedEvent::from_outbox_job(&job) {
                        Ok(ev) => {
                            if let Ok(mut guard) = delivered.lock() {
                                guard.push(ev);
                            }
                            OutboxDispatchOutcome::Ack
                        }
                        Err(err) => OutboxDispatchOutcome::DeadLetter {
                            reason: err.to_string(),
                        },
                    }
                }
            },
            ctx.clock().clone(),
            {
                let mut worker_cfg = OutboxWorkerConfig::try_new("test-sqlite-worker")?;
                worker_cfg.batch_size = 10;
                worker_cfg
            },
        );
        let summary = worker.run_once().await?;
        assert_eq!(summary.claimed, 2);
        assert_eq!(summary.acked, 2);
        assert_eq!(delivered.lock().map_or(0, |g| g.len()), 2);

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

        ctx.shutdown_and_close().await;
        client
            .get("/health/ready")
            .send()
            .await
            .check_problem(StatusCode::SERVICE_UNAVAILABLE, "SERVICE_NOT_READY")?;
        Ok(())
    }

    #[tokio::test]
    async fn startup_assembly_registers_single_sqlite_probe_and_ready_check_passes()
    -> Result<(), BoxError> {
        let now = EpochMs::from_millis(1_760_000_000_000);
        let ctx = TestContext::new(now);
        let rt = ctx.runtime_scope();

        let mut parts = assemble_service(
            rt,
            ":memory:".to_owned(),
            b"sqlite-smoke-signing-secret-32b!".to_vec(),
        )
        .await?;
        let report = rt.readiness.refresh_all().await;
        assert!(report.public.ready);

        let client = ctx.client_for_router(parts.router);
        client
            .get("/health/ready")
            .send()
            .await
            .check_status(StatusCode::OK)?;

        ctx.begin_shutdown();
        let _ = parts.supervisor.join_all().await;
        ctx.shutdown_and_close().await;
        Ok(())
    }
}
