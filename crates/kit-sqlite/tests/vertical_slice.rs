//! End-to-end `:memory:` SQLite vertical-slice tests for `svrkit-kit-sqlite`:
//! 1. `SqliteServiceApp` + `SqliteAppModule` wiring startup migrations, `/health/live`,
//!    `/health/ready`, `RequestContextLayer`, and fail-closed RFC 9457 error rendering.
//! 2. Principal-scoped `idempotent_write_tx` + atomic transactional `Outbox` (`tx.outbox().enqueue`)
//!    inside HTTP handlers, verifying first execution, duplicate replay (`Idempotency-Replayed`),
//!    payload conflict rejection (`422`), cross-principal key isolation, and `OutboxWorker`
//!    asynchronous job completion.
//! 3. Direct `SqliteTxContext` read/write + `Deref<Target = SqliteConnection>` + `SqliteTxEnv`
//!    composition.

use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode, header};
use axum::response::IntoResponse as _;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use svrkit_axum::headers::{HEADER_CORRELATION_ID, HEADER_IDEMPOTENCY_KEY};
use svrkit_axum::observation::{RequestContext, RequestContextConfig};
use svrkit_axum::response::conditional::HEADER_IDEMPOTENCY_REPLAYED;
use svrkit_axum::{ApiError, HttpPolicyConfig};
use svrkit_core::runtime::EpochClock;
use svrkit_core::{
    ApplicationError, CommitPhase, DeterministicIdGenerator, EpochMs, IdempotencyPolicy,
    IdempotencyReceipt, IdempotentExecution, PrincipalId, RetryClass, SafeDiagnosticError,
};
use svrkit_http::ProblemPolicy;
use svrkit_kit_sqlite::prelude::*;
use svrkit_outbox::{
    OutboxDispatchOutcome, OutboxJob, OutboxJobSpec, OutboxStatus, OutboxTopic, OutboxWorker,
    OutboxWorkerConfig, SqliteOutboxError, SqliteOutboxStore, SqliteOutboxTxExt as _,
    sqlite_outbox_migration,
};
use svrkit_sqlite::{
    IdempotencyPrincipal, IdempotentTxConfig, IdempotentTxRequest, idempotent_write_tx,
};
use tower::ServiceExt as _;

#[derive(Clone)]
struct NotesState {
    pool: SqlitePoolHandle,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct CreateNoteRequest {
    title: String,
    body: String,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct CreateNoteResponse {
    note_id: String,
    outbox_job_id: String,
    title: String,
}

#[derive(Debug)]
enum NoteWriteErr {
    Sqlite(SqliteError),
    Outbox(SqliteOutboxError),
    InvalidTopic(String),
}

impl fmt::Display for NoteWriteErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite(e) => write!(f, "{e}"),
            Self::Outbox(e) => write!(f, "{e}"),
            Self::InvalidTopic(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for NoteWriteErr {}

impl From<SqliteError> for NoteWriteErr {
    fn from(err: SqliteError) -> Self {
        Self::Sqlite(err)
    }
}

impl From<SqliteOutboxError> for NoteWriteErr {
    fn from(err: SqliteOutboxError) -> Self {
        Self::Outbox(err)
    }
}

impl SafeDiagnosticError for NoteWriteErr {
    fn retry_class(&self, phase: CommitPhase) -> RetryClass {
        match self {
            Self::Sqlite(e) => e.retry_class(phase),
            Self::Outbox(e) => e.retry_class(phase),
            Self::InvalidTopic(_) => RetryClass::Permanent,
        }
    }
}

impl From<NoteWriteErr> for ApplicationError {
    fn from(err: NoteWriteErr) -> Self {
        match err {
            NoteWriteErr::Sqlite(e) => e.into(),
            NoteWriteErr::Outbox(e) => e.into(),
            NoteWriteErr::InvalidTopic(msg) => Self::bad_request("INVALID_TOPIC", msg),
        }
    }
}

struct NotesModule;

impl SqliteAppModule<NotesState> for NotesModule {
    fn name(&self) -> &'static str {
        "notes"
    }

    fn migrations(&self) -> Vec<SqliteMigration> {
        vec![SqliteMigration::new(
            10,
            "create_notes_table",
            "CREATE TABLE IF NOT EXISTS notes (\
                note_id TEXT PRIMARY KEY, \
                owner_id TEXT NOT NULL, \
                title TEXT NOT NULL, \
                body TEXT NOT NULL, \
                created_at_ms INTEGER NOT NULL\
            );",
        )]
    }

    fn register_routes(&self, router: Router<NotesState>) -> Router<NotesState> {
        router
            .route("/notes", post(create_note))
            .route("/notes/count", get(count_notes))
    }
}

async fn create_note(
    State(state): State<NotesState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    Json(cmd): Json<CreateNoteRequest>,
) -> Result<axum::response::Response, ApiError> {
    let raw_actor = headers
        .get("x-test-principal")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            ApiError::new(ApplicationError::unauthenticated(
                "MISSING_PRINCIPAL",
                "x-test-principal header required",
            ))
        })?;
    let actor = PrincipalId::parse(raw_actor).map_err(|_| {
        ApiError::new(ApplicationError::bad_request(
            "INVALID_PRINCIPAL",
            "Invalid principal identifier",
        ))
    })?;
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

    let req = IdempotentTxRequest::new(
        IdempotencyPrincipal::Authenticated(&actor),
        "notes.create",
        &cmd,
    )
    .with_idempotency_key(Some(&idem_key))
    .with_config(IdempotentTxConfig::new().with_ttl(Duration::from_secs(600)))
    .with_correlation_id(Some(ctx.correlation_id()));

    let owner_id = actor.as_str().to_owned();
    let title = cmd.title.clone();
    let body = cmd.body.clone();
    let exec = idempotent_write_tx(&state.pool, &req, async move |tx| {
        let now = tx.clock().now_ms();
        let note_id = tx.id_generator().next_uuid_v7(now).to_string();
        sqlx::query(
            "INSERT INTO notes (note_id, owner_id, title, body, created_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
        )
        .bind(&note_id)
        .bind(&owner_id)
        .bind(&title)
        .bind(&body)
        .bind(now.as_millis())
        .execute(tx.conn())
        .await
        .map_err(SqliteError::Database)?;

        let topic = OutboxTopic::parse("notes.created")
            .map_err(|e| NoteWriteErr::InvalidTopic(e.to_string()))?;
        let spec = OutboxJobSpec::new(
            topic,
            json!({ "note_id": &note_id, "owner_id": &owner_id, "title": &title }),
            now,
        )
        .with_dedup_key(format!("note:{note_id}"))
        .map_err(|e| NoteWriteErr::InvalidTopic(e.to_string()))?;
        let (outbox_job_id, _) = tx.outbox().enqueue(&spec).await?;

        Ok::<_, NoteWriteErr>(IdempotencyReceipt::with_code(
            201,
            CreateNoteResponse {
                note_id,
                outbox_job_id,
                title: title.clone(),
            },
        ))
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

async fn count_notes(State(state): State<NotesState>) -> Result<Json<Value>, ApiError> {
    let mut tx = SqliteTxContext::begin_read(&state.pool)
        .await
        .map_err(|e| ApiError::new(ApplicationError::from(e)))?;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM notes")
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| ApiError::new(ApplicationError::from(SqliteError::Database(e))))?;
    Ok(Json(json!({ "count": count })))
}

#[tokio::test]
async fn sqlite_kit_vertical_slice_http_idempotency_outbox_and_health()
-> Result<(), Box<dyn std::error::Error>> {
    let clock = EpochClock::fixed(EpochMs::from_millis(1_760_000_000_000));
    let id_gen = Arc::new(DeterministicIdGenerator::new(77));
    let pool = SqlitePoolHandle::connect(SqlitePoolConfig::in_memory().with_clock(clock.clone()))
        .await?
        .with_id_generator(Arc::clone(&id_gen) as Arc<dyn svrkit_core::IdGenerator>);

    let app = SqliteServiceApp::new("notes-sqlite", "0.7.0", pool.clone())
        .with_extra_migrations([sqlite_outbox_migration(2)])
        .with_module(NotesModule)
        .with_http_policy(
            HttpPolicyConfig::default().with_request_context(Some(
                RequestContextConfig::new()
                    .with_clock(clock.clone())
                    .with_id_generator(id_gen)
                    .with_problem_policy(ProblemPolicy::new("urn:kit-sqlite:problem:")),
            )),
        );

    let report = app.run_migrations().await?;
    assert_eq!(report.newly_applied, vec![1, 2, 10]);

    let (router, readiness, _lifecycle) = app.build_router(NotesState { pool: pool.clone() })?;
    let ready_report = readiness.refresh_all().await;
    assert!(ready_report.public.ready);

    // 1. Health & readiness endpoints work with registered SQLite probe.
    let ready_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/health/ready")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(ready_resp.status(), StatusCode::OK);

    // 2. First authenticated idempotent write commits note + outbox job atomically.
    let payload = CreateNoteRequest {
        title: "First Note".to_owned(),
        body: "Persisted via SqliteServiceApp".to_owned(),
    };
    let req1 = Request::builder()
        .method("POST")
        .uri("/notes")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-test-principal", "alice")
        .header(HEADER_IDEMPOTENCY_KEY, "idem-note-1")
        .header(HEADER_CORRELATION_ID, "corr-sqlite-1")
        .body(Body::from(serde_json::to_vec(&payload)?))?;
    let resp1 = router.clone().oneshot(req1).await?;
    assert_eq!(resp1.status(), StatusCode::CREATED);
    assert!(resp1.headers().get(HEADER_IDEMPOTENCY_REPLAYED).is_none());
    assert_eq!(
        resp1.headers().get(HEADER_CORRELATION_ID),
        Some(&HeaderValue::from_static("corr-sqlite-1"))
    );
    let body1: CreateNoteResponse =
        serde_json::from_slice(&to_bytes(resp1.into_body(), 4096).await?)?;
    assert_eq!(body1.title, "First Note");

    // 3. Replaying same principal + key + payload returns cached receipt without creating a 2nd row.
    let req2 = Request::builder()
        .method("POST")
        .uri("/notes")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-test-principal", "alice")
        .header(HEADER_IDEMPOTENCY_KEY, "idem-note-1")
        .body(Body::from(serde_json::to_vec(&payload)?))?;
    let resp2 = router.clone().oneshot(req2).await?;
    assert_eq!(resp2.status(), StatusCode::CREATED);
    assert_eq!(
        resp2.headers().get(HEADER_IDEMPOTENCY_REPLAYED),
        Some(&HeaderValue::from_static("true"))
    );
    let body2: CreateNoteResponse =
        serde_json::from_slice(&to_bytes(resp2.into_body(), 4096).await?)?;
    assert_eq!(body2, body1);

    // 4. Reusing same principal + key with DIFFERENT payload returns 422 Problem Details.
    let conflict_payload = CreateNoteRequest {
        title: "Tampered Note".to_owned(),
        body: "Different body".to_owned(),
    };
    let req3 = Request::builder()
        .method("POST")
        .uri("/notes")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-test-principal", "alice")
        .header(HEADER_IDEMPOTENCY_KEY, "idem-note-1")
        .body(Body::from(serde_json::to_vec(&conflict_payload)?))?;
    let resp3 = router.clone().oneshot(req3).await?;
    assert_eq!(resp3.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 5. Different principal ("bob") using the same key is isolated and creates its own note.
    let req4 = Request::builder()
        .method("POST")
        .uri("/notes")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-test-principal", "bob")
        .header(HEADER_IDEMPOTENCY_KEY, "idem-note-1")
        .body(Body::from(serde_json::to_vec(&payload)?))?;
    let resp4 = router.clone().oneshot(req4).await?;
    assert_eq!(resp4.status(), StatusCode::CREATED);
    let body4: CreateNoteResponse =
        serde_json::from_slice(&to_bytes(resp4.into_body(), 4096).await?)?;
    assert_ne!(body4.note_id, body1.note_id);

    // 6. Verify exact row count via reader-pool SqliteTxContext.
    let count_resp = router
        .clone()
        .oneshot(Request::builder().uri("/notes/count").body(Body::empty())?)
        .await?;
    assert_eq!(count_resp.status(), StatusCode::OK);
    let count_json: Value = serde_json::from_slice(&to_bytes(count_resp.into_body(), 4096).await?)?;
    assert_eq!(count_json.get("count").and_then(Value::as_i64), Some(2));

    // 7. Run OutboxWorker against SqliteOutboxStore and confirm both enqueued jobs complete!
    let dispatched: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let dispatched_cl = Arc::clone(&dispatched);
    let store = SqliteOutboxStore::new(pool.clone());
    let worker = OutboxWorker::new(
        store.clone(),
        move |job: OutboxJob| {
            let dispatched = Arc::clone(&dispatched_cl);
            async move {
                if let Ok(mut guard) = dispatched.lock() {
                    guard.push(job.id);
                }
                OutboxDispatchOutcome::Ack
            }
        },
        clock,
        OutboxWorkerConfig::new("kit-sqlite-worker")?.with_batch_size(10),
    );
    let summary = worker.run_once().await?;
    assert_eq!(summary.claimed, 2);
    assert_eq!(summary.acked, 2);

    let job1 = store
        .load_job(&body1.outbox_job_id)
        .await?
        .ok_or("missing outbox job 1")?;
    assert_eq!(job1.status, OutboxStatus::Completed);
    let dispatched_ids = dispatched.lock().map_err(|_| "lock poisoned")?.clone();
    assert_eq!(dispatched_ids.len(), 2);

    pool.close().await;
    Ok(())
}

#[tokio::test]
async fn sqlite_tx_context_direct_deref_and_outbox_extension()
-> Result<(), Box<dyn std::error::Error>> {
    let clock = EpochClock::fixed(EpochMs::from_millis(1_760_000_000_000));
    let pool =
        SqlitePoolHandle::connect(SqlitePoolConfig::in_memory().with_clock(clock.clone())).await?;
    svrkit_sqlite::apply_migrations(&pool, &[sqlite_outbox_migration(1)]).await?;

    let mut tx = SqliteTxContext::begin(&pool).await?;
    let one: i64 = sqlx::query_scalar("SELECT 1").fetch_one(&mut *tx).await?;
    assert_eq!(one, 1);

    let spec = OutboxJobSpec::new(
        OutboxTopic::parse("direct.test")?,
        json!({ "ok": true }),
        tx.clock().now_ms(),
    );
    let (job_id, _) = tx.outbox().enqueue(&spec).await?;
    tx.commit().await?;

    let store = SqliteOutboxStore::new(pool.clone());
    let loaded = store.load_job(&job_id).await?.ok_or("missing job")?;
    assert_eq!(loaded.status, OutboxStatus::Pending);

    pool.close().await;
    Ok(())
}
