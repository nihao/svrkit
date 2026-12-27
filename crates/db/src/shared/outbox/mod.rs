//! Transactional outbox pure model, typed jobs, and concurrent heartbeat worker.

pub mod model;
pub mod typed;
pub mod worker;

pub use model::{
    MAX_OUTBOX_DEDUP_KEY_LEN, MAX_OUTBOX_ERROR_LEN, MAX_OUTBOX_OWNER_LEN, MAX_OUTBOX_TOPIC_LEN,
    OutboxBatchSummary, OutboxDispatchOutcome, OutboxEnqueueOutcome, OutboxFailure,
    OutboxFailureAction, OutboxJob, OutboxJobSpec, OutboxRetryPolicy, OutboxStatus, OutboxTopic,
    OutboxValidationError, decide_outbox_failure, sanitize_outbox_error, validate_outbox_dedup_key,
    validate_outbox_job_id, validate_outbox_owner,
};
pub use typed::{TypedOutboxError, TypedOutboxJob};
pub use worker::{
    DEFAULT_OUTBOX_JOB_TIMEOUT, OutboxStore, OutboxWakeup, OutboxWorker, OutboxWorkerConfig,
};
