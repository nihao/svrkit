//! Transactional outbox domain model (pure, zero-I/O) and cooperative async worker.

pub mod model;
#[cfg(feature = "outbox")]
pub mod worker;

pub use model::{
    MAX_OUTBOX_DEDUP_KEY_LEN, MAX_OUTBOX_ERROR_LEN, MAX_OUTBOX_OWNER_LEN, MAX_OUTBOX_TOPIC_LEN,
    OutboxBatchSummary, OutboxDispatchOutcome, OutboxEnqueueOutcome, OutboxFailure,
    OutboxFailureAction, OutboxJob, OutboxJobSpec, OutboxRetryPolicy, OutboxStatus, OutboxTopic,
    OutboxValidationError, decide_outbox_failure, sanitize_outbox_error, validate_outbox_dedup_key,
    validate_outbox_job_id, validate_outbox_owner,
};

#[cfg(feature = "outbox")]
pub use worker::{
    DEFAULT_OUTBOX_JOB_TIMEOUT, DynOutboxStore, OutboxStore, OutboxWorker, OutboxWorkerConfig,
};
