#![forbid(unsafe_code)]
//! Zero-I/O, zero-Tokio, protocol-agnostic core primitives for `svrkit`:
//! - Audited cryptographic & encoding helpers ([`crypto`])
//! - Redacted, zeroizing secret wrappers ([`secret`])
//! - Strongly-typed epoch timestamps ([`time`]) and typed identifiers ([`id`])
//! - Pointer-sized semantic [`ApplicationError`], fail-closed [`ErrorExposure`], and [`SafeDiagnostic`] ([`error`])
//! - Dual-track pagination and bounded Base64URL JSON cursors ([`pagination`])
//! - Pure idempotency key/scope validation and replay evaluation ([`idempotency`])
//! - Fail-closed semantic retry classification ([`retry`])

pub mod crypto;
pub mod error;
pub mod future;
pub mod id;
pub mod idempotency;
pub mod money;
pub mod outbox;
pub mod pagination;
pub mod retry;
pub mod secret;
pub mod time;

pub use error::{
    ApplicationError, DEFAULT_SAFE_DIAGNOSTIC_FALLBACK, DataIntegrityError, DiagnosticFormatter,
    DiagnosticRedactor, ErrorDefinition, ErrorExposure, ErrorKind, InvalidParameter,
    SafeDiagnostic, ValidationErrors, format_safe_diagnostic,
};
pub use future::BoxFuture;
pub use id::{IdFormatError, MAX_ID_LEN, TypedId, is_valid_token};
pub use idempotency::{
    DigestBindingOutcome, GLOBAL_SCOPE_KIND, IdempotencyKey, IdempotencyKeyCharset,
    IdempotencyKeyError, IdempotencyOutcome, IdempotencyPolicy, IdempotencyScope,
    IdempotencyScopeError, IdempotentExecution, MAX_PRINTABLE_IDEMPOTENCY_KEY_LEN,
    MAX_SAFE_IDEMPOTENCY_KEY_LEN, MAX_SCOPE_KEY_LEN, MAX_SCOPE_KIND_LEN, StoredIdempotencyRecord,
    compute_payload_sha256, compute_payload_sha256_bytes, evaluate_digest_binding,
    evaluate_idempotency_replay,
};
pub use money::{
    BasisPoints, CurrencyCode, MAX_BASIS_POINTS, MinorAmount, Money, MoneyError,
    NonNegativeMinorAmount, RoundingMode, allocate_equal, allocate_weighted, amortize_unit,
    apply_bps, ceil_to_quantum,
};
pub use outbox::{
    MAX_OUTBOX_DEDUP_KEY_LEN, MAX_OUTBOX_ERROR_LEN, MAX_OUTBOX_OWNER_LEN, MAX_OUTBOX_TOPIC_LEN,
    OutboxBatchSummary, OutboxDispatchOutcome, OutboxEnqueueOutcome, OutboxFailureAction,
    OutboxJob, OutboxJobSpec, OutboxRetryPolicy, OutboxStatus, OutboxTopic, OutboxValidationError,
    decide_outbox_failure, sanitize_outbox_error, validate_outbox_dedup_key,
    validate_outbox_job_id, validate_outbox_owner,
};
pub use pagination::{
    CursorError, CursorPage, DEFAULT_MAX_CURSOR_BYTES, DEFAULT_MAX_PAGE_LIMIT, DEFAULT_PAGE_LIMIT,
    MAX_PAGE_LIMIT_CEILING, NumberedPage, PageLimit, PageLimitError, decode_bounded_json_cursor,
    decode_optional_bounded_json_cursor, encode_bounded_json_cursor, encode_json_cursor,
};
pub use retry::{
    ClassifyRetry, CommitPhase, RetryClass, UnknownOutcomeError,
    classify_application_error_in_phase, classify_error_chain, classify_error_chain_in_phase,
    classify_io_error, classify_io_error_in_phase, contains_corrupt_fact,
};
pub use secret::{Secret, SecretString, deserialize_optional_secret};
pub use time::{EpochMicros, EpochMs, EpochSecs};
