#![forbid(unsafe_code)]
//! Zero-I/O, zero-Tokio, protocol-agnostic core primitives for `svrkit`:
//! - Audited cryptographic & encoding helpers ([`crypto`])
//! - Redacted, zeroizing secret wrappers ([`secret`])
//! - Strongly-typed epoch timestamps ([`time`]) and typed identifiers ([`id`])
//! - Pointer-sized semantic [`ApplicationError`], fail-closed [`ErrorExposure`], and
//!   [`SafeDiagnostic`] ([`error`])
//! - Canonical boxed future alias ([`future::BoxFuture`])
//! - Dual-track pagination and bounded Base64URL JSON cursors ([`pagination`])
//! - Pure idempotency key/scope validation and replay evaluation ([`idempotency`])
//! - Fail-closed semantic retry classification ([`retry`])
//! - Exact minor-unit monetary arithmetic and allocation ([`money`])
//! - Transactional outbox domain model and backoff policy ([`outbox`])

#[cfg(feature = "aead")]
pub mod aead;
pub mod crypto;
pub mod error;
pub mod future;
pub mod id;
pub mod idempotency;
#[cfg(feature = "money")]
pub mod money;
#[cfg(feature = "outbox")]
pub mod outbox;
pub mod pagination;
pub mod retry;
pub mod secret;
pub mod time;

pub use error::{
    ApplicationError, DataIntegrityError, DiagnosticFormatter, DiagnosticRedactor, ErrorDefinition,
    ErrorExposure, ErrorKind, InvalidParameter, SafeDiagnostic, ValidationErrors,
    format_safe_diagnostic,
};
pub use future::BoxFuture;
pub use id::{IdFormatError, TypedId, is_valid_token};
pub use idempotency::{
    DEFAULT_RECEIPT_CODE, DigestBindingOutcome, IdempotencyKey, IdempotencyKeyCharset,
    IdempotencyKeyError, IdempotencyOutcome, IdempotencyPolicy, IdempotencyReceipt,
    IdempotencyScope, IdempotencyScopeError, IdempotentExecution, MAX_RECEIPT_CODE,
    MIN_RECEIPT_CODE, StoredIdempotencyRecord, compute_payload_sha256,
    compute_payload_sha256_bytes, evaluate_digest_binding, evaluate_idempotency_replay,
};
pub use pagination::{
    CursorError, CursorPage, NumberedPage, PageLimit, PageLimitError, decode_bounded_json_cursor,
    decode_optional_bounded_json_cursor, encode_bounded_json_cursor, encode_json_cursor,
};
pub use retry::{
    ClassifyRetry, CommitPhase, RetryClass, UnknownOutcomeError,
    classify_application_error_in_phase, classify_error_chain, classify_error_chain_in_phase,
    classify_io_error, classify_io_error_in_phase, contains_corrupt_fact,
};
pub use secret::{Secret, SecretString, deserialize_optional_secret};
pub use time::{Clock, EpochMicros, EpochMs, EpochSecs};
