#![forbid(unsafe_code)]
//! Zero-Tokio pure core primitives, config loading/validation, and optional async runtime/telemetry
//! for `svrkit`:
//! - Audited cryptographic & encoding helpers ([`crypto`])
//! - Deterministic RFC 8785-style canonical JSON & SHA-256 hashing ([`canonical_json`])
//! - Pure SHA-256 schema migration checksum, namespaced descriptors, and history verification ([`migration`])
//! - Redacted, zeroizing secret wrappers ([`secret`])
//! - Strongly-typed epoch timestamps ([`time`]), 16-byte `Copy` UUIDv7 [`Id`] / [`SymbolId`] /
//!   [`IdGenerator`] ([`id`]), and [`PrincipalId`] / [`PrincipalKind`] ([`principal`])
//! - Pointer-sized semantic [`ApplicationError`], fail-closed [`ErrorExposure`], and
//!   [`SafeDiagnostic`] ([`error`])
//! - Canonical boxed future alias ([`future::BoxFuture`])
//! - Dual-track pagination and bounded Base64URL JSON cursors ([`pagination`])
//! - Pure idempotency key/scope/digest validation, retry state machine, and replay evaluation ([`idempotency`])
//! - Fail-closed semantic retry classification ([`retry`])
//! - Config-first validation, zero-mutation `.env` policy, and optional TOML loading ([`config`])
//! - Synchronous clock/cancellation/readiness state and optional `rt`/`telemetry` ([`runtime`])

pub mod canonical_json;
pub mod config;
pub mod crypto;
pub mod error;
pub mod future;
pub mod id;
pub mod idempotency;
pub mod migration;
pub mod pagination;
pub mod principal;
pub mod retry;
pub mod runtime;
pub mod secret;
pub mod time;

pub use canonical_json::{
    CanonicalJson, canonical_json_sha256, canonical_json_sha256_bytes, canonical_serialize_sha256,
    canonical_serialize_sha256_bytes, canonicalize_value, to_canonical_json,
    to_canonical_json_pretty,
};
pub use error::{
    ApplicationError, DataIntegrityError, DiagnosticFormatter, DiagnosticRedactor, ErrorDefinition,
    ErrorExposure, ErrorKind, InvalidParameter, SafeDiagnostic, ValidationErrors,
    format_safe_diagnostic,
};
pub use future::BoxFuture;
pub use id::{
    DeterministicIdGenerator, Id, IdFormatError, IdGenerator, MAX_ID_LEN, SymbolId,
    is_rfc9110_tchar, is_valid_token, is_valid_visible_token,
};
pub use idempotency::{
    DEFAULT_IDEMPOTENCY_TTL, DEFAULT_IDEMPOTENT_TX_MAX_ATTEMPTS, DEFAULT_RECEIPT_CODE,
    DigestBindingOutcome, IdempotencyKey, IdempotencyKeyCharset, IdempotencyKeyError,
    IdempotencyOutcome, IdempotencyPolicy, IdempotencyPrincipal, IdempotencyReceipt,
    IdempotencyScope, IdempotencyScopeError, IdempotentAttemptDecision,
    IdempotentAttemptTransition, IdempotentExecution, IdempotentTxConfig,
    MAX_IDEMPOTENT_TX_ATTEMPTS, MAX_RECEIPT_CODE, MIN_RECEIPT_CODE, RequestDigest,
    StoredIdempotencyRecord, compute_legacy_payload_sha256, compute_legacy_payload_sha256_bytes,
    compute_payload_sha256, compute_payload_sha256_bytes, compute_receipt_expires_at,
    evaluate_digest_binding, evaluate_digest_binding_with_legacy, evaluate_idempotency_replay,
    evaluate_idempotency_replay_with_legacy,
};
pub use migration::{
    AppliedMigrationRecord, AppliedNamespacedMigration, DEFAULT_MIGRATION_NAMESPACE,
    MigrationRecord, MigrationReport, MigrationVerificationError, NamespacedMigration,
    migration_checksum_sha256, verify_applied_migrations, verify_namespaced_migrations,
};
pub use pagination::{
    CursorError, CursorPage, NumberedPage, PageLimit, PageLimitError, decode_bounded_json_cursor,
    decode_optional_bounded_json_cursor, encode_bounded_json_cursor, encode_json_cursor,
};
pub use principal::{MAX_PRINCIPAL_ID_LEN, PrincipalId, PrincipalIdError, PrincipalKind};
pub use retry::{
    ClassifyRetry, CommitPhase, RetryClass, SafeDiagnosticError, UnknownOutcomeError,
    classify_application_error_in_phase, classify_error_chain, classify_error_chain_in_phase,
    classify_io_error, classify_io_error_in_phase, contains_corrupt_fact,
};
pub use secret::{Secret, SecretString, deserialize_optional_secret};
pub use time::{Clock, EpochMicros, EpochMs, EpochSecs};
