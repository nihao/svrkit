#![forbid(unsafe_code)]
//! Zero-I/O, zero-Tokio, protocol-agnostic core primitives for `svrkit`:
//! - Audited cryptographic & encoding helpers ([`crypto`])
//! - Deterministic RFC 8785-style canonical JSON & SHA-256 hashing ([`canonical_json`])
//! - Pure SHA-256 schema migration checksum & history verification ([`migration`])
//! - Redacted, zeroizing secret wrappers ([`secret`])
//! - Strongly-typed epoch timestamps ([`time`]), 16-byte `Copy` UUIDv7 [`Id`] / [`SymbolId`] /
//!   [`IdGenerator`] ([`id`]), and [`PrincipalId`] / [`PrincipalKind`] ([`principal`])
//! - Pointer-sized semantic [`ApplicationError`], fail-closed [`ErrorExposure`], and
//!   [`SafeDiagnostic`] ([`error`])
//! - Canonical boxed future alias ([`future::BoxFuture`])
//! - Dual-track pagination and bounded Base64URL JSON cursors ([`pagination`])
//! - Pure idempotency key/scope validation and replay evaluation ([`idempotency`])
//! - Fail-closed semantic retry classification ([`retry`])
//! - Exact minor-unit monetary arithmetic and allocation ([`money`])

#[cfg(feature = "aead")]
pub mod aead;
pub mod canonical_json;
pub mod crypto;
pub mod error;
pub mod future;
pub mod id;
pub mod idempotency;
pub mod migration;
#[cfg(feature = "money")]
pub mod money;
pub mod pagination;
pub mod principal;
pub mod retry;
pub mod secret;
pub mod time;

pub use canonical_json::{
    CanonicalJson, canonical_json_sha256, canonicalize_value, to_canonical_json,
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
    DEFAULT_RECEIPT_CODE, DigestBindingOutcome, IdempotencyKey, IdempotencyKeyCharset,
    IdempotencyKeyError, IdempotencyOutcome, IdempotencyPolicy, IdempotencyReceipt,
    IdempotencyScope, IdempotencyScopeError, IdempotentExecution, MAX_RECEIPT_CODE,
    MIN_RECEIPT_CODE, StoredIdempotencyRecord, compute_payload_sha256,
    compute_payload_sha256_bytes, evaluate_digest_binding, evaluate_idempotency_replay,
};
pub use migration::{
    AppliedMigrationRecord, MigrationRecord, MigrationVerificationError, migration_checksum_sha256,
    verify_applied_migrations,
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
