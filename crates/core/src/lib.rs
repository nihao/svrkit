#![forbid(unsafe_code)]
//! Zero-I/O, zero-Tokio core primitives for `svrkit`:
//! - Audited cryptographic & encoding helpers ([`crypto`])
//! - Strongly-typed epoch timestamps ([`time`]), typed identifiers ([`id`]), and pure origins ([`origin`])
//! - Pointer-sized fail-closed [`ApplicationError`], [`ProblemPolicy`] rendering, and safe diagnostics ([`error`])
//! - Dual-track pagination and bounded Base64URL JSON cursors ([`pagination`])
//! - Policy-driven idempotency evaluation ([`idempotency`]) and retry classification ([`retry`])

pub mod crypto;
pub mod error;
pub mod id;
pub mod idempotency;
pub mod origin;
pub mod pagination;
pub mod retry;
pub mod time;

pub use error::{
    ApplicationError, CorruptFact, DEFAULT_SAFE_DIAGNOSTIC_FALLBACK, DiagnosticFormatter,
    DiagnosticRedactor, ErrorChain, ErrorDefinition, ErrorKind, InvalidParameter, ProblemAlias,
    ProblemDocument, ProblemInvalidParam, ProblemLegacyMirror, ProblemPolicy, SafeDiagnostic,
    TraceIds, ValidationErrors, format_safe_diagnostic, render_problem,
    sanitize_server_problem_fields,
};
pub use id::{IdFormatError, MAX_ID_LEN, TypedId};
pub use idempotency::{
    GLOBAL_SCOPE_KIND, IdempotencyKey, IdempotencyKeyCharset, IdempotencyKeyError,
    IdempotencyMismatchPolicy, IdempotencyOutcome, IdempotencyPolicy, IdempotencyScope,
    IdempotencyScopeError, MAX_PRINTABLE_IDEMPOTENCY_KEY_LEN, MAX_SAFE_IDEMPOTENCY_KEY_LEN,
    MAX_SCOPE_KEY_LEN, MAX_SCOPE_KIND_LEN, StoredIdempotencyError, StoredIdempotencyRecord,
    compute_payload_sha256, compute_payload_sha256_bytes, evaluate_digest_binding,
    evaluate_idempotency_replay, evaluate_stored_idempotency,
};
pub use origin::{
    OriginTlsPolicy, OriginValidationError, PureOrigin, parse_allowed_origins,
    validate_allowed_origins,
};
pub use pagination::{
    CursorError, DEFAULT_MAX_CURSOR_BYTES, DEFAULT_MAX_PAGE_LIMIT, DEFAULT_PAGE_LIMIT, GridPage,
    MAX_PAGE_LIMIT_CEILING, Page, PageLimit, PageLimitError, decode_bounded_json_cursor,
    decode_optional_bounded_json_cursor, encode_bounded_json_cursor, encode_json_cursor,
};
pub use retry::{
    ClassifyRetry, CommitPhase, RetryClass, UnknownOutcomeError,
    classify_application_error_in_phase, classify_error_chain, classify_error_chain_in_phase,
    classify_http_status, classify_io_error, classify_io_error_in_phase, classify_sqlstate,
    classify_sqlstate_in_phase, contains_corrupt_fact, is_transient_http_status,
};
pub use time::{EpochMicros, EpochMs, EpochSecs};
