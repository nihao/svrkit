//! Protocol-agnostic error taxonomy, pointer-sized [`ApplicationError`], read-only
//! [`ErrorExposure`] classification, structured [`ValidationErrors`], [`DataIntegrityError`],
//! and fail-closed [`SafeDiagnostic`] formatting.

use std::borrow::Cow;
use std::error::Error;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::id::IdFormatError;
use crate::retry::{CommitPhase, RetryClass, SafeDiagnosticError};

type BoxError = Box<dyn Error + Send + Sync + 'static>;

/// Default static fallback emitted by [`SafeDiagnostic`] when no [`DiagnosticRedactor`] matches.
pub const DEFAULT_SAFE_DIAGNOSTIC_FALLBACK: &str = "redacted_diagnostic";

/// Protocol-agnostic semantic error categories with default machine codes and human titles.
///
/// Transport crates (such as `svrkit-http` or `svrkit-mcp-gateway`) map each [`ErrorKind`] to
/// protocol-specific status or error codes while honoring [`ErrorKind::is_internal`] and
/// [`ApplicationError::exposure`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ErrorKind {
    BadRequest,
    Unauthenticated,
    Forbidden,
    NotFound,
    UnsupportedOperation,
    Timeout,
    Conflict,
    PreconditionFailed,
    PayloadTooLarge,
    UnsupportedMediaType,
    Validation,
    PreconditionRequired,
    RateLimited,
    Internal,
    BadGateway,
    Unavailable,
    GatewayTimeout,
}

impl ErrorKind {
    /// Returns `true` when this error kind represents an internal, server, or upstream
    /// infrastructure fault that must fail closed at external protocol boundaries.
    #[must_use]
    pub const fn is_internal(self) -> bool {
        matches!(
            self,
            Self::Internal | Self::BadGateway | Self::Unavailable | Self::GatewayTimeout
        )
    }

    /// Returns the default machine-readable uppercase error code for this error kind.
    #[must_use]
    pub const fn default_code(self) -> &'static str {
        match self {
            Self::BadRequest => "BAD_REQUEST",
            Self::Unauthenticated => "UNAUTHENTICATED",
            Self::Forbidden => "FORBIDDEN",
            Self::NotFound => "NOT_FOUND",
            Self::UnsupportedOperation => "UNSUPPORTED_OPERATION",
            Self::Timeout => "TIMEOUT",
            Self::Conflict => "CONFLICT",
            Self::PreconditionFailed => "PRECONDITION_FAILED",
            Self::PayloadTooLarge => "PAYLOAD_TOO_LARGE",
            Self::UnsupportedMediaType => "UNSUPPORTED_MEDIA_TYPE",
            Self::Validation => "VALIDATION_ERROR",
            Self::PreconditionRequired => "PRECONDITION_REQUIRED",
            Self::RateLimited => "RATE_LIMITED",
            Self::Internal => "INTERNAL_ERROR",
            Self::BadGateway => "BAD_GATEWAY",
            Self::Unavailable => "SERVICE_UNAVAILABLE",
            Self::GatewayTimeout => "GATEWAY_TIMEOUT",
        }
    }

    /// Returns the default human-readable title for this error kind.
    #[must_use]
    pub const fn default_title(self) -> &'static str {
        match self {
            Self::BadRequest => "Bad Request",
            Self::Unauthenticated => "Unauthorized",
            Self::Forbidden => "Forbidden",
            Self::NotFound => "Not Found",
            Self::UnsupportedOperation => "Operation Not Allowed",
            Self::Timeout => "Request Timeout",
            Self::Conflict => "Conflict",
            Self::PreconditionFailed => "Precondition Failed",
            Self::PayloadTooLarge => "Payload Too Large",
            Self::UnsupportedMediaType => "Unsupported Media Type",
            Self::Validation => "Unprocessable Entity",
            Self::PreconditionRequired => "Precondition Required",
            Self::RateLimited => "Too Many Requests",
            Self::Internal => "Internal Server Error",
            Self::BadGateway => "Bad Gateway",
            Self::Unavailable => "Service Unavailable",
            Self::GatewayTimeout => "Gateway Timeout",
        }
    }
}

/// Read-only public exposure classification for protocol renderers.
///
/// Protocol adapters (RFC 9457 Problem Details, MCP JSON-RPC, etc.) inspect
/// [`ApplicationError::exposure`] to enforce fail-closed redaction without exposing mutable
/// internal error state across crate boundaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorExposure {
    /// Non-internal semantic error whose `code`, `title`, `detail`, `hint`, and
    /// `invalid_parameters` are safe to project (never `.source()`).
    Public,
    /// Internal/server fault that must be fail-closed redacted.
    RedactedInternal,
    /// Persisted [`DataIntegrityError`] anywhere in the error or `.source()` chain. Always fails
    /// closed with static `DATA_INTEGRITY_VIOLATION` semantics and can never be downgraded to
    /// [`Self::Public`].
    CorruptFact,
    /// Trusted static readiness fault created via [`ApplicationError::service_not_ready`] or
    /// [`ErrorDefinition::SERVICE_NOT_READY`]. Permits exposing only `SERVICE_NOT_READY` and its
    /// static `title`, while stripping `detail`, `hint`, `invalid_parameters`, and `.source()`.
    ServiceNotReady,
}

/// Function pointer that inspects a cause in an error chain and optionally returns a
/// redacted replacement string.
pub type DiagnosticFormatter = fn(&(dyn Error + 'static)) -> Option<String>;

/// Pluggable diagnostic redactor invoked while formatting a [`SafeDiagnostic`].
#[derive(Clone, Copy)]
pub struct DiagnosticRedactor(pub DiagnosticFormatter);

impl DiagnosticRedactor {
    /// Constructs a new [`DiagnosticRedactor`] from a formatter function pointer.
    #[must_use]
    pub const fn new(formatter: DiagnosticFormatter) -> Self {
        Self(formatter)
    }

    /// Runs the redactor on `cause`.
    #[must_use]
    pub fn redact(self, cause: &(dyn Error + 'static)) -> Option<String> {
        (self.0)(cause)
    }
}

impl fmt::Debug for DiagnosticRedactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DiagnosticRedactor(<fn>)")
    }
}

/// Fail-closed diagnostic formatter for production logs.
///
/// Walks the error's `.source()` chain invoking an optional [`DiagnosticRedactor`]. If any cause
/// matches and produces a non-blank string, emits that redacted string. Otherwise emits a safe
/// structural fallback instead of printing raw error messages that could contain secrets, SQL
/// statements, or PII.
pub struct SafeDiagnostic<'a> {
    error: &'a (dyn Error + 'static),
    redactor: Option<DiagnosticRedactor>,
    fallback: Option<&'static str>,
}

impl<'a> SafeDiagnostic<'a> {
    /// Creates a fail-closed diagnostic formatter for `error`.
    #[must_use]
    pub const fn new(
        error: &'a (dyn Error + 'static),
        redactor: Option<DiagnosticRedactor>,
    ) -> Self {
        Self {
            error,
            redactor,
            fallback: None,
        }
    }

    /// Overrides the static fallback label emitted when no redactor matches.
    #[must_use]
    pub const fn with_fallback(mut self, fallback: &'static str) -> Self {
        self.fallback = Some(fallback);
        self
    }
}

impl fmt::Display for SafeDiagnostic<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(redactor) = self.redactor
            && let Some(redacted) = redact_error_chain(self.error, redactor)
            && !redacted.trim().is_empty()
        {
            return f.write_str(&redacted);
        }

        if let Some(fallback) = self.fallback {
            return f.write_str(fallback);
        }

        if let Some(fact) = find_corrupt_fact_in_chain(self.error) {
            return write!(
                f,
                "data_integrity_violation({}.{})",
                fact.entity, fact.field
            );
        }

        if let Some(app_err) = self.error.downcast_ref::<ApplicationError>() {
            return write!(f, "redacted_application_error(kind={:?})", app_err.kind());
        }

        f.write_str(DEFAULT_SAFE_DIAGNOSTIC_FALLBACK)
    }
}

fn redact_error_chain(
    error: &(dyn Error + 'static),
    redactor: DiagnosticRedactor,
) -> Option<String> {
    let mut cur = Some(error);
    while let Some(cause) = cur {
        if let Some(redacted) = redactor.redact(cause) {
            return Some(redacted);
        }
        if let Some(io_err) = cause.downcast_ref::<std::io::Error>()
            && let Some(inner) = io_err.get_ref()
            && let Some(redacted) = redact_error_chain(inner, redactor)
        {
            return Some(redacted);
        }
        cur = cause.source();
    }
    None
}

/// Formats `error` using [`SafeDiagnostic`] so unmatched redactors always fall back safely.
#[must_use]
pub fn format_safe_diagnostic(
    error: &(dyn Error + 'static),
    redactor: Option<DiagnosticRedactor>,
) -> String {
    SafeDiagnostic::new(error, redactor).to_string()
}

/// Persisted data invariant violation (corrupt JSON, invalid enum, broken checksum, unexpected row
/// count). Always short-circuits retry classifiers to [`crate::retry::RetryClass::Permanent`] and
/// exposes [`ErrorExposure::CorruptFact`] when wrapped in [`ApplicationError`].
#[derive(Debug, thiserror::Error)]
#[error("corrupt persisted {entity}.{field}: {reason}")]
pub struct DataIntegrityError {
    pub entity: &'static str,
    pub field: &'static str,
    pub reason: Cow<'static, str>,
    #[source]
    pub source: Option<BoxError>,
}

impl DataIntegrityError {
    /// Creates a [`DataIntegrityError`] without an underlying cause.
    #[must_use]
    pub fn new(
        entity: &'static str,
        field: &'static str,
        reason: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self {
            entity,
            field,
            reason: reason.into(),
            source: None,
        }
    }

    /// Creates a [`DataIntegrityError`] attaching an underlying `Send + Sync` error source.
    #[must_use]
    pub fn with_source(
        entity: &'static str,
        field: &'static str,
        reason: impl Into<Cow<'static, str>>,
        source: impl Error + Send + Sync + 'static,
    ) -> Self {
        Self {
            entity,
            field,
            reason: reason.into(),
            source: Some(Box::new(source)),
        }
    }

    /// Creates a [`DataIntegrityError`] representing a failed decode of a persisted column/field.
    #[must_use]
    pub fn decode(
        entity: &'static str,
        field: &'static str,
        source: impl Error + Send + Sync + 'static,
    ) -> Self {
        Self::with_source(entity, field, "decode failed", source)
    }

    /// Creates a [`DataIntegrityError`] representing an unexpected affected/returned row count.
    #[must_use]
    pub fn row_count(entity: &'static str, expected: u64, actual: u64) -> Self {
        Self::new(
            entity,
            "row_count",
            format!("expected {expected} rows, got {actual}"),
        )
    }
}

pub(crate) fn find_corrupt_fact_in_chain<'a>(
    error: &'a (dyn Error + 'static),
) -> Option<&'a DataIntegrityError> {
    let mut cur = Some(error);
    while let Some(cause) = cur {
        if let Some(fact) = cause.downcast_ref::<DataIntegrityError>() {
            return Some(fact);
        }
        if let Some(io_err) = cause.downcast_ref::<std::io::Error>()
            && let Some(inner) = io_err.get_ref()
            && let Some(fact) = find_corrupt_fact_in_chain(inner)
        {
            return Some(fact);
        }
        cur = cause.source();
    }
    None
}

/// Reusable static catalog entry describing a standard application error.
///
/// Fields are private so trusted internal definitions such as
/// [`ErrorDefinition::SERVICE_NOT_READY`] cannot be forged by external callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ErrorDefinition {
    kind: ErrorKind,
    code: &'static str,
    title: &'static str,
    trusted_service_not_ready: bool,
}

impl ErrorDefinition {
    /// Trusted static readiness error definition permitted to expose its static title while
    /// bypassing generic internal error redaction.
    pub const SERVICE_NOT_READY: Self = Self::new_trusted_service_not_ready("Service not ready");

    const fn new_trusted_service_not_ready(title: &'static str) -> Self {
        Self {
            kind: ErrorKind::Unavailable,
            code: "SERVICE_NOT_READY",
            title,
            trusted_service_not_ready: true,
        }
    }

    /// Constructs a static [`ErrorDefinition`] for public catalog entries.
    #[must_use]
    pub const fn new(kind: ErrorKind, code: &'static str, title: &'static str) -> Self {
        Self {
            kind,
            code,
            title,
            trusted_service_not_ready: false,
        }
    }

    #[must_use]
    pub const fn kind(self) -> ErrorKind {
        self.kind
    }

    #[must_use]
    pub const fn code(self) -> &'static str {
        self.code
    }

    #[must_use]
    pub const fn title(self) -> &'static str {
        self.title
    }

    #[must_use]
    pub const fn is_internal(self) -> bool {
        self.kind.is_internal()
    }
}

/// Field-level validation diagnostic attached to [`ApplicationError`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct InvalidParameter {
    pub name: Cow<'static, str>,
    pub reason: Cow<'static, str>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_values: Vec<String>,
}

impl InvalidParameter {
    /// Creates an [`InvalidParameter`] entry with empty `allowed_values`.
    #[must_use]
    pub fn new(name: impl Into<Cow<'static, str>>, reason: impl Into<Cow<'static, str>>) -> Self {
        Self {
            name: name.into(),
            reason: reason.into(),
            allowed_values: Vec::new(),
        }
    }

    /// Attaches the list of valid values permitted for this field.
    #[must_use]
    pub fn with_allowed_values(
        mut self,
        values: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.allowed_values = values.into_iter().map(Into::into).collect();
        self
    }
}

/// Multi-field validation error accumulator converting cleanly into a [`ErrorKind::Validation`]
/// [`ApplicationError`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ValidationErrors {
    params: Vec<InvalidParameter>,
}

impl ValidationErrors {
    #[must_use]
    pub const fn new() -> Self {
        Self { params: Vec::new() }
    }

    pub fn push(
        &mut self,
        name: impl Into<Cow<'static, str>>,
        reason: impl Into<Cow<'static, str>>,
    ) {
        self.params.push(InvalidParameter::new(name, reason));
    }

    pub fn push_with_allowed(
        &mut self,
        name: impl Into<Cow<'static, str>>,
        reason: impl Into<Cow<'static, str>>,
        allowed: impl IntoIterator<Item = impl Into<String>>,
    ) {
        self.params
            .push(InvalidParameter::new(name, reason).with_allowed_values(allowed));
    }

    pub fn push_param(&mut self, param: InvalidParameter) {
        self.params.push(param);
    }

    /// Appends all errors from `other`, prefixing each field name with `prefix`.
    pub fn extend_prefixed(&mut self, prefix: &str, other: Self) {
        for param in other.params {
            let name = if prefix.is_empty() {
                param.name
            } else {
                Cow::Owned(format!("{prefix}.{}", param.name))
            };
            self.params.push(InvalidParameter {
                name,
                reason: param.reason,
                allowed_values: param.allowed_values,
            });
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.params.is_empty()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.params.len()
    }

    #[must_use]
    pub fn params(&self) -> &[InvalidParameter] {
        &self.params
    }

    #[must_use]
    pub fn into_params(self) -> Vec<InvalidParameter> {
        self.params
    }

    /// Returns `Ok(())` when empty, or `Err(self)` when one or more validation errors were collected.
    pub fn finish(self) -> Result<(), Self> {
        if self.params.is_empty() {
            Ok(())
        } else {
            Err(self)
        }
    }

    /// Converts collected parameters into a [`ErrorKind::Validation`] [`ApplicationError`] with
    /// custom `code` and `title`.
    #[must_use]
    pub fn into_application_error(
        self,
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> ApplicationError {
        ApplicationError::validation(code, title).with_invalid_parameters(self.params)
    }
}

impl fmt::Display for ValidationErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "validation failed with {} invalid parameter(s)",
            self.params.len()
        )
    }
}

impl Error for ValidationErrors {}

impl From<ValidationErrors> for ApplicationError {
    fn from(errors: ValidationErrors) -> Self {
        errors.into_application_error("VALIDATION_ERROR", "Request validation failed")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InternalExposure {
    /// Default fail-closed posture for internal errors.
    Redacted,
    /// Trusted static `corrupt_fact` exposure (never leaks entity/field/reason/source).
    DataIntegrityError,
    /// Trusted static `SERVICE_NOT_READY` exposure (static title only; strips detail/hint/source).
    ServiceNotReady,
}

#[derive(Debug)]
struct ApplicationErrorInner {
    definition: ErrorDefinition,
    code: Cow<'static, str>,
    title: Cow<'static, str>,
    detail: Option<Cow<'static, str>>,
    hint: Option<Cow<'static, str>>,
    invalid_parameters: Vec<InvalidParameter>,
    source: Option<BoxError>,
    exposure: InternalExposure,
    retry_snapshot: Option<[RetryClass; 2]>,
}

/// Pointer-sized protocol-agnostic application error carrying semantic [`ErrorKind`], machine
/// code, title, optional detail/hint, invalid parameters, `Send + Sync` source chain, and
/// tamper-resistant [`ErrorExposure`] classification.
///
/// Always `size_of::<usize>()` bytes so `Result<T, ApplicationError>` keeps the happy path compact.
#[derive(Debug)]
pub struct ApplicationError {
    inner: Box<ApplicationErrorInner>,
}

// SK-AR-06 compile-time pointer-size invariant.
const _: () = {
    assert!(core::mem::size_of::<ApplicationError>() == core::mem::size_of::<usize>());
    assert!(core::mem::size_of::<Result<(), ApplicationError>>() == core::mem::size_of::<usize>());
};

impl ApplicationError {
    /// Creates an [`ApplicationError`] with explicit kind, machine code, and human title.
    ///
    /// Internal errors (`kind.is_internal()`) default to [`ErrorExposure::RedactedInternal`].
    #[must_use]
    pub fn new(
        kind: ErrorKind,
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        let def = ErrorDefinition::new(kind, kind.default_code(), kind.default_title());
        Self {
            inner: Box::new(ApplicationErrorInner {
                definition: def,
                code: code.into(),
                title: title.into(),
                detail: None,
                hint: None,
                invalid_parameters: Vec::new(),
                source: None,
                exposure: InternalExposure::Redacted,
                retry_snapshot: None,
            }),
        }
    }

    /// Creates an [`ApplicationError`] from a static [`ErrorDefinition`].
    ///
    /// Only the canonical [`ErrorDefinition::SERVICE_NOT_READY`] receives
    /// [`ErrorExposure::ServiceNotReady`]; caller-constructed definitions with arbitrary titles
    /// remain fail-closed [`ErrorExposure::RedactedInternal`].
    #[must_use]
    pub fn from_definition(def: ErrorDefinition) -> Self {
        let exposure = if def.trusted_service_not_ready {
            InternalExposure::ServiceNotReady
        } else {
            InternalExposure::Redacted
        };
        Self {
            inner: Box::new(ApplicationErrorInner {
                definition: def,
                code: Cow::Borrowed(def.code),
                title: Cow::Borrowed(def.title),
                detail: None,
                hint: None,
                invalid_parameters: Vec::new(),
                source: None,
                exposure,
                retry_snapshot: None,
            }),
        }
    }

    #[must_use]
    pub fn bad_request(
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::new(ErrorKind::BadRequest, code, title)
    }

    #[must_use]
    pub fn unauthenticated(
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::new(ErrorKind::Unauthenticated, code, title)
    }

    #[must_use]
    pub fn forbidden(
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::new(ErrorKind::Forbidden, code, title)
    }

    #[must_use]
    pub fn not_found(
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::new(ErrorKind::NotFound, code, title)
    }

    #[must_use]
    pub fn unsupported_operation(
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::new(ErrorKind::UnsupportedOperation, code, title)
    }

    #[must_use]
    pub fn timeout(
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::new(ErrorKind::Timeout, code, title)
    }

    #[must_use]
    pub fn conflict(
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::new(ErrorKind::Conflict, code, title)
    }

    #[must_use]
    pub fn precondition_failed(
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::new(ErrorKind::PreconditionFailed, code, title)
    }

    #[must_use]
    pub fn payload_too_large(
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::new(ErrorKind::PayloadTooLarge, code, title)
    }

    #[must_use]
    pub fn unsupported_media_type(
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::new(ErrorKind::UnsupportedMediaType, code, title)
    }

    /// Semantic domain validation rejection.
    #[must_use]
    pub fn validation(
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::new(ErrorKind::Validation, code, title)
    }

    #[must_use]
    pub fn precondition_required(
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::new(ErrorKind::PreconditionRequired, code, title)
    }

    #[must_use]
    pub fn rate_limited(
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::new(ErrorKind::RateLimited, code, title)
    }

    #[must_use]
    pub fn internal(
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::new(ErrorKind::Internal, code, title)
    }

    /// Creates a redacted [`ErrorKind::Internal`] error attaching an underlying `Send + Sync` source.
    #[must_use]
    pub fn internal_with_source(source: impl Error + Send + Sync + 'static) -> Self {
        Self::new(
            ErrorKind::Internal,
            "INTERNAL_ERROR",
            "Internal Server Error",
        )
        .with_source(source)
    }

    /// Creates a redacted [`ErrorKind::Internal`] error attaching a [`SafeDiagnosticError`]
    /// source and snapshotting its phase-aware [`RetryClass`] for both [`CommitPhase`]s so retry
    /// classifiers preserve transient and unknown-outcome semantics across type erasure.
    #[must_use]
    pub fn internal_with_diagnostic(source: impl SafeDiagnosticError) -> Self {
        let snapshot = [
            source.retry_class(CommitPhase::BeforeCommit),
            source.retry_class(CommitPhase::DuringCommit),
        ];
        let mut err = Self::internal_with_source(source);
        err.inner.retry_snapshot = Some(snapshot);
        err
    }

    #[must_use]
    pub fn bad_gateway(
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::new(ErrorKind::BadGateway, code, title)
    }

    /// Creates a fail-closed [`ErrorKind::Unavailable`] error (redacted by default).
    #[must_use]
    pub fn unavailable(
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::new(ErrorKind::Unavailable, code, title)
    }

    /// Creates a trusted static `SERVICE_NOT_READY` readiness error whose static `title`
    /// is safe to expose publicly while still stripping any `detail`, `hint`, or `source`.
    #[must_use]
    pub fn service_not_ready(title: &'static str) -> Self {
        let def = ErrorDefinition::new_trusted_service_not_ready(title);
        let exposure = if !title.trim().is_empty() {
            InternalExposure::ServiceNotReady
        } else {
            InternalExposure::Redacted
        };
        Self {
            inner: Box::new(ApplicationErrorInner {
                definition: def,
                code: Cow::Borrowed(def.code),
                title: Cow::Borrowed(def.title),
                detail: None,
                hint: None,
                invalid_parameters: Vec::new(),
                source: None,
                exposure,
                retry_snapshot: None,
            }),
        }
    }

    #[must_use]
    pub fn gateway_timeout(
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::new(ErrorKind::GatewayTimeout, code, title)
    }

    /// Wraps a [`DataIntegrityError`] with [`ErrorExposure::CorruptFact`], preserving the fact
    /// in `.source()`.
    #[must_use]
    pub fn corrupt_fact(fact: DataIntegrityError) -> Self {
        let def = ErrorDefinition::new(
            ErrorKind::Internal,
            "DATA_INTEGRITY_VIOLATION",
            "Data integrity error",
        );
        Self {
            inner: Box::new(ApplicationErrorInner {
                definition: def,
                code: Cow::Borrowed(def.code),
                title: Cow::Borrowed(def.title),
                detail: None,
                hint: None,
                invalid_parameters: Vec::new(),
                source: Some(Box::new(fact)),
                exposure: InternalExposure::DataIntegrityError,
                retry_snapshot: None,
            }),
        }
    }

    /// Replaces the error title. Resets trusted static `SERVICE_NOT_READY` exposure to fail-closed
    /// redaction so dynamic strings cannot bypass internal error sanitization.
    #[must_use]
    pub fn with_title(mut self, title: impl Into<Cow<'static, str>>) -> Self {
        self.inner.title = title.into();
        if self.inner.exposure == InternalExposure::ServiceNotReady {
            self.inner.exposure = InternalExposure::Redacted;
        }
        self
    }

    #[must_use]
    pub fn with_detail(mut self, detail: impl Into<Cow<'static, str>>) -> Self {
        self.inner.detail = Some(detail.into());
        self
    }

    #[must_use]
    pub fn with_hint(mut self, hint: impl Into<Cow<'static, str>>) -> Self {
        self.inner.hint = Some(hint.into());
        self
    }

    /// Attaches an underlying `Send + Sync` error source for internal diagnostics and retry checks.
    #[must_use]
    pub fn with_source(mut self, source: impl Error + Send + Sync + 'static) -> Self {
        self.inner.source = Some(Box::new(source));
        self.inner.retry_snapshot = None;
        self
    }

    #[must_use]
    pub fn with_invalid_parameter(mut self, param: InvalidParameter) -> Self {
        self.inner.invalid_parameters.push(param);
        self
    }

    #[must_use]
    pub fn with_invalid_parameters(
        mut self,
        params: impl IntoIterator<Item = InvalidParameter>,
    ) -> Self {
        self.inner.invalid_parameters.extend(params);
        self
    }

    #[must_use]
    pub fn definition(&self) -> ErrorDefinition {
        self.inner.definition
    }

    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        self.inner.definition.kind
    }

    /// Returns `true` when this error is an internal fault or carries a [`DataIntegrityError`]
    /// anywhere in its `.source()` chain.
    #[must_use]
    pub fn is_internal(&self) -> bool {
        self.is_corrupt_fact() || self.inner.definition.kind.is_internal()
    }

    /// Returns `true` when this error was constructed as a corrupt fact or carries a
    /// [`DataIntegrityError`] anywhere in its `.source()` chain.
    #[must_use]
    pub fn is_corrupt_fact(&self) -> bool {
        self.inner.exposure == InternalExposure::DataIntegrityError
            || find_corrupt_fact_in_chain(self).is_some()
    }

    /// Returns the read-only fail-closed [`ErrorExposure`] classification for protocol renderers.
    #[must_use]
    pub fn exposure(&self) -> ErrorExposure {
        if self.is_corrupt_fact() {
            return ErrorExposure::CorruptFact;
        }
        if self.inner.definition.kind.is_internal() {
            return match self.inner.exposure {
                InternalExposure::ServiceNotReady => ErrorExposure::ServiceNotReady,
                InternalExposure::Redacted | InternalExposure::DataIntegrityError => {
                    ErrorExposure::RedactedInternal
                }
            };
        }
        ErrorExposure::Public
    }

    #[must_use]
    pub fn code(&self) -> &str {
        self.inner.code.as_ref()
    }

    #[must_use]
    pub fn title(&self) -> &str {
        self.inner.title.as_ref()
    }

    #[must_use]
    pub fn detail(&self) -> Option<&str> {
        self.inner.detail.as_deref()
    }

    #[must_use]
    pub fn hint(&self) -> Option<&str> {
        self.inner.hint.as_deref()
    }

    #[must_use]
    pub fn invalid_parameters(&self) -> &[InvalidParameter] {
        &self.inner.invalid_parameters
    }

    #[must_use]
    pub fn diagnostic_source(&self) -> Option<&(dyn Error + Send + Sync + 'static)> {
        self.inner.source.as_deref()
    }

    pub(crate) fn retry_snapshot(&self, phase: CommitPhase) -> Option<RetryClass> {
        let [before, during] = self.inner.retry_snapshot?;
        Some(match phase {
            CommitPhase::BeforeCommit => before,
            CommitPhase::DuringCommit => during,
        })
    }
}

impl From<DataIntegrityError> for ApplicationError {
    fn from(fact: DataIntegrityError) -> Self {
        Self::corrupt_fact(fact)
    }
}

impl From<IdFormatError> for ApplicationError {
    fn from(err: IdFormatError) -> Self {
        Self::bad_request("INVALID_ID", "Invalid identifier format").with_detail(err.to_string())
    }
}

impl fmt::Display for ApplicationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.exposure() {
            ErrorExposure::Public => match self.detail() {
                Some(detail) => write!(f, "[{}] {}: {}", self.code(), self.title(), detail),
                None => write!(f, "[{}] {}", self.code(), self.title()),
            },
            ErrorExposure::ServiceNotReady => {
                write!(f, "[{}] {}", self.code(), self.title())
            }
            ErrorExposure::CorruptFact => {
                f.write_str("[DATA_INTEGRITY_VIOLATION] Data integrity error")
            }
            ErrorExposure::RedactedInternal => {
                let kind = self.kind();
                write!(f, "[{}] {}", kind.default_code(), kind.default_title())
            }
        }
    }
}

impl Error for ApplicationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.inner.source.as_deref().map(|e| e as _)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, thiserror::Error)]
    #[error("db password=secret-pass")]
    struct SensitiveCause;

    #[derive(Debug, thiserror::Error)]
    #[error("outer operation failed")]
    struct OuterError {
        #[source]
        source: SensitiveCause,
    }

    #[derive(Debug, thiserror::Error)]
    #[error("unmatched internal token=xyz999")]
    struct UnmatchedSecretError;

    fn redact_sensitive(cause: &(dyn Error + 'static)) -> Option<String> {
        cause
            .downcast_ref::<SensitiveCause>()
            .map(|_| "REDACTED_DATABASE_ERROR".to_owned())
    }

    fn assert_send_sync<T: Send + Sync + 'static>() {}

    #[test]
    fn application_error_size_and_send_sync_invariants() {
        assert_eq!(
            core::mem::size_of::<ApplicationError>(),
            core::mem::size_of::<usize>()
        );
        assert_eq!(
            core::mem::size_of::<Result<(), ApplicationError>>(),
            core::mem::size_of::<usize>()
        );
        assert_send_sync::<ApplicationError>();
        assert_send_sync::<DataIntegrityError>();
    }

    #[test]
    fn safe_diagnostic_falls_back_safely_when_redactor_missing_or_unmatched() {
        let redactor = DiagnosticRedactor::new(redact_sensitive);
        assert_eq!(format!("{redactor:?}"), "DiagnosticRedactor(<fn>)");

        let matched = OuterError {
            source: SensitiveCause,
        };
        assert_eq!(
            format_safe_diagnostic(&matched, Some(redactor)),
            "REDACTED_DATABASE_ERROR"
        );

        // Unmatched redactor or None must NEVER leak raw secret text.
        let unmatched = UnmatchedSecretError;
        let out_unmatched = format_safe_diagnostic(&unmatched, Some(redactor));
        assert_eq!(out_unmatched, DEFAULT_SAFE_DIAGNOSTIC_FALLBACK);
        assert!(!out_unmatched.contains("xyz999"));

        let out_none = format_safe_diagnostic(&matched, None);
        assert_eq!(out_none, DEFAULT_SAFE_DIAGNOSTIC_FALLBACK);
        assert!(!out_none.contains("secret-pass"));

        // DataIntegrityError emits only static entity.field without leaking dynamic reason/source.
        let corrupt = DataIntegrityError::with_source(
            "orders",
            "payload_json",
            "token=secret-row",
            UnmatchedSecretError,
        );
        let corrupt_diag = format_safe_diagnostic(&corrupt, Some(redactor));
        assert_eq!(
            corrupt_diag,
            "data_integrity_violation(orders.payload_json)"
        );
        assert!(!corrupt_diag.contains("secret-row"));
        assert!(!corrupt_diag.contains("xyz999"));

        // ApplicationError fallback emits only kind, never dynamic code/title/detail/source.
        let app = ApplicationError::internal("SECRET_CODE", "secret title")
            .with_detail("secret detail")
            .with_source(UnmatchedSecretError);
        let app_diag = format_safe_diagnostic(&app, Some(redactor));
        assert_eq!(app_diag, "redacted_application_error(kind=Internal)");
        assert!(!app_diag.contains("SECRET_CODE"));
        assert!(!app_diag.contains("secret"));
        assert!(!app_diag.contains("xyz999"));

        // Custom static fallback supported.
        assert_eq!(
            SafeDiagnostic::new(&unmatched, None)
                .with_fallback("safe_custom_fallback")
                .to_string(),
            "safe_custom_fallback"
        );

        // Blank/whitespace redactor output must fail closed to safe fallback.
        fn blank_redactor(_: &(dyn Error + 'static)) -> Option<String> {
            Some("   ".to_owned())
        }
        assert_eq!(
            format_safe_diagnostic(&unmatched, Some(DiagnosticRedactor::new(blank_redactor))),
            DEFAULT_SAFE_DIAGNOSTIC_FALLBACK
        );

        // Redactor traverses nested std::io::Error custom inner causes.
        let wrapped_io = std::io::Error::other(SensitiveCause);
        assert_eq!(
            format_safe_diagnostic(&wrapped_io, Some(redactor)),
            "REDACTED_DATABASE_ERROR"
        );
    }

    #[test]
    fn error_kind_maps_internal_flag_code_and_title() {
        let cases = [
            (ErrorKind::BadRequest, false, "BAD_REQUEST", "Bad Request"),
            (
                ErrorKind::Unauthenticated,
                false,
                "UNAUTHENTICATED",
                "Unauthorized",
            ),
            (ErrorKind::Forbidden, false, "FORBIDDEN", "Forbidden"),
            (ErrorKind::NotFound, false, "NOT_FOUND", "Not Found"),
            (
                ErrorKind::UnsupportedOperation,
                false,
                "UNSUPPORTED_OPERATION",
                "Operation Not Allowed",
            ),
            (ErrorKind::Timeout, false, "TIMEOUT", "Request Timeout"),
            (ErrorKind::Conflict, false, "CONFLICT", "Conflict"),
            (
                ErrorKind::PreconditionFailed,
                false,
                "PRECONDITION_FAILED",
                "Precondition Failed",
            ),
            (
                ErrorKind::PayloadTooLarge,
                false,
                "PAYLOAD_TOO_LARGE",
                "Payload Too Large",
            ),
            (
                ErrorKind::UnsupportedMediaType,
                false,
                "UNSUPPORTED_MEDIA_TYPE",
                "Unsupported Media Type",
            ),
            (
                ErrorKind::Validation,
                false,
                "VALIDATION_ERROR",
                "Unprocessable Entity",
            ),
            (
                ErrorKind::PreconditionRequired,
                false,
                "PRECONDITION_REQUIRED",
                "Precondition Required",
            ),
            (
                ErrorKind::RateLimited,
                false,
                "RATE_LIMITED",
                "Too Many Requests",
            ),
            (
                ErrorKind::Internal,
                true,
                "INTERNAL_ERROR",
                "Internal Server Error",
            ),
            (ErrorKind::BadGateway, true, "BAD_GATEWAY", "Bad Gateway"),
            (
                ErrorKind::Unavailable,
                true,
                "SERVICE_UNAVAILABLE",
                "Service Unavailable",
            ),
            (
                ErrorKind::GatewayTimeout,
                true,
                "GATEWAY_TIMEOUT",
                "Gateway Timeout",
            ),
        ];

        for (kind, is_internal, code, title) in cases {
            assert_eq!(kind.is_internal(), is_internal);
            assert_eq!(kind.default_code(), code);
            assert_eq!(kind.default_title(), title);
        }
    }

    #[test]
    fn exposure_invariants_and_semantic_factories() {
        // Explicit semantic variants for former HTTP status overrides.
        let unsupported =
            ApplicationError::unsupported_operation("METHOD_NOT_ALLOWED", "Method not allowed");
        assert_eq!(unsupported.kind(), ErrorKind::UnsupportedOperation);
        assert!(!unsupported.is_internal());
        assert_eq!(unsupported.exposure(), ErrorExposure::Public);

        let timeout = ApplicationError::timeout("REQUEST_TIMEOUT", "Request timed out");
        assert_eq!(timeout.kind(), ErrorKind::Timeout);
        assert!(!timeout.is_internal());
        assert_eq!(timeout.exposure(), ErrorExposure::Public);

        let media =
            ApplicationError::unsupported_media_type("UNSUPPORTED_MEDIA", "Unsupported media type");
        assert_eq!(media.kind(), ErrorKind::UnsupportedMediaType);
        assert!(!media.is_internal());
        assert_eq!(media.exposure(), ErrorExposure::Public);

        // Forged SERVICE_NOT_READY via unavailable() stays RedactedInternal.
        let forged_ready = ApplicationError::unavailable("SERVICE_NOT_READY", "dynamic secret");
        assert!(forged_ready.is_internal());
        assert_eq!(forged_ready.exposure(), ErrorExposure::RedactedInternal);

        // Static service_not_ready() and ErrorDefinition::SERVICE_NOT_READY expose ServiceNotReady.
        let trusted = ApplicationError::service_not_ready("Service not ready");
        assert!(trusted.is_internal());
        assert_eq!(trusted.exposure(), ErrorExposure::ServiceNotReady);

        let from_def = ApplicationError::from_definition(ErrorDefinition::SERVICE_NOT_READY);
        assert_eq!(from_def.exposure(), ErrorExposure::ServiceNotReady);

        // Forged ErrorDefinition with custom title must NOT gain ServiceNotReady exposure.
        let forged_def = ApplicationError::from_definition(ErrorDefinition::new(
            ErrorKind::Unavailable,
            "SERVICE_NOT_READY",
            "leaked db secret",
        ));
        assert_eq!(forged_def.exposure(), ErrorExposure::RedactedInternal);
        assert_eq!(
            forged_def.to_string(),
            "[SERVICE_UNAVAILABLE] Service Unavailable"
        );
        assert!(!forged_def.to_string().contains("leaked db secret"));

        // Display redacts internal code, title, and detail while preserving public errors.
        let internal_leak =
            ApplicationError::internal("RAW_SQL_ERR", "postgres://user:pass@10.0.0.1/prod")
                .with_detail("SELECT * FROM secrets");
        assert_eq!(
            internal_leak.to_string(),
            "[INTERNAL_ERROR] Internal Server Error"
        );
        assert!(!internal_leak.to_string().contains("RAW_SQL_ERR"));
        assert!(!internal_leak.to_string().contains("postgres://"));
        assert!(!internal_leak.to_string().contains("secrets"));

        let ready_with_detail = ApplicationError::service_not_ready("Service not ready")
            .with_detail("internal warm-up host=10.0.0.2");
        assert_eq!(
            ready_with_detail.to_string(),
            "[SERVICE_NOT_READY] Service not ready"
        );
        assert!(!ready_with_detail.to_string().contains("10.0.0.2"));

        let public_err = ApplicationError::bad_request("INVALID_EMAIL", "Invalid email")
            .with_detail("missing @");
        assert_eq!(
            public_err.to_string(),
            "[INVALID_EMAIL] Invalid email: missing @"
        );

        // Blank static title on SERVICE_NOT_READY fails closed to RedactedInternal.
        let blank_ready = ApplicationError::service_not_ready("   ");
        assert_eq!(blank_ready.exposure(), ErrorExposure::RedactedInternal);

        // Mutating title on ServiceNotReady resets to RedactedInternal.
        let mutated = ApplicationError::service_not_ready("Service not ready").with_title("leak");
        assert_eq!(mutated.exposure(), ErrorExposure::RedactedInternal);

        // DataIntegrityError anywhere in source chain promotes even Public or ServiceNotReady to CorruptFact.
        let corrupt_in_public = ApplicationError::bad_request("BAD", "bad")
            .with_source(DataIntegrityError::new("accounts", "balance", "negative"));
        assert!(corrupt_in_public.is_corrupt_fact());
        assert!(corrupt_in_public.is_internal());
        assert_eq!(corrupt_in_public.exposure(), ErrorExposure::CorruptFact);

        let corrupt_in_ready = ApplicationError::service_not_ready("Service not ready")
            .with_source(DataIntegrityError::new("health", "state", "corrupt"));
        assert!(corrupt_in_ready.is_corrupt_fact());
        assert_eq!(corrupt_in_ready.exposure(), ErrorExposure::CorruptFact);

        // ValidationErrors accumulation & conversions.
        assert!(ValidationErrors::new().finish().is_ok());
        let mut errs = ValidationErrors::new();
        errs.push_with_allowed("seatType", "must be known", ["standard", "vip"]);
        let mut nested = ValidationErrors::new();
        nested.push("qty", "must be positive");
        errs.extend_prefixed("items[0]", nested);
        assert_eq!(errs.len(), 2);

        let app_val: ApplicationError = errs.finish().unwrap_err().into();
        assert_eq!(app_val.kind(), ErrorKind::Validation);
        assert!(!app_val.is_internal());
        assert_eq!(app_val.exposure(), ErrorExposure::Public);
        assert_eq!(app_val.invalid_parameters().len(), 2);
        assert_eq!(
            app_val.invalid_parameters().get(1).map(|p| &*p.name),
            Some("items[0].qty")
        );
    }
}
