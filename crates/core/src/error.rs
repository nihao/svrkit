//! Error taxonomy, pointer-sized [`ApplicationError`], fail-closed RFC 9457 [`ProblemPolicy`]
//! rendering, structured [`ValidationErrors`], [`CorruptFact`], fail-closed [`SafeDiagnostic`],
//! and backwards-compatible `0.2` diagnostic/sanitization helpers.

use std::borrow::Cow;
use std::error::Error;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::id::IdFormatError;

type BoxError = Box<dyn Error + Send + Sync + 'static>;

/// Default static fallback emitted by [`SafeDiagnostic`] when no [`DiagnosticRedactor`] matches.
pub const DEFAULT_SAFE_DIAGNOSTIC_FALLBACK: &str = "redacted_diagnostic";

/// Canonical HTTP error categories with default status codes, machine-readable codes, and titles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ErrorKind {
    BadRequest,
    Unauthenticated,
    Forbidden,
    NotFound,
    Conflict,
    PreconditionFailed,
    PayloadTooLarge,
    Validation,
    PreconditionRequired,
    RateLimited,
    Internal,
    BadGateway,
    Unavailable,
    GatewayTimeout,
}

impl ErrorKind {
    /// Returns the canonical HTTP status code for this error kind.
    #[must_use]
    pub const fn status_code(self) -> u16 {
        match self {
            Self::BadRequest => 400,
            Self::Unauthenticated => 401,
            Self::Forbidden => 403,
            Self::NotFound => 404,
            Self::Conflict => 409,
            Self::PreconditionFailed => 412,
            Self::PayloadTooLarge => 413,
            Self::Validation => 422,
            Self::PreconditionRequired => 428,
            Self::RateLimited => 429,
            Self::Internal => 500,
            Self::BadGateway => 502,
            Self::Unavailable => 503,
            Self::GatewayTimeout => 504,
        }
    }

    /// Returns `true` when this error kind maps to a `5xx` server error status code.
    #[must_use]
    pub const fn is_server_error(self) -> bool {
        self.status_code() >= 500
    }

    /// Returns the default machine-readable uppercase error code for this error kind.
    #[must_use]
    pub const fn default_code(self) -> &'static str {
        match self {
            Self::BadRequest => "BAD_REQUEST",
            Self::Unauthenticated => "UNAUTHENTICATED",
            Self::Forbidden => "FORBIDDEN",
            Self::NotFound => "NOT_FOUND",
            Self::Conflict => "CONFLICT",
            Self::PreconditionFailed => "PRECONDITION_FAILED",
            Self::PayloadTooLarge => "PAYLOAD_TOO_LARGE",
            Self::Validation => "VALIDATION_ERROR",
            Self::PreconditionRequired => "PRECONDITION_REQUIRED",
            Self::RateLimited => "RATE_LIMITED",
            Self::Internal => "INTERNAL_ERROR",
            Self::BadGateway => "BAD_GATEWAY",
            Self::Unavailable => "SERVICE_UNAVAILABLE",
            Self::GatewayTimeout => "GATEWAY_TIMEOUT",
        }
    }

    /// Returns the default human-readable RFC 9457 `title` for this error kind.
    #[must_use]
    pub const fn default_title(self) -> &'static str {
        match self {
            Self::BadRequest => "Bad Request",
            Self::Unauthenticated => "Unauthorized",
            Self::Forbidden => "Forbidden",
            Self::NotFound => "Not Found",
            Self::Conflict => "Conflict",
            Self::PreconditionFailed => "Precondition Failed",
            Self::PayloadTooLarge => "Payload Too Large",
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

/// Legacy `0.2` structured invalid-parameter entry for RFC 9457 Problem Details validation errors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProblemInvalidParam {
    pub name: String,
    pub reason: String,
}

/// Legacy `0.2` helper that sanitizes optional RFC 9457 fields for `5xx` responses.
///
/// Retained for `0.2` compatibility. For new code, prefer the fail-closed [`ApplicationError`] +
/// [`render_problem`] pipeline which strips unknown `5xx` code, title, detail, type, hint,
/// invalid parameters, and source chains automatically.
///
/// When `status >= 500`, strips `hint` (`None`) and `invalid_params` (empty `Vec`), and if
/// `fallback_5xx_detail` is `Some(msg)`, replaces `detail` with `Some(msg.to_owned())`.
#[must_use]
pub fn sanitize_server_problem_fields(
    status: u16,
    detail: Option<String>,
    hint: Option<String>,
    invalid_params: Vec<ProblemInvalidParam>,
    fallback_5xx_detail: Option<&str>,
) -> (Option<String>, Option<String>, Vec<ProblemInvalidParam>) {
    if status >= 500 {
        let safe_detail = match fallback_5xx_detail {
            Some(msg) => Some(msg.to_owned()),
            None => detail,
        };
        (safe_detail, None, Vec::new())
    } else {
        (detail, hint, invalid_params)
    }
}

/// Function pointer that inspects a cause in an error chain and optionally returns a
/// redacted replacement string.
pub type DiagnosticFormatter = fn(&(dyn Error + 'static)) -> Option<String>;

/// Pluggable diagnostic redactor invoked while formatting an [`ErrorChain`] or [`SafeDiagnostic`].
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

/// Legacy `0.2` error-chain formatter that short-circuits when a [`DiagnosticRedactor`] matches,
/// and otherwise formats the full raw `.source()` chain.
///
/// For fail-closed production logging where unmatched errors must never emit raw messages,
/// use [`SafeDiagnostic`] or [`format_safe_diagnostic`].
pub struct ErrorChain<'a> {
    error: &'a (dyn Error + 'static),
    redactor: Option<DiagnosticRedactor>,
}

impl<'a> ErrorChain<'a> {
    /// Creates an [`ErrorChain`] formatter with an optional [`DiagnosticRedactor`].
    #[must_use]
    pub const fn new(
        error: &'a (dyn Error + 'static),
        redactor: Option<DiagnosticRedactor>,
    ) -> Self {
        Self { error, redactor }
    }
}

impl fmt::Display for ErrorChain<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(redactor) = self.redactor {
            let mut cur = Some(self.error);
            while let Some(cause) = cur {
                if let Some(redacted) = redactor.redact(cause) {
                    return f.write_str(&redacted);
                }
                cur = cause.source();
            }
        }
        let (mut cur, mut first) = (Some(self.error), true);
        while let Some(cause) = cur {
            if !first {
                f.write_str("; caused by: ")?;
            }
            write!(f, "{cause}")?;
            first = false;
            cur = cause.source();
        }
        Ok(())
    }
}

/// Fail-closed diagnostic formatter for production logs.
///
/// Walks the error's `.source()` chain invoking an optional [`DiagnosticRedactor`]. If any cause
/// matches, emits the redacted string. If the redactor is `None` or does not match any cause,
/// emits a safe structural fallback instead of printing raw error messages that could contain
/// secrets, SQL statements, or PII.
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
            return write!(f, "corrupt_fact({}.{})", fact.entity, fact.field);
        }

        if let Some(app_err) = self.error.downcast_ref::<ApplicationError>() {
            return write!(
                f,
                "redacted_application_error(status={}, kind={:?})",
                app_err.status_code(),
                app_err.kind()
            );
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
/// renders as a sanitized `500` `corrupt_fact` problem.
#[derive(Debug, thiserror::Error)]
#[error("corrupt persisted {entity}.{field}: {reason}")]
pub struct CorruptFact {
    pub entity: &'static str,
    pub field: &'static str,
    pub reason: Cow<'static, str>,
    #[source]
    pub source: Option<BoxError>,
}

impl CorruptFact {
    /// Creates a [`CorruptFact`] without an underlying cause.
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

    /// Creates a [`CorruptFact`] attaching an underlying `Send + Sync` error source.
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

    /// Creates a [`CorruptFact`] representing a failed decode of a persisted column/field.
    #[must_use]
    pub fn decode(
        entity: &'static str,
        field: &'static str,
        source: impl Error + Send + Sync + 'static,
    ) -> Self {
        Self::with_source(entity, field, "decode failed", source)
    }

    /// Creates a [`CorruptFact`] representing an unexpected affected/returned row count.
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
) -> Option<&'a CorruptFact> {
    let mut cur = Some(error);
    while let Some(cause) = cur {
        if let Some(fact) = cause.downcast_ref::<CorruptFact>() {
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ErrorDefinition {
    pub kind: ErrorKind,
    pub code: &'static str,
    pub title: &'static str,
}

impl ErrorDefinition {
    /// Trusted static `503` readiness error definition permitted to bypass generic `5xx` redaction.
    pub const SERVICE_NOT_READY: Self = Self::new(
        ErrorKind::Unavailable,
        "SERVICE_NOT_READY",
        "Service not ready",
    );

    /// Constructs a static [`ErrorDefinition`].
    #[must_use]
    pub const fn new(kind: ErrorKind, code: &'static str, title: &'static str) -> Self {
        Self { kind, code, title }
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
    pub const fn status_code(self) -> u16 {
        self.kind.status_code()
    }
}

/// Field-level validation diagnostic attached to [`ApplicationError`] and [`ProblemDocument`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

impl From<InvalidParameter> for ProblemInvalidParam {
    fn from(param: InvalidParameter) -> Self {
        Self {
            name: param.name.into_owned(),
            reason: param.reason.into_owned(),
        }
    }
}

/// Multi-field validation error accumulator converting cleanly into a `422` [`ApplicationError`].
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

    /// Converts collected parameters into a `422` [`ApplicationError`] with custom `code` and `title`.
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
enum ServerExposure {
    /// Default fail-closed posture: unknown `5xx` hides original code, title, detail, type, source.
    Redacted,
    /// Trusted static `500` `corrupt_fact` exposure (never leaks entity/field/reason/source).
    CorruptFact,
    /// Trusted static `503` `SERVICE_NOT_READY` exposure (static title only; strips detail/hint/source).
    ServiceNotReady,
}

#[derive(Debug)]
struct ApplicationErrorInner {
    definition: ErrorDefinition,
    code: Cow<'static, str>,
    title: Cow<'static, str>,
    detail: Option<Cow<'static, str>>,
    hint: Option<Cow<'static, str>>,
    problem_type: Option<Cow<'static, str>>,
    status_override: Option<u16>,
    include_request_id: bool,
    invalid_parameters: Vec<InvalidParameter>,
    source: Option<BoxError>,
    exposure: ServerExposure,
}

/// Pointer-sized structured application error carrying semantic [`ErrorKind`], machine code,
/// title, optional detail/hint/`type` override, invalid parameters, and `Send + Sync` source chain.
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
    /// Server errors (`5xx`) default to fail-closed redaction during [`render_problem`].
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
                problem_type: None,
                status_override: None,
                include_request_id: false,
                invalid_parameters: Vec::new(),
                source: None,
                exposure: ServerExposure::Redacted,
            }),
        }
    }

    /// Creates an [`ApplicationError`] from a static [`ErrorDefinition`].
    ///
    /// Static [`ErrorDefinition`] entries with `Unavailable` and code `"SERVICE_NOT_READY"` are
    /// treated as trusted static `503` readiness responses.
    #[must_use]
    pub fn from_definition(def: ErrorDefinition) -> Self {
        let exposure = if def.kind == ErrorKind::Unavailable && def.code == "SERVICE_NOT_READY" {
            ServerExposure::ServiceNotReady
        } else {
            ServerExposure::Redacted
        };
        Self {
            inner: Box::new(ApplicationErrorInner {
                definition: def,
                code: Cow::Borrowed(def.code),
                title: Cow::Borrowed(def.title),
                detail: None,
                hint: None,
                problem_type: None,
                status_override: None,
                include_request_id: false,
                invalid_parameters: Vec::new(),
                source: None,
                exposure,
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
    pub fn method_not_allowed(
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::new(ErrorKind::BadRequest, code, title).with_status_override(405)
    }

    #[must_use]
    pub fn request_timeout(
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::new(ErrorKind::BadRequest, code, title).with_status_override(408)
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
        Self::new(ErrorKind::BadRequest, code, title).with_status_override(415)
    }

    /// Semantic domain rejection mapped to HTTP `422 Unprocessable Entity`.
    #[must_use]
    pub fn validation(
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::new(ErrorKind::Validation, code, title)
    }

    /// Alias for [`ApplicationError::validation`] (`422 Unprocessable Entity`).
    #[must_use]
    pub fn rejected(
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::validation(code, title)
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

    /// Alias for [`ApplicationError::rate_limited`] (`429 Too Many Requests`).
    #[must_use]
    pub fn too_many_requests(
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::rate_limited(code, title)
    }

    #[must_use]
    pub fn internal(
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::new(ErrorKind::Internal, code, title)
    }

    /// Creates a redacted `500 INTERNAL_ERROR` attaching an underlying `Send + Sync` source.
    #[must_use]
    pub fn internal_with_source(source: impl Error + Send + Sync + 'static) -> Self {
        Self::new(
            ErrorKind::Internal,
            "INTERNAL_ERROR",
            "Internal Server Error",
        )
        .with_source(source)
    }

    #[must_use]
    pub fn bad_gateway(
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::new(ErrorKind::BadGateway, code, title)
    }

    /// Creates a fail-closed `503` server error (redacted by default in [`render_problem`]).
    #[must_use]
    pub fn unavailable(
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::new(ErrorKind::Unavailable, code, title)
    }

    /// Creates a trusted static `503 SERVICE_NOT_READY` readiness error whose static `title`
    /// is safe to expose publicly while still stripping any `detail`, `hint`, or `source`.
    #[must_use]
    pub fn service_not_ready(title: &'static str) -> Self {
        Self::from_definition(ErrorDefinition::new(
            ErrorKind::Unavailable,
            "SERVICE_NOT_READY",
            title,
        ))
    }

    #[must_use]
    pub fn gateway_timeout(
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::new(ErrorKind::GatewayTimeout, code, title)
    }

    /// Wraps a [`CorruptFact`] as a sanitized `500` error preserving the fact in `.source()`.
    #[must_use]
    pub fn corrupt_fact(fact: CorruptFact) -> Self {
        let def = ErrorDefinition::new(ErrorKind::Internal, "CORRUPT_FACT", "Data integrity error");
        Self {
            inner: Box::new(ApplicationErrorInner {
                definition: def,
                code: Cow::Borrowed(def.code),
                title: Cow::Borrowed(def.title),
                detail: None,
                hint: None,
                problem_type: None,
                status_override: None,
                include_request_id: false,
                invalid_parameters: Vec::new(),
                source: Some(Box::new(fact)),
                exposure: ServerExposure::CorruptFact,
            }),
        }
    }

    /// Standard `422` error when an idempotency key is reused with different parameters.
    #[must_use]
    pub fn idempotency_reused() -> Self {
        Self::validation(
            "IDEMPOTENCY_KEY_REUSED",
            "Idempotency key reused with different request parameters",
        )
    }

    /// Conflict (`409`) error when an idempotency key is reused with different parameters.
    #[must_use]
    pub fn idempotency_conflict() -> Self {
        Self::conflict(
            "IDEMPOTENCY_KEY_REUSED",
            "Idempotency key reused with different request parameters",
        )
    }

    /// Replaces the error title. Resets trusted static `503` exposure to redacted so dynamic
    /// strings cannot bypass fail-closed `5xx` sanitization.
    #[must_use]
    pub fn with_title(mut self, title: impl Into<Cow<'static, str>>) -> Self {
        self.inner.title = title.into();
        if self.inner.exposure == ServerExposure::ServiceNotReady {
            self.inner.exposure = ServerExposure::Redacted;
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

    /// Overrides the RFC 9457 `type` URI (e.g. `"about:blank"` or a custom URN) for `4xx` responses.
    #[must_use]
    pub fn with_problem_type(mut self, problem_type: impl Into<Cow<'static, str>>) -> Self {
        self.inner.problem_type = Some(problem_type.into());
        self
    }

    /// Alias for [`ApplicationError::with_problem_type`].
    #[must_use]
    pub fn with_type(self, problem_type: impl Into<Cow<'static, str>>) -> Self {
        self.with_problem_type(problem_type)
    }

    /// Requests that [`render_problem`] include `requestId` (falling back to `correlationId` if no
    /// external or explicit request ID is supplied) whenever [`ProblemPolicy::include_request_id`]
    /// is enabled.
    #[must_use]
    pub fn with_request_id(mut self) -> Self {
        self.inner.include_request_id = true;
        self
    }

    /// Overrides the HTTP status code when within `400..=599`.
    ///
    /// Server errors (`5xx`) and [`CorruptFact`] errors cannot be downgraded below `500`, and
    /// changing a `503 SERVICE_NOT_READY` status resets exposure to fail-closed redaction.
    #[must_use]
    pub fn with_status_override(mut self, status: u16) -> Self {
        if !(400..=599).contains(&status) {
            return self;
        }
        let locked_server_error = self.inner.definition.kind.is_server_error()
            || self.inner.exposure == ServerExposure::CorruptFact;
        if locked_server_error && status < 500 {
            return self;
        }
        self.inner.status_override = Some(status);
        if status >= 500 && self.inner.exposure == ServerExposure::ServiceNotReady && status != 503
        {
            self.inner.exposure = ServerExposure::Redacted;
        }
        self
    }

    /// Attaches an underlying `Send + Sync` error source for internal diagnostics and retry checks.
    #[must_use]
    pub fn with_source(mut self, source: impl Error + Send + Sync + 'static) -> Self {
        self.inner.source = Some(Box::new(source));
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

    #[must_use]
    pub fn status_code(&self) -> u16 {
        self.inner
            .status_override
            .unwrap_or_else(|| self.inner.definition.kind.status_code())
    }

    #[must_use]
    pub fn is_server_error(&self) -> bool {
        self.status_code() >= 500
    }

    #[must_use]
    pub fn is_corrupt_fact(&self) -> bool {
        self.inner.exposure == ServerExposure::CorruptFact
            || find_corrupt_fact_in_chain(self).is_some()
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
    pub fn problem_type(&self) -> Option<&str> {
        self.inner.problem_type.as_deref()
    }

    #[must_use]
    pub fn includes_request_id(&self) -> bool {
        self.inner.include_request_id
    }

    #[must_use]
    pub fn invalid_parameters(&self) -> &[InvalidParameter] {
        &self.inner.invalid_parameters
    }

    #[must_use]
    pub fn diagnostic_source(&self) -> Option<&(dyn Error + Send + Sync + 'static)> {
        self.inner.source.as_deref()
    }
}

impl From<CorruptFact> for ApplicationError {
    fn from(fact: CorruptFact) -> Self {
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
        match self.detail() {
            Some(detail) => write!(f, "[{}] {}: {}", self.code(), self.title(), detail),
            None => write!(f, "[{}] {}", self.code(), self.title()),
        }
    }
}

impl Error for ApplicationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.inner.source.as_deref().map(|e| e as _)
    }
}

/// Request correlation and request identifiers passed into [`render_problem`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceIds {
    pub correlation_id: String,
    pub external_request_id: Option<String>,
    pub explicit_request_id: Option<String>,
}

impl TraceIds {
    /// Creates [`TraceIds`] with only a `correlation_id`.
    #[must_use]
    pub fn new(correlation_id: impl Into<String>) -> Self {
        Self {
            correlation_id: correlation_id.into(),
            external_request_id: None,
            explicit_request_id: None,
        }
    }

    /// Sets an externally supplied request identifier (e.g. from `x-request-id`).
    #[must_use]
    pub fn with_external_request_id(mut self, request_id: impl Into<String>) -> Self {
        self.external_request_id = Some(request_id.into());
        self
    }

    /// Sets an explicit request identifier that takes precedence over external and fallback values.
    #[must_use]
    pub fn with_explicit_request_id(mut self, request_id: impl Into<String>) -> Self {
        self.explicit_request_id = Some(request_id.into());
        self
    }
}

/// Static post-sanitization compatibility projection mapping a public problem `code` to a
/// replacement non-empty static `to_code` and `title`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProblemAlias {
    pub from_code: &'static str,
    pub to_code: &'static str,
    pub title: &'static str,
}

impl ProblemAlias {
    /// Creates a static [`ProblemAlias`].
    #[must_use]
    pub const fn new(from_code: &'static str, to_code: &'static str, title: &'static str) -> Self {
        Self {
            from_code,
            to_code,
            title,
        }
    }
}

/// Value-typed rendering policy controlling RFC 9457 `ProblemDocument` shape per application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProblemPolicy {
    pub urn_prefix: Cow<'static, str>,
    pub include_request_id: bool,
    pub include_legacy_error_mirror: bool,
    pub fallback_5xx_title: Cow<'static, str>,
    pub aliases: &'static [ProblemAlias],
}

impl Default for ProblemPolicy {
    fn default() -> Self {
        Self {
            urn_prefix: Cow::Borrowed("urn:problem:"),
            include_request_id: true,
            include_legacy_error_mirror: false,
            fallback_5xx_title: Cow::Borrowed("Internal Server Error"),
            aliases: &[],
        }
    }
}

impl ProblemPolicy {
    /// Creates a [`ProblemPolicy`] with the given `urn_prefix` and secure defaults.
    #[must_use]
    pub fn new(urn_prefix: impl Into<Cow<'static, str>>) -> Self {
        Self {
            urn_prefix: urn_prefix.into(),
            ..Self::default()
        }
    }

    #[must_use]
    pub const fn with_include_request_id(mut self, include: bool) -> Self {
        self.include_request_id = include;
        self
    }

    #[must_use]
    pub const fn with_legacy_error_mirror(mut self, include: bool) -> Self {
        self.include_legacy_error_mirror = include;
        self
    }

    #[must_use]
    pub fn with_fallback_5xx_title(mut self, title: impl Into<Cow<'static, str>>) -> Self {
        self.fallback_5xx_title = title.into();
        self
    }

    /// Configures static post-sanitization public error code aliases applied at most once
    /// in slice priority order.
    #[must_use]
    pub const fn with_aliases(mut self, aliases: &'static [ProblemAlias]) -> Self {
        self.aliases = aliases;
        self
    }
}

/// Optional legacy `{ "code": "<lowercase>", "message": "<detail or title>" }` mirror object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProblemLegacyMirror {
    pub code: String,
    pub message: String,
}

/// Serialized RFC 9457 Problem Details document produced by [`render_problem`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProblemDocument {
    #[serde(rename = "type")]
    pub problem_type: String,
    pub title: String,
    pub status: u16,
    pub code: String,
    pub correlation_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invalid_params: Vec<InvalidParameter>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ProblemLegacyMirror>,
}

fn non_empty_trimmed(opt: Option<&str>) -> Option<String> {
    opt.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Pure RFC 9457 renderer translating an [`ApplicationError`] into a fail-closed
/// [`ProblemDocument`] according to `trace_ids` and `policy`.
///
/// - Unknown `5xx` errors never expose original `code`, `title`, `detail`, `hint`, `type`,
///   `invalidParams`, or `.source()`.
/// - Trusted static [`ApplicationError::service_not_ready`] (`503 SERVICE_NOT_READY`) and
///   [`CorruptFact`] (`500 corrupt_fact`) emit only their safe static code and title, still
///   stripping `detail`, `hint`, `invalidParams`, custom `type`, and `.source()`.
///
/// # Examples
///
/// ```
/// use svrkit_core::{ApplicationError, ProblemPolicy, TraceIds, render_problem};
///
/// let err = ApplicationError::internal("SQL_PANIC", "db host=10.0.0.5")
///     .with_detail("password=super-secret")
///     .with_problem_type("urn:internal:leak");
/// let policy = ProblemPolicy::new("urn:acme:problem:")
///     .with_legacy_error_mirror(true)
///     .with_include_request_id(false);
/// let doc = render_problem(&err, &TraceIds::new("corr-1"), &policy);
///
/// assert_eq!(doc.status, 500);
/// assert_eq!(doc.code, "INTERNAL_ERROR");
/// assert_eq!(doc.problem_type, "urn:acme:problem:internal_error");
/// assert_eq!(doc.detail, None);
/// assert_eq!(doc.request_id, None);
/// assert_eq!(doc.error.as_ref().expect("mirror").code, "internal_error");
/// ```
#[must_use]
pub fn render_problem(
    err: &ApplicationError,
    trace_ids: &TraceIds,
    policy: &ProblemPolicy,
) -> ProblemDocument {
    let request_id = if policy.include_request_id {
        non_empty_trimmed(trace_ids.explicit_request_id.as_deref())
            .or_else(|| non_empty_trimmed(trace_ids.external_request_id.as_deref()))
            .or_else(|| {
                err.includes_request_id()
                    .then(|| non_empty_trimmed(Some(&trace_ids.correlation_id)))
                    .flatten()
            })
    } else {
        None
    };

    let (status, mut code, mut title, explicit_type, detail, hint, invalid_params) =
        if err.is_corrupt_fact() {
            (
                500,
                "corrupt_fact".to_owned(),
                "Data integrity error".to_owned(),
                None,
                None,
                None,
                Vec::new(),
            )
        } else if err.is_server_error() {
            if err.inner.exposure == ServerExposure::ServiceNotReady && err.status_code() == 503 {
                (
                    503,
                    "SERVICE_NOT_READY".to_owned(),
                    err.title().to_owned(),
                    None,
                    None,
                    None,
                    Vec::new(),
                )
            } else {
                (
                    err.status_code(),
                    "INTERNAL_ERROR".to_owned(),
                    policy.fallback_5xx_title.as_ref().to_owned(),
                    None,
                    None,
                    None,
                    Vec::new(),
                )
            }
        } else {
            (
                err.status_code(),
                err.code().to_owned(),
                err.title().to_owned(),
                non_empty_trimmed(err.problem_type()),
                err.detail().map(str::to_owned),
                err.hint().map(str::to_owned),
                err.invalid_parameters().to_vec(),
            )
        };

    if let Some(alias) = policy.aliases.iter().find(|alias| {
        !alias.from_code.is_empty()
            && alias.from_code == code
            && !alias.to_code.trim().is_empty()
            && !alias.title.trim().is_empty()
    }) {
        code = alias.to_code.trim().to_owned();
        title = alias.title.trim().to_owned();
    }

    let problem_type = explicit_type
        .unwrap_or_else(|| format!("{}{}", policy.urn_prefix, code.to_ascii_lowercase()));

    let error = policy
        .include_legacy_error_mirror
        .then(|| ProblemLegacyMirror {
            code: code.to_ascii_lowercase(),
            message: detail.clone().unwrap_or_else(|| title.clone()),
        });

    ProblemDocument {
        problem_type,
        title,
        status,
        code,
        correlation_id: trace_ids.correlation_id.clone(),
        request_id,
        detail,
        hint,
        invalid_params,
        error,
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
        assert_send_sync::<CorruptFact>();
    }

    #[test]
    fn error_chain_formats_full_chain_and_short_circuits_on_redactor() {
        let outer = OuterError {
            source: SensitiveCause,
        };

        let plain = ErrorChain::new(&outer, None).to_string();
        assert_eq!(
            plain,
            "outer operation failed; caused by: db password=secret-pass"
        );

        let redactor = DiagnosticRedactor::new(redact_sensitive);
        assert_eq!(format!("{redactor:?}"), "DiagnosticRedactor(<fn>)");

        let redacted = ErrorChain::new(&outer, Some(redactor)).to_string();
        assert_eq!(redacted, "REDACTED_DATABASE_ERROR");
        assert!(!redacted.contains("secret-pass"));
    }

    #[test]
    fn safe_diagnostic_falls_back_safely_when_redactor_missing_or_unmatched() {
        let redactor = DiagnosticRedactor::new(redact_sensitive);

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

        // CorruptFact emits only static entity.field without leaking dynamic reason/source.
        let corrupt = CorruptFact::with_source(
            "orders",
            "payload_json",
            "token=secret-row",
            UnmatchedSecretError,
        );
        let corrupt_diag = format_safe_diagnostic(&corrupt, Some(redactor));
        assert_eq!(corrupt_diag, "corrupt_fact(orders.payload_json)");
        assert!(!corrupt_diag.contains("secret-row"));
        assert!(!corrupt_diag.contains("xyz999"));

        // ApplicationError fallback emits only status + kind, never dynamic title/detail/source.
        let app = ApplicationError::internal("SECRET_CODE", "secret title")
            .with_detail("secret detail")
            .with_source(UnmatchedSecretError);
        let app_diag = format_safe_diagnostic(&app, Some(redactor));
        assert_eq!(
            app_diag,
            "redacted_application_error(status=500, kind=Internal)"
        );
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
    }

    #[test]
    fn error_kind_maps_status_server_flag_code_and_title() {
        let cases = [
            (
                ErrorKind::BadRequest,
                400,
                false,
                "BAD_REQUEST",
                "Bad Request",
            ),
            (
                ErrorKind::Unauthenticated,
                401,
                false,
                "UNAUTHENTICATED",
                "Unauthorized",
            ),
            (ErrorKind::Forbidden, 403, false, "FORBIDDEN", "Forbidden"),
            (ErrorKind::NotFound, 404, false, "NOT_FOUND", "Not Found"),
            (ErrorKind::Conflict, 409, false, "CONFLICT", "Conflict"),
            (
                ErrorKind::PreconditionFailed,
                412,
                false,
                "PRECONDITION_FAILED",
                "Precondition Failed",
            ),
            (
                ErrorKind::PayloadTooLarge,
                413,
                false,
                "PAYLOAD_TOO_LARGE",
                "Payload Too Large",
            ),
            (
                ErrorKind::Validation,
                422,
                false,
                "VALIDATION_ERROR",
                "Unprocessable Entity",
            ),
            (
                ErrorKind::PreconditionRequired,
                428,
                false,
                "PRECONDITION_REQUIRED",
                "Precondition Required",
            ),
            (
                ErrorKind::RateLimited,
                429,
                false,
                "RATE_LIMITED",
                "Too Many Requests",
            ),
            (
                ErrorKind::Internal,
                500,
                true,
                "INTERNAL_ERROR",
                "Internal Server Error",
            ),
            (
                ErrorKind::BadGateway,
                502,
                true,
                "BAD_GATEWAY",
                "Bad Gateway",
            ),
            (
                ErrorKind::Unavailable,
                503,
                true,
                "SERVICE_UNAVAILABLE",
                "Service Unavailable",
            ),
            (
                ErrorKind::GatewayTimeout,
                504,
                true,
                "GATEWAY_TIMEOUT",
                "Gateway Timeout",
            ),
        ];

        for (kind, status, is_5xx, code, title) in cases {
            assert_eq!(kind.status_code(), status);
            assert_eq!(kind.is_server_error(), is_5xx);
            assert_eq!(kind.default_code(), code);
            assert_eq!(kind.default_title(), title);
        }
    }

    #[test]
    fn sanitize_server_problem_fields_preserves_02_behavior() {
        let params = vec![ProblemInvalidParam {
            name: "email".into(),
            reason: "must be valid".into(),
        }];

        let (d4, h4, p4) = sanitize_server_problem_fields(
            422,
            Some("invalid payload".into()),
            Some("check email format".into()),
            params.clone(),
            Some("unexpected server error"),
        );
        assert_eq!(d4.as_deref(), Some("invalid payload"));
        assert_eq!(h4.as_deref(), Some("check email format"));
        assert_eq!(p4, params);

        let (d5, h5, p5) = sanitize_server_problem_fields(
            500,
            Some("pool exhausted".into()),
            Some("restart db".into()),
            params.clone(),
            Some("internal server error"),
        );
        assert_eq!(d5.as_deref(), Some("internal server error"));
        assert_eq!(h5, None);
        assert!(p5.is_empty());

        let (d5_keep, h5_keep, p5_keep) = sanitize_server_problem_fields(
            503,
            Some("upstream unavailable".into()),
            Some("retry later".into()),
            params,
            None,
        );
        assert_eq!(d5_keep.as_deref(), Some("upstream unavailable"));
        assert_eq!(h5_keep, None);
        assert!(p5_keep.is_empty());
    }

    #[test]
    fn render_problem_golden_json_snapshots_for_mirror_and_non_mirror_policies() {
        // Profile A: legacy error mirror enabled, requestId disabled.
        let policy_mirror = ProblemPolicy::new("urn:alpha:problem:")
            .with_include_request_id(false)
            .with_legacy_error_mirror(true)
            .with_fallback_5xx_title("Internal server error");

        let mut val_errs = ValidationErrors::new();
        val_errs.push_with_allowed("seatType", "must be a known option", ["standard", "vip"]);
        let mut sub_errs = ValidationErrors::new();
        sub_errs.push("qty", "must be positive");
        val_errs.extend_prefixed("items[0]", sub_errs);
        assert_eq!(val_errs.len(), 2);

        let err_422 = val_errs
            .into_application_error("IDEMPOTENCY_KEY_REUSED", "Idempotency mismatch")
            .with_detail("payload digest differs")
            .with_hint("generate a fresh idempotency-key");
        let doc_422 = render_problem(
            &err_422,
            &TraceIds::new("corr-100").with_external_request_id("ext-ignored"),
            &policy_mirror,
        );
        let json_422 = serde_json::to_value(&doc_422).unwrap();
        assert_eq!(
            json_422,
            serde_json::json!({
                "type": "urn:alpha:problem:idempotency_key_reused",
                "title": "Idempotency mismatch",
                "status": 422,
                "code": "IDEMPOTENCY_KEY_REUSED",
                "correlationId": "corr-100",
                "detail": "payload digest differs",
                "hint": "generate a fresh idempotency-key",
                "invalidParams": [
                    {
                        "name": "seatType",
                        "reason": "must be a known option",
                        "allowedValues": ["standard", "vip"]
                    },
                    {
                        "name": "items[0].qty",
                        "reason": "must be positive"
                    }
                ],
                "error": {
                    "code": "idempotency_key_reused",
                    "message": "payload digest differs"
                }
            })
        );

        // When detail is absent, legacy mirror message falls back to title.
        let err_404 = ApplicationError::not_found("ITEM_MISSING", "Item not found");
        let doc_404 = render_problem(&err_404, &TraceIds::new("corr-101"), &policy_mirror);
        let json_404 = serde_json::to_value(&doc_404).unwrap();
        assert_eq!(
            json_404,
            serde_json::json!({
                "type": "urn:alpha:problem:item_missing",
                "title": "Item not found",
                "status": 404,
                "code": "ITEM_MISSING",
                "correlationId": "corr-101",
                "error": {
                    "code": "item_missing",
                    "message": "Item not found"
                }
            })
        );

        // Profile B: no legacy mirror, dynamic requestId enabled, explicit `type` override.
        let policy_modern = ProblemPolicy::new("urn:beta:problem:")
            .with_include_request_id(true)
            .with_legacy_error_mirror(false)
            .with_fallback_5xx_title("Service temporarily unable to complete request");

        let err_override = ApplicationError::bad_request("INVALID_QUERY", "Bad Request")
            .with_type("about:blank")
            .with_detail("missing cursor")
            .with_request_id();

        // Fallback to correlationId when external/explicit requestId absent.
        let doc_fallback =
            render_problem(&err_override, &TraceIds::new("corr-200"), &policy_modern);
        let json_fallback = serde_json::to_value(&doc_fallback).unwrap();
        assert_eq!(
            json_fallback,
            serde_json::json!({
                "type": "about:blank",
                "title": "Bad Request",
                "status": 400,
                "code": "INVALID_QUERY",
                "correlationId": "corr-200",
                "requestId": "corr-200",
                "detail": "missing cursor"
            })
        );

        // External requestId populates requestId even without per-error `.with_request_id()`.
        let err_plain = ApplicationError::conflict("STATE_CONFLICT", "Conflict");
        let doc_ext = render_problem(
            &err_plain,
            &TraceIds::new("corr-201").with_external_request_id("ext-req-7"),
            &policy_modern,
        );
        assert_eq!(doc_ext.request_id.as_deref(), Some("ext-req-7"));

        // Explicit requestId takes precedence over external and is never overwritten.
        let doc_explicit = render_problem(
            &err_override,
            &TraceIds::new("corr-202")
                .with_external_request_id("ext-req-7")
                .with_explicit_request_id("explicit-req-9"),
            &policy_modern,
        );
        assert_eq!(doc_explicit.request_id.as_deref(), Some("explicit-req-9"));

        // No external/explicit and no per-error fallback omits requestId.
        let doc_no_req = render_problem(&err_plain, &TraceIds::new("corr-203"), &policy_modern);
        assert_eq!(doc_no_req.request_id, None);
    }

    #[test]
    fn render_problem_fail_closed_5xx_vs_trusted_service_not_ready_and_corrupt_fact() {
        let policy = ProblemPolicy::new("urn:acme:problem:")
            .with_legacy_error_mirror(true)
            .with_fallback_5xx_title("Safe fallback title");
        let trace = TraceIds::new("corr-500");

        // Unknown 5xx (including dynamic 503 with forged code) must redact code/title/detail/type/source.
        for err in [
            ApplicationError::internal("LEAK_SQL", "postgres://user:pass@db")
                .with_detail("SELECT secret")
                .with_hint("fix db")
                .with_problem_type("urn:leak:sql")
                .with_invalid_parameter(InvalidParameter::new("k", "v"))
                .with_source(SensitiveCause),
            ApplicationError::bad_gateway("UPSTREAM_SECRET", "api-key=sk-123")
                .with_detail("raw upstream")
                .with_problem_type("urn:leak:gw"),
            ApplicationError::unavailable("SERVICE_NOT_READY", "dynamic secret host=10.0.0.1")
                .with_detail("redis auth failed"),
            ApplicationError::gateway_timeout("INTERNAL_TIMEOUT", "secret backend"),
        ] {
            let doc = render_problem(&err, &trace, &policy);
            assert!(doc.status >= 500);
            assert_eq!(doc.code, "INTERNAL_ERROR");
            assert_eq!(doc.title, "Safe fallback title");
            assert_eq!(doc.problem_type, "urn:acme:problem:internal_error");
            assert_eq!(doc.detail, None);
            assert_eq!(doc.hint, None);
            assert!(doc.invalid_params.is_empty());
            let mirror = doc.error.as_ref().unwrap();
            assert_eq!(mirror.code, "internal_error");
            assert_eq!(mirror.message, "Safe fallback title");
        }

        // Trusted static SERVICE_NOT_READY 503 exposes safe code + static title, strips detail/hint/type/source.
        let ready_err = ApplicationError::service_not_ready("Service not ready")
            .with_detail("pg pool warming on 10.1.2.3")
            .with_hint("check db")
            .with_problem_type("urn:should:be:ignored")
            .with_source(SensitiveCause);
        let ready_doc = render_problem(&ready_err, &trace, &policy);
        assert_eq!(
            serde_json::to_value(&ready_doc).unwrap(),
            serde_json::json!({
                "type": "urn:acme:problem:service_not_ready",
                "title": "Service not ready",
                "status": 503,
                "code": "SERVICE_NOT_READY",
                "correlationId": "corr-500",
                "error": {
                    "code": "service_not_ready",
                    "message": "Service not ready"
                }
            })
        );

        // Mutating title dynamically on service_not_ready reverts to fail-closed redaction!
        let mutated_ready =
            ApplicationError::service_not_ready("Service not ready").with_title("secret leak");
        let mutated_doc = render_problem(&mutated_ready, &trace, &policy);
        assert_eq!(mutated_doc.code, "INTERNAL_ERROR");
        assert_eq!(mutated_doc.title, "Safe fallback title");

        // CorruptFact exposes safe 500 corrupt_fact while hiding entity/field/reason/source.
        let corrupt: ApplicationError = CorruptFact::with_source(
            "ledger_entries",
            "amount_minor",
            "negative row id=secret-9",
            SensitiveCause,
        )
        .into();
        let corrupt_with_extra = corrupt
            .with_detail("raw row dump")
            .with_hint("inspect table")
            .with_problem_type("urn:leak:corrupt");
        let corrupt_doc = render_problem(&corrupt_with_extra, &trace, &policy);
        assert_eq!(
            serde_json::to_value(&corrupt_doc).unwrap(),
            serde_json::json!({
                "type": "urn:acme:problem:corrupt_fact",
                "title": "Data integrity error",
                "status": 500,
                "code": "corrupt_fact",
                "correlationId": "corr-500",
                "error": {
                    "code": "corrupt_fact",
                    "message": "Data integrity error"
                }
            })
        );

        // Status override cannot downgrade 5xx or CorruptFact below 500, and CorruptFact attached
        // to any error (even 4xx or 503 SERVICE_NOT_READY) renders fail-closed 500 corrupt_fact.
        let downgraded_500 =
            ApplicationError::internal("SECRET", "secret").with_status_override(400);
        assert_eq!(downgraded_500.status_code(), 500);
        assert_eq!(
            render_problem(&downgraded_500, &trace, &policy).code,
            "INTERNAL_ERROR"
        );

        let corrupt_in_4xx = ApplicationError::bad_request("BAD", "bad")
            .with_source(CorruptFact::new("accounts", "balance", "negative"));
        let corrupt_in_4xx_doc = render_problem(&corrupt_in_4xx, &trace, &policy);
        assert_eq!(corrupt_in_4xx_doc.status, 500);
        assert_eq!(corrupt_in_4xx_doc.code, "corrupt_fact");

        let from_def_ready = ApplicationError::from_definition(ErrorDefinition::SERVICE_NOT_READY)
            .with_detail("secret db host");
        let from_def_doc = render_problem(&from_def_ready, &trace, &policy);
        assert_eq!(from_def_doc.status, 503);
        assert_eq!(from_def_doc.code, "SERVICE_NOT_READY");
        assert_eq!(from_def_doc.detail, None);

        // Blank problem_type falls back to URN prefix; whitespace requestId values are ignored.
        let blank_type = ApplicationError::bad_request("BAD_PARAM", "Bad param")
            .with_problem_type("   ")
            .with_request_id();
        let blank_trace = TraceIds::new("corr-900")
            .with_external_request_id("   ")
            .with_explicit_request_id("\t");
        let blank_doc = render_problem(&blank_type, &blank_trace, &ProblemPolicy::new("urn:x:"));
        assert_eq!(blank_doc.problem_type, "urn:x:bad_param");
        assert_eq!(blank_doc.request_id.as_deref(), Some("corr-900"));

        // ValidationErrors::finish & From conversions.
        assert!(ValidationErrors::new().finish().is_ok());
        let mut non_empty = ValidationErrors::new();
        non_empty.push("email", "invalid");
        let app_val: ApplicationError = non_empty.finish().unwrap_err().into();
        assert_eq!(app_val.status_code(), 422);
        assert_eq!(app_val.invalid_parameters().len(), 1);
    }

    #[test]
    fn problem_alias_post_sanitization_projection_fail_closed_and_priority() {
        const ALIASES: &[ProblemAlias] = &[
            // Blank entries must be skipped safely.
            ProblemAlias::new("INTERNAL_ERROR", "   ", "Ignored blank code"),
            ProblemAlias::new("INTERNAL_ERROR", "ignored_blank_title", "  "),
            ProblemAlias::new("", "EMPTY_FROM", "Ignored"),
            // Sanitized 5xx projection.
            ProblemAlias::new("INTERNAL_ERROR", "internal_error", "Internal server error"),
            // Lower-priority duplicate for INTERNAL_ERROR must NOT win.
            ProblemAlias::new("INTERNAL_ERROR", "SECOND_WINS_NOT", "Should not match"),
            // Attempt to match raw un-sanitized 5xx codes must NEVER match.
            ProblemAlias::new("SQL_SECRET", "LEAKED_SQL", "Raw SQL leaked"),
            ProblemAlias::new("CORRUPT_FACT", "DOWNGRADED_CORRUPT", "Raw corrupt leaked"),
            // Two 403 external codes converge to one safe public code.
            ProblemAlias::new("ORIGIN_FORBIDDEN", "FORBIDDEN", "Access denied"),
            ProblemAlias::new("CSRF_INVALID", "FORBIDDEN", "Access denied"),
            // Chained alias must NOT apply twice (A -> B must NOT become C).
            ProblemAlias::new("STEP_A", "STEP_B", "Step B title"),
            ProblemAlias::new("STEP_B", "STEP_C", "Step C title"),
        ];

        let trace = TraceIds::new("corr-alias");
        let default_policy = ProblemPolicy::new("urn:acme:problem:").with_legacy_error_mirror(true);
        assert!(default_policy.aliases.is_empty());

        let aliased_policy = ProblemPolicy::new("urn:acme:problem:")
            .with_legacy_error_mirror(true)
            .with_fallback_5xx_title("Fallback title")
            .with_aliases(ALIASES);

        // 1. Default policy and unmatched alias keep original behavior.
        let unmatched = ApplicationError::not_found("ITEM_NOT_FOUND", "Item not found");
        assert_eq!(
            render_problem(&unmatched, &trace, &default_policy),
            render_problem(&unmatched, &trace, &aliased_policy)
        );

        // 2. Unknown 5xx is sanitized first -> matches INTERNAL_ERROR (never raw SQL_SECRET),
        // keeps status, strips detail/hint/type/invalidParams/source, and aligns type + mirror.
        let raw_500 = ApplicationError::internal("SQL_SECRET", "postgres://secret")
            .with_detail("SELECT password")
            .with_hint("fix query")
            .with_problem_type("urn:leak:sql")
            .with_invalid_parameter(InvalidParameter::new("k", "v"))
            .with_source(SensitiveCause);
        let doc_500 = render_problem(&raw_500, &trace, &aliased_policy);
        assert_eq!(
            serde_json::to_value(&doc_500).unwrap(),
            serde_json::json!({
                "type": "urn:acme:problem:internal_error",
                "title": "Internal server error",
                "status": 500,
                "code": "internal_error",
                "correlationId": "corr-alias",
                "error": {
                    "code": "internal_error",
                    "message": "Internal server error"
                }
            })
        );

        // 502 preserves status 502 while projecting sanitized INTERNAL_ERROR.
        let raw_502 = ApplicationError::bad_gateway("SQL_SECRET", "upstream host")
            .with_detail("secret upstream");
        let doc_502 = render_problem(&raw_502, &trace, &aliased_policy);
        assert_eq!(doc_502.status, 502);
        assert_eq!(doc_502.code, "internal_error");
        assert_eq!(doc_502.title, "Internal server error");
        assert_eq!(doc_502.detail, None);

        // 3. CorruptFact keeps 500 corrupt_fact fail-closed (neither CORRUPT_FACT nor INTERNAL_ERROR matches).
        let corrupt: ApplicationError =
            CorruptFact::with_source("ledger", "row", "secret", SensitiveCause).into();
        let corrupt_doc = render_problem(&corrupt, &trace, &aliased_policy);
        assert_eq!(corrupt_doc.status, 500);
        assert_eq!(corrupt_doc.code, "corrupt_fact");
        assert_eq!(corrupt_doc.title, "Data integrity error");
        assert_eq!(corrupt_doc.problem_type, "urn:acme:problem:corrupt_fact");
        assert_eq!(corrupt_doc.detail, None);

        // 4. Two 403 codes converge to one safe public code; auto type & mirror align with final code/title.
        let origin_403 = ApplicationError::forbidden("ORIGIN_FORBIDDEN", "Origin mismatch");
        let csrf_403 = ApplicationError::forbidden("CSRF_INVALID", "Bad CSRF token")
            .with_problem_type("about:blank");

        let origin_doc = render_problem(&origin_403, &trace, &aliased_policy);
        assert_eq!(origin_doc.status, 403);
        assert_eq!(origin_doc.code, "FORBIDDEN");
        assert_eq!(origin_doc.title, "Access denied");
        assert_eq!(origin_doc.problem_type, "urn:acme:problem:forbidden");
        assert_eq!(
            origin_doc.error.as_ref().unwrap(),
            &ProblemLegacyMirror {
                code: "forbidden".to_owned(),
                message: "Access denied".to_owned(),
            }
        );

        // Explicit 4xx `type` is preserved even when code/title are aliased.
        let csrf_doc = render_problem(&csrf_403, &trace, &aliased_policy);
        assert_eq!(csrf_doc.status, 403);
        assert_eq!(csrf_doc.code, "FORBIDDEN");
        assert_eq!(csrf_doc.title, "Access denied");
        assert_eq!(csrf_doc.problem_type, "about:blank");
        assert_eq!(csrf_doc.error.as_ref().unwrap().code, "forbidden");

        // 5. Single-pass mapping: STEP_A -> STEP_B (does NOT chain to STEP_C).
        let step_a = ApplicationError::bad_request("STEP_A", "Initial");
        let step_doc = render_problem(&step_a, &trace, &aliased_policy);
        assert_eq!(step_doc.code, "STEP_B");
        assert_eq!(step_doc.title, "Step B title");
        assert_eq!(step_doc.problem_type, "urn:acme:problem:step_b");
    }
}
