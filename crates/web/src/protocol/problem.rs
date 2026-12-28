//! Fail-closed RFC 9457 Problem Details rendering and HTTP status code projection for
//! [`svrkit_core::ApplicationError`].
//!
//! Security invariants:
//! - Unknown `5xx` responses fail closed, hiding original `code`, `title`, `detail`, `hint`,
//!   custom `type`, `invalidParams`, and `.source()`.
//! - Any [`svrkit_core::DataIntegrityError`] anywhere in the error chain unconditionally renders
//!   as `500` `"DATA_INTEGRITY_VIOLATION"` with static title `"Data integrity error"` and can
//!   never be downgraded below `500`.
//! - Trusted static [`ApplicationError::service_not_ready`] (`503 SERVICE_NOT_READY`) exposes only
//!   its static title when rendered as `503`, stripping `detail`, `hint`, `invalidParams`, custom
//!   `type`, and `.source()`.
//! - Internal (`5xx`) errors can never be downgraded below `500` via [`ProblemRenderOptions`].
//! - Static [`ProblemAlias`] rules execute at most once after fail-closed sanitization.

use std::borrow::Cow;

use http::StatusCode;
use serde::{Deserialize, Serialize};
use svrkit_core::{ApplicationError, ErrorExposure, ErrorKind, InvalidParameter};

/// Standard correlation identifier header name.
pub const HEADER_CORRELATION_ID: &str = "x-correlation-id";
/// Standard external/request identifier header name.
pub const HEADER_REQUEST_ID: &str = "x-request-id";
/// Standard RFC 9457 Problem Details media type.
pub const PROBLEM_JSON_CONTENT_TYPE: &str = "application/problem+json";

/// Maps a semantic [`ErrorKind`] to its canonical HTTP status code (`u16`).
#[must_use]
pub const fn kind_status_code(kind: ErrorKind) -> u16 {
    kind_http_status(kind).as_u16()
}

/// Maps a semantic [`ErrorKind`] to its canonical [`http::StatusCode`].
#[must_use]
pub const fn kind_http_status(kind: ErrorKind) -> StatusCode {
    match kind {
        ErrorKind::BadRequest => StatusCode::BAD_REQUEST,
        ErrorKind::Unauthenticated => StatusCode::UNAUTHORIZED,
        ErrorKind::Forbidden => StatusCode::FORBIDDEN,
        ErrorKind::NotFound => StatusCode::NOT_FOUND,
        ErrorKind::UnsupportedOperation => StatusCode::METHOD_NOT_ALLOWED,
        ErrorKind::Timeout => StatusCode::REQUEST_TIMEOUT,
        ErrorKind::Conflict => StatusCode::CONFLICT,
        ErrorKind::PreconditionFailed => StatusCode::PRECONDITION_FAILED,
        ErrorKind::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        ErrorKind::UnsupportedMediaType => StatusCode::UNSUPPORTED_MEDIA_TYPE,
        ErrorKind::Validation => StatusCode::UNPROCESSABLE_ENTITY,
        ErrorKind::PreconditionRequired => StatusCode::PRECONDITION_REQUIRED,
        ErrorKind::RateLimited => StatusCode::TOO_MANY_REQUESTS,
        ErrorKind::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        ErrorKind::BadGateway => StatusCode::BAD_GATEWAY,
        ErrorKind::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        ErrorKind::GatewayTimeout => StatusCode::GATEWAY_TIMEOUT,
    }
}

/// Resolves the canonical HTTP status code (`u16`) for an [`ApplicationError`].
///
/// Any error carrying a [`svrkit_core::DataIntegrityError`] anywhere in its `.source()` chain
/// unconditionally maps to `500` regardless of its outer [`ErrorKind`].
#[must_use]
pub fn status_code(err: &ApplicationError) -> u16 {
    http_status(err).as_u16()
}

/// Resolves the canonical [`http::StatusCode`] for an [`ApplicationError`].
#[must_use]
pub fn http_status(err: &ApplicationError) -> StatusCode {
    if err.is_corrupt_fact() {
        return StatusCode::INTERNAL_SERVER_ERROR;
    }
    kind_http_status(err.kind())
}

/// Resolves an optional HTTP status override safely against `err`.
///
/// - [`svrkit_core::DataIntegrityError`] errors are always locked to `500`.
/// - Values outside `400..=599` are ignored.
/// - Internal (`5xx`) errors can never be downgraded below `500`.
#[must_use]
pub fn resolve_status_code(err: &ApplicationError, status_override: Option<u16>) -> u16 {
    if err.is_corrupt_fact() {
        return 500;
    }
    let base = kind_status_code(err.kind());
    let Some(candidate) = status_override else {
        return base;
    };
    if !(400..=599).contains(&candidate) {
        return base;
    }
    if err.is_internal() && candidate < 500 {
        return base;
    }
    candidate
}

/// Request correlation and request identifiers passed into [`render_problem`] and
/// [`render_problem_with_options`].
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

/// Value-typed rendering policy controlling RFC 9457 [`ProblemDetails`] shape per application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProblemPolicy {
    urn_prefix: Cow<'static, str>,
    include_request_id: bool,
    fallback_5xx_title: Cow<'static, str>,
    aliases: &'static [ProblemAlias],
}

impl Default for ProblemPolicy {
    fn default() -> Self {
        Self {
            urn_prefix: Cow::Borrowed("urn:problem:"),
            include_request_id: true,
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
    pub fn with_fallback_5xx_title(mut self, title: impl Into<Cow<'static, str>>) -> Self {
        self.fallback_5xx_title = title.into();
        self
    }

    /// Configures static post-sanitization error code aliases applied at most once
    /// in slice priority order.
    #[must_use]
    pub const fn with_aliases(mut self, aliases: &'static [ProblemAlias]) -> Self {
        self.aliases = aliases;
        self
    }

    /// Returns the configured RFC 9457 problem type URN prefix.
    #[must_use]
    pub fn urn_prefix(&self) -> &str {
        self.urn_prefix.as_ref()
    }

    /// Returns whether `requestId` is included in rendered problem details.
    #[must_use]
    pub const fn include_request_id(&self) -> bool {
        self.include_request_id
    }

    /// Returns the fail-closed fallback title used for redacted `5xx` responses.
    #[must_use]
    pub fn fallback_5xx_title(&self) -> &str {
        self.fallback_5xx_title.as_ref()
    }

    /// Returns the configured static post-sanitization error code aliases.
    #[must_use]
    pub const fn aliases(&self) -> &'static [ProblemAlias] {
        self.aliases
    }
}

/// Safe per-response HTTP Problem Details overrides passed to [`render_problem_with_options`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProblemRenderOptions {
    pub status_override: Option<u16>,
    pub problem_type: Option<Cow<'static, str>>,
    pub include_request_id_fallback: bool,
}

impl ProblemRenderOptions {
    /// Creates default [`ProblemRenderOptions`] with no status/type override and no `requestId`
    /// fallback to `correlationId`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            status_override: None,
            problem_type: None,
            include_request_id_fallback: false,
        }
    }

    /// Overrides the rendered HTTP status code when permitted by fail-closed safety rules.
    #[must_use]
    pub const fn with_status_override(mut self, status: u16) -> Self {
        self.status_override = Some(status);
        self
    }

    /// Overrides the RFC 9457 `type` URI (e.g. `"about:blank"` or a custom URN) for public `4xx`
    /// responses. Ignored for `5xx` and [`svrkit_core::DataIntegrityError`] responses.
    #[must_use]
    pub fn with_problem_type(mut self, problem_type: impl Into<Cow<'static, str>>) -> Self {
        self.problem_type = Some(problem_type.into());
        self
    }

    /// Controls whether `requestId` falls back to `correlationId` when
    /// [`ProblemPolicy::include_request_id`] is enabled and neither explicit nor external request
    /// IDs are provided.
    #[must_use]
    pub const fn with_request_id_fallback(mut self, include: bool) -> Self {
        self.include_request_id_fallback = include;
        self
    }
}

/// Serialized RFC 9457 Problem Details document produced by [`render_problem`] and
/// [`render_problem_with_options`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ProblemDetails {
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
}

impl ProblemDetails {
    /// Returns the HTTP [`StatusCode`] corresponding to `self.status`, falling back to `500`.
    #[must_use]
    pub fn http_status(&self) -> StatusCode {
        StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
    }
}

fn non_empty_trimmed(opt: Option<&str>) -> Option<String> {
    opt.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Pure RFC 9457 renderer translating an [`ApplicationError`] into a fail-closed
/// [`ProblemDetails`] according to `trace_ids` and `policy`.
///
/// # Examples
///
/// ```
/// use svrkit_core::ApplicationError;
/// use svrkit_web::protocol::{ProblemPolicy, TraceIds, render_problem};
///
/// let err = ApplicationError::internal("SQL_PANIC", "db host=10.0.0.5")
///     .with_detail("password=super-secret");
/// let policy = ProblemPolicy::new("urn:acme:problem:")
///     .with_include_request_id(false);
/// let doc = render_problem(&err, &TraceIds::new("corr-1"), &policy);
///
/// assert_eq!(doc.status, 500);
/// assert_eq!(doc.code, "INTERNAL_ERROR");
/// assert_eq!(doc.problem_type, "urn:acme:problem:internal_error");
/// assert_eq!(doc.detail, None);
/// assert_eq!(doc.request_id, None);
/// ```
#[must_use]
pub fn render_problem(
    err: &ApplicationError,
    trace_ids: &TraceIds,
    policy: &ProblemPolicy,
) -> ProblemDetails {
    render_problem_with_options(err, trace_ids, policy, &ProblemRenderOptions::new())
}

/// Pure RFC 9457 renderer supporting safe per-response HTTP overrides via [`ProblemRenderOptions`].
#[must_use]
pub fn render_problem_with_options(
    err: &ApplicationError,
    trace_ids: &TraceIds,
    policy: &ProblemPolicy,
    options: &ProblemRenderOptions,
) -> ProblemDetails {
    let request_id = if policy.include_request_id {
        non_empty_trimmed(trace_ids.explicit_request_id.as_deref())
            .or_else(|| non_empty_trimmed(trace_ids.external_request_id.as_deref()))
            .or_else(|| {
                options
                    .include_request_id_fallback
                    .then(|| non_empty_trimmed(Some(&trace_ids.correlation_id)))
                    .flatten()
            })
    } else {
        None
    };

    let exposure = err.exposure();
    let status = resolve_status_code(err, options.status_override);

    let (status, mut code, mut title, explicit_type, detail, hint, invalid_params) = match exposure
    {
        ErrorExposure::CorruptFact => (
            500,
            "DATA_INTEGRITY_VIOLATION".to_owned(),
            "Data integrity error".to_owned(),
            None,
            None,
            None,
            Vec::new(),
        ),
        ErrorExposure::ServiceNotReady if status == 503 => (
            503,
            "SERVICE_NOT_READY".to_owned(),
            err.title().to_owned(),
            None,
            None,
            None,
            Vec::new(),
        ),
        ErrorExposure::RedactedInternal | ErrorExposure::ServiceNotReady => (
            status,
            "INTERNAL_ERROR".to_owned(),
            policy.fallback_5xx_title.as_ref().to_owned(),
            None,
            None,
            None,
            Vec::new(),
        ),
        ErrorExposure::Public if status >= 500 => (
            status,
            "INTERNAL_ERROR".to_owned(),
            policy.fallback_5xx_title.as_ref().to_owned(),
            None,
            None,
            None,
            Vec::new(),
        ),
        ErrorExposure::Public => (
            status,
            err.code().to_owned(),
            err.title().to_owned(),
            non_empty_trimmed(options.problem_type.as_deref()),
            err.detail().map(str::to_owned),
            err.hint().map(str::to_owned),
            err.invalid_parameters().to_vec(),
        ),
    };

    if exposure != ErrorExposure::CorruptFact
        && let Some(alias) = policy.aliases.iter().find(|alias| {
            !alias.from_code.is_empty()
                && alias.from_code == code
                && !alias.to_code.trim().is_empty()
                && !alias.title.trim().is_empty()
        })
    {
        code = alias.to_code.trim().to_owned();
        title = alias.title.trim().to_owned();
    }

    let problem_type = explicit_type
        .unwrap_or_else(|| format!("{}{}", policy.urn_prefix, code.to_ascii_lowercase()));

    ProblemDetails {
        problem_type,
        title,
        status,
        code,
        correlation_id: trace_ids.correlation_id.clone(),
        request_id,
        detail,
        hint,
        invalid_params,
    }
}

#[cfg(test)]
mod tests {
    use svrkit_core::{DataIntegrityError, ErrorDefinition, ValidationErrors};

    use super::*;

    #[derive(Debug, thiserror::Error)]
    #[error("db password=secret-pass")]
    struct SensitiveCause;

    #[test]
    fn error_kind_and_application_error_status_mapping() {
        let cases = [
            (ErrorKind::BadRequest, 400),
            (ErrorKind::Unauthenticated, 401),
            (ErrorKind::Forbidden, 403),
            (ErrorKind::NotFound, 404),
            (ErrorKind::UnsupportedOperation, 405),
            (ErrorKind::Timeout, 408),
            (ErrorKind::Conflict, 409),
            (ErrorKind::PreconditionFailed, 412),
            (ErrorKind::PayloadTooLarge, 413),
            (ErrorKind::UnsupportedMediaType, 415),
            (ErrorKind::Validation, 422),
            (ErrorKind::PreconditionRequired, 428),
            (ErrorKind::RateLimited, 429),
            (ErrorKind::Internal, 500),
            (ErrorKind::BadGateway, 502),
            (ErrorKind::Unavailable, 503),
            (ErrorKind::GatewayTimeout, 504),
        ];

        for (kind, expected_status) in cases {
            assert_eq!(kind_status_code(kind), expected_status);
            assert_eq!(kind_http_status(kind).as_u16(), expected_status);
            let err = ApplicationError::new(kind, kind.default_code(), kind.default_title());
            assert_eq!(status_code(&err), expected_status);
            assert_eq!(http_status(&err).as_u16(), expected_status);
        }

        let corrupt_in_4xx = ApplicationError::bad_request("BAD", "bad")
            .with_source(DataIntegrityError::new("accounts", "balance", "negative"));
        assert_eq!(status_code(&corrupt_in_4xx), 500);
        assert_eq!(resolve_status_code(&corrupt_in_4xx, Some(400)), 500);
    }

    #[test]
    fn render_problem_golden_json_snapshots() {
        let policy_no_req = ProblemPolicy::new("urn:alpha:problem:")
            .with_include_request_id(false)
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
            &policy_no_req,
        );
        assert_eq!(doc_422.http_status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            serde_json::to_value(&doc_422).unwrap(),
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
                ]
            })
        );

        let policy_modern = ProblemPolicy::new("urn:beta:problem:")
            .with_include_request_id(true)
            .with_fallback_5xx_title("Service temporarily unable to complete request");

        let err_override = ApplicationError::bad_request("INVALID_QUERY", "Bad Request")
            .with_detail("missing cursor");
        let opts_override = ProblemRenderOptions::new()
            .with_problem_type("about:blank")
            .with_request_id_fallback(true);

        let doc_fallback = render_problem_with_options(
            &err_override,
            &TraceIds::new("corr-200"),
            &policy_modern,
            &opts_override,
        );
        assert_eq!(
            serde_json::to_value(&doc_fallback).unwrap(),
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
    }

    #[test]
    fn render_problem_fail_closed_5xx_vs_trusted_service_not_ready_and_data_integrity() {
        let policy =
            ProblemPolicy::new("urn:acme:problem:").with_fallback_5xx_title("Safe fallback title");
        let trace = TraceIds::new("corr-500");
        let leak_opts = ProblemRenderOptions::new().with_problem_type("urn:leak:override");

        for err in [
            ApplicationError::internal("LEAK_SQL", "postgres://user:pass@db")
                .with_detail("SELECT secret")
                .with_hint("fix db")
                .with_invalid_parameter(InvalidParameter::new("k", "v"))
                .with_source(SensitiveCause),
            ApplicationError::bad_gateway("UPSTREAM_SECRET", "api-key=sk-123")
                .with_detail("raw upstream"),
            ApplicationError::unavailable("SERVICE_NOT_READY", "dynamic secret host=10.0.0.1")
                .with_detail("redis auth failed"),
            ApplicationError::gateway_timeout("INTERNAL_TIMEOUT", "secret backend"),
        ] {
            let doc = render_problem_with_options(&err, &trace, &policy, &leak_opts);
            assert!(doc.status >= 500);
            assert_eq!(doc.code, "INTERNAL_ERROR");
            assert_eq!(doc.title, "Safe fallback title");
            assert_eq!(doc.problem_type, "urn:acme:problem:internal_error");
            assert_eq!(doc.detail, None);
            assert_eq!(doc.hint, None);
            assert!(doc.invalid_params.is_empty());
        }

        let ready_err = ApplicationError::service_not_ready("Service not ready")
            .with_detail("pg pool warming on 10.1.2.3")
            .with_source(SensitiveCause);
        let ready_doc = render_problem_with_options(&ready_err, &trace, &policy, &leak_opts);
        assert_eq!(
            serde_json::to_value(&ready_doc).unwrap(),
            serde_json::json!({
                "type": "urn:acme:problem:service_not_ready",
                "title": "Service not ready",
                "status": 503,
                "code": "SERVICE_NOT_READY",
                "correlationId": "corr-500"
            })
        );

        let corrupt: ApplicationError = DataIntegrityError::with_source(
            "ledger_entries",
            "amount_minor",
            "negative row id=secret-9",
            SensitiveCause,
        )
        .into();
        let corrupt_doc = render_problem_with_options(
            &corrupt.with_detail("raw row dump"),
            &trace,
            &policy,
            &leak_opts,
        );
        assert_eq!(
            serde_json::to_value(&corrupt_doc).unwrap(),
            serde_json::json!({
                "type": "urn:acme:problem:data_integrity_violation",
                "title": "Data integrity error",
                "status": 500,
                "code": "DATA_INTEGRITY_VIOLATION",
                "correlationId": "corr-500"
            })
        );

        let from_def_ready = ApplicationError::from_definition(ErrorDefinition::SERVICE_NOT_READY)
            .with_detail("secret db host");
        let from_def_doc = render_problem(&from_def_ready, &trace, &policy);
        assert_eq!(from_def_doc.status, 503);
        assert_eq!(from_def_doc.code, "SERVICE_NOT_READY");
        assert_eq!(from_def_doc.detail, None);
    }

    #[test]
    fn problem_alias_post_sanitization_projection_fail_closed_and_priority() {
        const ALIASES: &[ProblemAlias] = &[
            ProblemAlias::new("INTERNAL_ERROR", "   ", "Ignored blank code"),
            ProblemAlias::new("INTERNAL_ERROR", "ignored_blank_title", "  "),
            ProblemAlias::new("", "EMPTY_FROM", "Ignored"),
            ProblemAlias::new("INTERNAL_ERROR", "internal_error", "Internal server error"),
            ProblemAlias::new("INTERNAL_ERROR", "SECOND_WINS_NOT", "Should not match"),
            ProblemAlias::new("SQL_SECRET", "LEAKED_SQL", "Raw SQL leaked"),
            ProblemAlias::new(
                "DATA_INTEGRITY_VIOLATION",
                "DOWNGRADED_CORRUPT",
                "Raw corrupt leaked",
            ),
            ProblemAlias::new("ORIGIN_FORBIDDEN", "FORBIDDEN", "Access denied"),
            ProblemAlias::new("STEP_A", "STEP_B", "Step B title"),
            ProblemAlias::new("STEP_B", "STEP_C", "Step C title"),
        ];

        let trace = TraceIds::new("corr-alias");
        let aliased_policy = ProblemPolicy::new("urn:acme:problem:")
            .with_fallback_5xx_title("Fallback title")
            .with_aliases(ALIASES);

        let raw_500 = ApplicationError::internal("SQL_SECRET", "postgres://secret")
            .with_detail("SELECT password")
            .with_source(SensitiveCause);
        let doc_500 = render_problem(&raw_500, &trace, &aliased_policy);
        assert_eq!(doc_500.code, "internal_error");
        assert_eq!(doc_500.title, "Internal server error");

        // DataIntegrityError stays fail-closed DATA_INTEGRITY_VIOLATION even if aliased!
        let corrupt: ApplicationError =
            DataIntegrityError::with_source("ledger", "row", "secret", SensitiveCause).into();
        let corrupt_doc = render_problem(&corrupt, &trace, &aliased_policy);
        assert_eq!(corrupt_doc.status, 500);
        assert_eq!(corrupt_doc.code, "DATA_INTEGRITY_VIOLATION");
        assert_eq!(
            corrupt_doc.problem_type,
            "urn:acme:problem:data_integrity_violation"
        );

        let step_doc = render_problem(
            &ApplicationError::bad_request("STEP_A", "Initial"),
            &trace,
            &aliased_policy,
        );
        assert_eq!(step_doc.code, "STEP_B");
    }

    #[cfg(feature = "utoipa")]
    #[test]
    fn problem_details_and_core_types_generate_utoipa_schemas() {
        use svrkit_core::{CursorPage, EpochMs, Id, NumberedPage, PageLimit, SymbolId};
        use utoipa::PartialSchema as _;

        struct DemoTag;
        type DemoId = Id<DemoTag>;

        let problem_schema = serde_json::to_value(ProblemDetails::schema()).expect("serialize");
        assert!(
            problem_schema
                .pointer("/properties/correlationId")
                .is_some()
        );
        let id_schema = serde_json::to_value(DemoId::schema()).expect("id schema");
        assert_eq!(
            id_schema.get("format").and_then(|v| v.as_str()),
            Some("uuid")
        );
        let sym_schema = serde_json::to_value(SymbolId::schema()).expect("sym schema");
        assert_eq!(
            sym_schema.get("maxLength").and_then(|v| v.as_u64()),
            Some(128)
        );
        let ms_schema = serde_json::to_value(EpochMs::schema()).expect("ms schema");
        assert_eq!(
            ms_schema.get("type").and_then(|v| v.as_str()),
            Some("integer")
        );
        let limit_schema = serde_json::to_value(PageLimit::schema()).expect("limit schema");
        assert_eq!(
            limit_schema.get("minimum").and_then(|v| v.as_u64()),
            Some(1)
        );
        let cursor_page = serde_json::to_value(CursorPage::<DemoId, String>::schema()).expect("cp");
        assert!(cursor_page.pointer("/properties/nextCursor").is_some());
        let numbered_page = serde_json::to_value(NumberedPage::<DemoId>::schema()).expect("np");
        assert!(numbered_page.pointer("/properties/totalPages").is_some());
    }

    #[cfg(feature = "schemars")]
    #[test]
    fn problem_details_and_core_types_generate_schemars_json_schemas() {
        use schemars::schema_for;
        use svrkit_core::{CursorPage, EpochMs, Id, NumberedPage, PageLimit, SymbolId};

        struct DemoTag;
        type DemoId = Id<DemoTag>;

        let root = serde_json::to_value(schema_for!(ProblemDetails)).expect("problem schema");
        assert!(root.pointer("/properties/correlationId").is_some());
        let id = serde_json::to_value(schema_for!(DemoId)).expect("id schema");
        assert_eq!(id.get("format").and_then(|v| v.as_str()), Some("uuid"));
        let sym = serde_json::to_value(schema_for!(SymbolId)).expect("sym schema");
        assert_eq!(sym.get("maxLength").and_then(|v| v.as_u64()), Some(128));
        let ms = serde_json::to_value(schema_for!(EpochMs)).expect("ms schema");
        assert_eq!(ms.get("type").and_then(|v| v.as_str()), Some("integer"));
        let limit = serde_json::to_value(schema_for!(PageLimit)).expect("limit schema");
        assert_eq!(limit.get("type").and_then(|v| v.as_str()), Some("integer"));
        let cp = serde_json::to_value(schema_for!(CursorPage<DemoId, String>)).expect("cp");
        assert!(cp.pointer("/properties/nextCursor").is_some());
        let np = serde_json::to_value(schema_for!(NumberedPage<DemoId>)).expect("np");
        assert!(np.pointer("/properties/totalPages").is_some());
    }
}
