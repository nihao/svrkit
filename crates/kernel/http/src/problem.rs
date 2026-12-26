//! Fail-closed RFC 9457 Problem Details rendering and HTTP status code projection for
//! [`svrkit_core::ApplicationError`].
//!
//! Security invariants:
//! - Unknown `5xx` responses fail closed, hiding original `code`, `title`, `detail`, `hint`,
//!   custom `type`, `invalidParams`, and `.source()`.
//! - Any [`svrkit_core::DataIntegrityError`] anywhere in the error chain unconditionally renders
//!   as `500` `"corrupt_fact"` with static title `"Data integrity error"` and can never be
//!   downgraded below `500`.
//! - Trusted static [`ApplicationError::service_not_ready`] (`503 SERVICE_NOT_READY`) exposes only
//!   its static title when rendered as `503`, stripping `detail`, `hint`, `invalidParams`, custom
//!   `type`, and `.source()`.
//! - Internal (`5xx`) errors can never be downgraded below `500` via [`ProblemRenderOptions`].
//! - Static [`ProblemAlias`] rules execute at most once after fail-closed sanitization.

use std::borrow::Cow;

use serde::{Deserialize, Serialize};
use svrkit_core::{ApplicationError, ErrorExposure, ErrorKind, InvalidParameter};

/// Maps a semantic [`ErrorKind`] to its canonical HTTP status code.
#[must_use]
pub const fn kind_status_code(kind: ErrorKind) -> u16 {
    match kind {
        ErrorKind::BadRequest => 400,
        ErrorKind::Unauthenticated => 401,
        ErrorKind::Forbidden => 403,
        ErrorKind::NotFound => 404,
        ErrorKind::UnsupportedOperation => 405,
        ErrorKind::Timeout => 408,
        ErrorKind::Conflict => 409,
        ErrorKind::PreconditionFailed => 412,
        ErrorKind::PayloadTooLarge => 413,
        ErrorKind::UnsupportedMediaType => 415,
        ErrorKind::Validation => 422,
        ErrorKind::PreconditionRequired => 428,
        ErrorKind::RateLimited => 429,
        ErrorKind::Internal => 500,
        ErrorKind::BadGateway => 502,
        ErrorKind::Unavailable => 503,
        ErrorKind::GatewayTimeout => 504,
    }
}

/// Resolves the canonical HTTP status code for an [`ApplicationError`].
///
/// Any error carrying a [`svrkit_core::DataIntegrityError`] anywhere in its `.source()` chain
/// unconditionally maps to `500` regardless of its outer [`ErrorKind`].
#[must_use]
pub fn status_code(err: &ApplicationError) -> u16 {
    if err.is_corrupt_fact() {
        return 500;
    }
    kind_status_code(err.kind())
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

/// Structured invalid-parameter entry for RFC 9457 Problem Details validation responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ProblemInvalidParam {
    pub name: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_values: Vec<String>,
}

impl From<InvalidParameter> for ProblemInvalidParam {
    fn from(param: InvalidParameter) -> Self {
        Self {
            name: param.name.into_owned(),
            reason: param.reason.into_owned(),
            allowed_values: param.allowed_values,
        }
    }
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

/// Safe per-response HTTP Problem Details overrides passed to [`render_problem_with_options`].
///
/// Designed for HTTP adapters such as `ApiError` (for example overriding a `408` timeout to `504`
/// or supplying an explicit `4xx` RFC 9457 `type` URI):
/// - `status_override` outside `400..=599` is ignored.
/// - Internal (`5xx`) and [`svrkit_core::DataIntegrityError`] errors can never be downgraded below
///   `500` or exposed through `problem_type`.
/// - Promoting a `4xx` error to a `5xx` status via `status_override` applies full fail-closed `5xx`
///   sanitization.
/// - Changing a trusted `503 SERVICE_NOT_READY` status away from `503` reverts to fail-closed `5xx`
///   sanitization.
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

/// Optional legacy `{ "code": "<lowercase>", "message": "<detail or title>" }` mirror object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ProblemLegacyMirror {
    pub code: String,
    pub message: String,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ProblemLegacyMirror>,
}

fn non_empty_trimmed(opt: Option<&str>) -> Option<String> {
    opt.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Pure RFC 9457 renderer translating an [`ApplicationError`] into a fail-closed
/// [`ProblemDetails`] according to `trace_ids` and `policy`.
///
/// - Unknown `5xx` errors never expose original `code`, `title`, `detail`, `hint`, `type`,
///   `invalidParams`, or `.source()`.
/// - Trusted static [`ApplicationError::service_not_ready`] (`503 SERVICE_NOT_READY`) and
///   [`svrkit_core::DataIntegrityError`] (`500 corrupt_fact`) emit only their safe static code and
///   title, still stripping `detail`, `hint`, `invalidParams`, custom `type`, and `.source()`.
///
/// # Examples
///
/// ```
/// use svrkit_core::ApplicationError;
/// use svrkit_http::{ProblemPolicy, TraceIds, render_problem};
///
/// let err = ApplicationError::internal("SQL_PANIC", "db host=10.0.0.5")
///     .with_detail("password=super-secret");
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
) -> ProblemDetails {
    render_problem_with_options(err, trace_ids, policy, &ProblemRenderOptions::new())
}

/// Pure RFC 9457 renderer supporting safe per-response HTTP overrides via [`ProblemRenderOptions`].
///
/// Enforces the same fail-closed guarantees as [`render_problem`]: `5xx` and
/// [`svrkit_core::DataIntegrityError`] errors cannot be downgraded or leaked via custom status or
/// `type` overrides, and promoting a `4xx` error to a `5xx` status (such as `408` -> `504`) applies
/// full `5xx` redaction.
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
            "corrupt_fact".to_owned(),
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
        error,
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
            let err = ApplicationError::new(kind, kind.default_code(), kind.default_title());
            assert_eq!(status_code(&err), expected_status);
        }

        // Corrupt fact in a 4xx source chain forces status_code() to 500.
        let corrupt_in_4xx = ApplicationError::bad_request("BAD", "bad")
            .with_source(DataIntegrityError::new("accounts", "balance", "negative"));
        assert_eq!(status_code(&corrupt_in_4xx), 500);
        assert_eq!(resolve_status_code(&corrupt_in_4xx, Some(400)), 500);

        // ProblemInvalidParam conversion from InvalidParameter.
        let param = InvalidParameter::new("email", "must be valid");
        let legacy: ProblemInvalidParam = param.into();
        assert_eq!(
            legacy,
            ProblemInvalidParam {
                name: "email".into(),
                reason: "must be valid".into(),
                allowed_values: Vec::new(),
            }
        );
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
            .with_detail("missing cursor");
        let opts_override = ProblemRenderOptions::new()
            .with_problem_type("about:blank")
            .with_request_id_fallback(true);

        // Fallback to correlationId when external/explicit requestId absent.
        let doc_fallback = render_problem_with_options(
            &err_override,
            &TraceIds::new("corr-200"),
            &policy_modern,
            &opts_override,
        );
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

        // External requestId populates requestId even without fallback option.
        let err_plain = ApplicationError::conflict("STATE_CONFLICT", "Conflict");
        let doc_ext = render_problem(
            &err_plain,
            &TraceIds::new("corr-201").with_external_request_id("ext-req-7"),
            &policy_modern,
        );
        assert_eq!(doc_ext.request_id.as_deref(), Some("ext-req-7"));

        // Explicit requestId takes precedence over external and is never overwritten.
        let doc_explicit = render_problem_with_options(
            &err_override,
            &TraceIds::new("corr-202")
                .with_external_request_id("ext-req-7")
                .with_explicit_request_id("explicit-req-9"),
            &policy_modern,
            &opts_override,
        );
        assert_eq!(doc_explicit.request_id.as_deref(), Some("explicit-req-9"));

        // No external/explicit and no fallback omits requestId.
        let doc_no_req = render_problem(&err_plain, &TraceIds::new("corr-203"), &policy_modern);
        assert_eq!(doc_no_req.request_id, None);
    }

    #[test]
    fn render_problem_fail_closed_5xx_vs_trusted_service_not_ready_and_corrupt_fact() {
        let policy = ProblemPolicy::new("urn:acme:problem:")
            .with_legacy_error_mirror(true)
            .with_fallback_5xx_title("Safe fallback title");
        let trace = TraceIds::new("corr-500");
        let leak_opts = ProblemRenderOptions::new().with_problem_type("urn:leak:override");

        // Unknown 5xx (including dynamic 503 with forged code) must redact code/title/detail/type/source.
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
            let mirror = doc.error.as_ref().unwrap();
            assert_eq!(mirror.code, "internal_error");
            assert_eq!(mirror.message, "Safe fallback title");
        }

        // Trusted static SERVICE_NOT_READY 503 exposes safe code + static title, strips detail/hint/type/source.
        let ready_err = ApplicationError::service_not_ready("Service not ready")
            .with_detail("pg pool warming on 10.1.2.3")
            .with_hint("check db")
            .with_source(SensitiveCause);
        let ready_doc = render_problem_with_options(&ready_err, &trace, &policy, &leak_opts);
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

        // Overriding SERVICE_NOT_READY to another 5xx (e.g. 500) drops static whitelist -> fail-closed.
        let ready_as_500 = render_problem_with_options(
            &ready_err,
            &trace,
            &policy,
            &ProblemRenderOptions::new().with_status_override(500),
        );
        assert_eq!(ready_as_500.status, 500);
        assert_eq!(ready_as_500.code, "INTERNAL_ERROR");
        assert_eq!(ready_as_500.title, "Safe fallback title");

        // Mutating title dynamically on service_not_ready reverts to fail-closed redaction.
        let mutated_ready =
            ApplicationError::service_not_ready("Service not ready").with_title("secret leak");
        let mutated_doc = render_problem(&mutated_ready, &trace, &policy);
        assert_eq!(mutated_doc.code, "INTERNAL_ERROR");
        assert_eq!(mutated_doc.title, "Safe fallback title");

        // DataIntegrityError exposes safe 500 corrupt_fact while hiding entity/field/reason/source.
        let corrupt: ApplicationError = DataIntegrityError::with_source(
            "ledger_entries",
            "amount_minor",
            "negative row id=secret-9",
            SensitiveCause,
        )
        .into();
        let corrupt_with_extra = corrupt
            .with_detail("raw row dump")
            .with_hint("inspect table");
        let corrupt_doc =
            render_problem_with_options(&corrupt_with_extra, &trace, &policy, &leak_opts);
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

        // Status override cannot downgrade 5xx or DataIntegrityError below 500, and out-of-range
        // status overrides are ignored.
        let internal_err = ApplicationError::internal("SECRET", "secret").with_detail("hidden");
        let downgrade_attempt = render_problem_with_options(
            &internal_err,
            &trace,
            &policy,
            &ProblemRenderOptions::new()
                .with_status_override(400)
                .with_problem_type("urn:leak:downgrade"),
        );
        assert_eq!(downgrade_attempt.status, 500);
        assert_eq!(downgrade_attempt.code, "INTERNAL_ERROR");
        assert_eq!(downgrade_attempt.detail, None);
        assert_eq!(
            downgrade_attempt.problem_type,
            "urn:acme:problem:internal_error"
        );

        assert_eq!(resolve_status_code(&internal_err, Some(200)), 500);
        assert_eq!(resolve_status_code(&internal_err, Some(600)), 500);

        // Promoting 408 Timeout to 504 applies full fail-closed 5xx redaction!
        let timeout_408 = ApplicationError::timeout("REQUEST_TIMEOUT", "Request Timeout")
            .with_detail("handler exceeded 15s")
            .with_hint("retry later");
        let timeout_default_doc = render_problem(&timeout_408, &trace, &policy);
        assert_eq!(timeout_default_doc.status, 408);
        assert_eq!(timeout_default_doc.code, "REQUEST_TIMEOUT");
        assert_eq!(
            timeout_default_doc.detail.as_deref(),
            Some("handler exceeded 15s")
        );

        let timeout_504_doc = render_problem_with_options(
            &timeout_408,
            &trace,
            &policy,
            &ProblemRenderOptions::new()
                .with_status_override(504)
                .with_problem_type("urn:should:not:leak"),
        );
        assert_eq!(timeout_504_doc.status, 504);
        assert_eq!(timeout_504_doc.code, "INTERNAL_ERROR");
        assert_eq!(timeout_504_doc.title, "Safe fallback title");
        assert_eq!(timeout_504_doc.detail, None);
        assert_eq!(timeout_504_doc.hint, None);
        assert_eq!(
            timeout_504_doc.problem_type,
            "urn:acme:problem:internal_error"
        );

        // DataIntegrityError attached to any error (even 4xx or 503 SERVICE_NOT_READY) renders fail-closed 500 corrupt_fact.
        let corrupt_in_4xx = ApplicationError::bad_request("BAD", "bad")
            .with_source(DataIntegrityError::new("accounts", "balance", "negative"));
        let corrupt_in_4xx_doc = render_problem_with_options(
            &corrupt_in_4xx,
            &trace,
            &policy,
            &ProblemRenderOptions::new().with_status_override(400),
        );
        assert_eq!(corrupt_in_4xx_doc.status, 500);
        assert_eq!(corrupt_in_4xx_doc.code, "corrupt_fact");

        let from_def_ready = ApplicationError::from_definition(ErrorDefinition::SERVICE_NOT_READY)
            .with_detail("secret db host");
        let from_def_doc = render_problem(&from_def_ready, &trace, &policy);
        assert_eq!(from_def_doc.status, 503);
        assert_eq!(from_def_doc.code, "SERVICE_NOT_READY");
        assert_eq!(from_def_doc.detail, None);

        // Blank problem_type falls back to URN prefix; whitespace requestId values are ignored.
        let blank_type = ApplicationError::bad_request("BAD_PARAM", "Bad param");
        let blank_trace = TraceIds::new("corr-900")
            .with_external_request_id("   ")
            .with_explicit_request_id("\t");
        let blank_doc = render_problem_with_options(
            &blank_type,
            &blank_trace,
            &ProblemPolicy::new("urn:x:"),
            &ProblemRenderOptions::new()
                .with_problem_type("   ")
                .with_request_id_fallback(true),
        );
        assert_eq!(blank_doc.problem_type, "urn:x:bad_param");
        assert_eq!(blank_doc.request_id.as_deref(), Some("corr-900"));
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
            .with_invalid_parameter(InvalidParameter::new("k", "v"))
            .with_source(SensitiveCause);
        let doc_500 = render_problem_with_options(
            &raw_500,
            &trace,
            &aliased_policy,
            &ProblemRenderOptions::new().with_problem_type("urn:leak:sql"),
        );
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

        // 3. DataIntegrityError keeps 500 corrupt_fact fail-closed (neither CORRUPT_FACT nor INTERNAL_ERROR matches).
        let corrupt: ApplicationError =
            DataIntegrityError::with_source("ledger", "row", "secret", SensitiveCause).into();
        let corrupt_doc = render_problem(&corrupt, &trace, &aliased_policy);
        assert_eq!(corrupt_doc.status, 500);
        assert_eq!(corrupt_doc.code, "corrupt_fact");
        assert_eq!(corrupt_doc.title, "Data integrity error");
        assert_eq!(corrupt_doc.problem_type, "urn:acme:problem:corrupt_fact");
        assert_eq!(corrupt_doc.detail, None);

        // 4. Two 403 codes converge to one safe public code; auto type & mirror align with final code/title.
        let origin_403 = ApplicationError::forbidden("ORIGIN_FORBIDDEN", "Origin mismatch");
        let csrf_403 = ApplicationError::forbidden("CSRF_INVALID", "Bad CSRF token");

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
        let csrf_doc = render_problem_with_options(
            &csrf_403,
            &trace,
            &aliased_policy,
            &ProblemRenderOptions::new().with_problem_type("about:blank"),
        );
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

    #[cfg(feature = "utoipa")]
    #[test]
    fn problem_details_and_core_types_generate_utoipa_schemas() {
        use svrkit_core::{CursorPage, EpochMs, NumberedPage, PageLimit, TypedId};
        use utoipa::PartialSchema as _;

        struct DemoTag;
        type DemoId = TypedId<DemoTag>;

        let problem_schema = serde_json::to_value(ProblemDetails::schema()).expect("serialize");
        assert_eq!(
            problem_schema.get("type").and_then(|v| v.as_str()),
            Some("object")
        );
        assert!(
            problem_schema
                .pointer("/properties/correlationId")
                .is_some()
        );
        assert!(problem_schema.pointer("/properties/type").is_some());

        let id_schema = serde_json::to_value(DemoId::schema()).expect("id schema");
        assert_eq!(
            id_schema.get("type").and_then(|v| v.as_str()),
            Some("string")
        );
        assert_eq!(
            id_schema.get("maxLength").and_then(|v| v.as_u64()),
            Some(128)
        );

        let ms_schema = serde_json::to_value(EpochMs::schema()).expect("ms schema");
        assert_eq!(
            ms_schema.get("type").and_then(|v| v.as_str()),
            Some("integer")
        );

        let limit_schema = serde_json::to_value(PageLimit::schema()).expect("limit schema");
        assert_eq!(
            limit_schema.get("type").and_then(|v| v.as_str()),
            Some("integer")
        );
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
        use svrkit_core::{CursorPage, EpochMs, NumberedPage, PageLimit, TypedId};

        struct DemoTag;
        type DemoId = TypedId<DemoTag>;

        let root = serde_json::to_value(schema_for!(ProblemDetails)).expect("problem schema");
        assert!(root.pointer("/properties/correlationId").is_some());
        assert!(root.pointer("/properties/type").is_some());

        let id = serde_json::to_value(schema_for!(DemoId)).expect("id schema");
        assert_eq!(id.get("type").and_then(|v| v.as_str()), Some("string"));
        assert_eq!(id.get("maxLength").and_then(|v| v.as_u64()), Some(128));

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
