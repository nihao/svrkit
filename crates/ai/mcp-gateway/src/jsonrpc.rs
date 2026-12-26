//! Pure, fail-closed mapping from [`svrkit_core::ApplicationError`] to real [`rmcp::ErrorData`].
//!
//! All redaction and JSON-RPC error code decisions are driven directly by
//! [`ApplicationError::exposure`] and [`ApplicationError::kind`]:
//! - [`ErrorExposure::RedactedInternal`], [`ErrorExposure::ServiceNotReady`], and
//!   [`ErrorExposure::CorruptFact`] unconditionally short-circuit to fail-closed redaction
//!   (default: JSON-RPC `-32603` `"Internal error"` with `data: None`), ensuring zero internal
//!   diagnostics (SQL, hostnames, table/field names, readiness details, hints, or source chains)
//!   cross the MCP JSON-RPC boundary.
//! - [`ErrorKind::UnsupportedOperation`] maps directly to [`ErrorCode::METHOD_NOT_FOUND`]
//!   (`-32601`) without inferring RPC codes from HTTP status codes.
//! - For [`ErrorExposure::Public`] errors, the wire-contract `data.status` field is projected
//!   strictly at final output time via [`svrkit_http::status_code`].

use std::borrow::Cow;

pub use rmcp::ErrorData;
pub use rmcp::model::ErrorCode;
use serde_json::{Map, Value};
use svrkit_core::{ApplicationError, ErrorExposure, ErrorKind};

use crate::policy::McpErrorPolicy;

/// Static JSON-RPC error message emitted for all redacted internal, `ServiceNotReady`, and
/// [`svrkit_core::DataIntegrityError`] errors.
pub const DEFAULT_INTERNAL_JSONRPC_MESSAGE: &str = "Internal error";

/// Purely maps an [`ApplicationError`] into a real [`rmcp::ErrorData`] using standard `rmcp`
/// defaults ([`McpErrorPolicy::default`]).
///
/// # Security guarantees
/// - Any non-public [`ApplicationError::exposure`] ([`ErrorExposure::RedactedInternal`],
///   [`ErrorExposure::ServiceNotReady`], or [`ErrorExposure::CorruptFact`]) short-circuits to
///   `ErrorData::internal_error("Internal error", None)` with **no** `code`, `title`, `detail`,
///   `hint`, `invalidParams`, `status`, or `.source()` fields exposed.
/// - [`ErrorExposure::Public`] errors never expose `.diagnostic_source()`.
#[must_use]
pub fn map_application_error_to_jsonrpc(err: &ApplicationError) -> ErrorData {
    map_application_error_to_jsonrpc_with_policy(err, &McpErrorPolicy::default())
}

/// Purely maps an [`ApplicationError`] into a real [`rmcp::ErrorData`] according to an explicit
/// [`McpErrorPolicy`].
///
/// # Security guarantees
/// - Every non-public [`ApplicationError::exposure`] ([`ErrorExposure::RedactedInternal`],
///   [`ErrorExposure::ServiceNotReady`], and [`ErrorExposure::CorruptFact`]) ALWAYS short-circuits
///   to fail-closed redaction: original `code`, `title`, `detail`, `hint`, `invalidParams`,
///   `status`, entity/field names, and `.source()` are never emitted. When
///   [`McpErrorPolicy::includes_title_in_data`] is `true`, only the static caller-configured
///   `internal_error_code` and `internal_error_title` fields are placed in `data`; otherwise
///   `data` is `None`.
/// - [`ErrorExposure::Public`] errors decide JSON-RPC codes directly from [`ApplicationError::kind`]
///   (with [`ErrorKind::UnsupportedOperation`] mapping to [`ErrorCode::METHOD_NOT_FOUND`]), emit
///   `data.status` strictly as a final wire projection via [`svrkit_http::status_code`], and never
///   expose `.diagnostic_source()`.
#[must_use]
pub fn map_application_error_to_jsonrpc_with_policy(
    err: &ApplicationError,
    policy: &McpErrorPolicy,
) -> ErrorData {
    match err.exposure() {
        ErrorExposure::RedactedInternal
        | ErrorExposure::CorruptFact
        | ErrorExposure::ServiceNotReady => {
            return redacted_internal_error_data(policy);
        }
        ErrorExposure::Public => {}
    }

    let kind = err.kind();
    let code = if is_auth_error_kind(kind) {
        policy
            .auth_error_code()
            .map_or_else(|| jsonrpc_error_code(kind), ErrorCode)
    } else {
        policy
            .other_error_code()
            .map_or_else(|| jsonrpc_error_code(kind), ErrorCode)
    };

    let message: Cow<'static, str> = policy
        .public_message()
        .map(|m| Cow::Owned(m.to_owned()))
        .unwrap_or_else(|| {
            err.detail()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| Cow::Owned(s.to_owned()))
                .or_else(|| {
                    let title = err.title().trim();
                    (!title.is_empty()).then(|| Cow::Owned(title.to_owned()))
                })
                .unwrap_or_else(|| Cow::Borrowed(kind.default_title()))
        });

    let mut data = Map::new();
    data.insert("code".to_owned(), Value::String(err.code().to_owned()));
    if policy.includes_title_in_data() {
        data.insert("title".to_owned(), Value::String(err.title().to_owned()));
    }
    data.insert(
        "status".to_owned(),
        Value::from(svrkit_http::status_code(err)),
    );

    if let Some(hint) = err.hint().map(str::trim).filter(|s| !s.is_empty()) {
        data.insert("hint".to_owned(), Value::String(hint.to_owned()));
    }

    if !err.invalid_parameters().is_empty()
        && let Ok(params_val) = serde_json::to_value(err.invalid_parameters())
    {
        data.insert("invalidParams".to_owned(), params_val);
    }

    ErrorData::new(code, message, Some(Value::Object(data)))
}

fn redacted_internal_error_data(policy: &McpErrorPolicy) -> ErrorData {
    let code = policy
        .other_error_code()
        .map_or(ErrorCode::INTERNAL_ERROR, ErrorCode);
    let message: Cow<'static, str> = policy
        .public_message()
        .map(|m| Cow::Owned(m.to_owned()))
        .unwrap_or(Cow::Borrowed(DEFAULT_INTERNAL_JSONRPC_MESSAGE));
    let data = policy.includes_title_in_data().then(|| {
        let mut obj = Map::new();
        obj.insert(
            "code".to_owned(),
            Value::String(policy.internal_error_code().to_owned()),
        );
        obj.insert(
            "title".to_owned(),
            Value::String(policy.internal_error_title().to_owned()),
        );
        Value::Object(obj)
    });
    ErrorData::new(code, message, data)
}

const fn is_auth_error_kind(kind: ErrorKind) -> bool {
    matches!(kind, ErrorKind::Unauthenticated | ErrorKind::Forbidden)
}

const fn jsonrpc_error_code(kind: ErrorKind) -> ErrorCode {
    match kind {
        ErrorKind::UnsupportedOperation => ErrorCode::METHOD_NOT_FOUND,
        ErrorKind::NotFound => ErrorCode::RESOURCE_NOT_FOUND,
        ErrorKind::BadRequest | ErrorKind::Validation => ErrorCode::INVALID_PARAMS,
        ErrorKind::Unauthenticated
        | ErrorKind::Forbidden
        | ErrorKind::Timeout
        | ErrorKind::Conflict
        | ErrorKind::PreconditionFailed
        | ErrorKind::PayloadTooLarge
        | ErrorKind::UnsupportedMediaType
        | ErrorKind::PreconditionRequired
        | ErrorKind::RateLimited => ErrorCode::INVALID_REQUEST,
        ErrorKind::Internal
        | ErrorKind::BadGateway
        | ErrorKind::Unavailable
        | ErrorKind::GatewayTimeout => ErrorCode::INTERNAL_ERROR,
    }
}

#[cfg(test)]
#[expect(clippy::indexing_slicing, reason = "unit test assertions")]
mod tests {
    use svrkit_core::{DataIntegrityError, ErrorDefinition, InvalidParameter, ValidationErrors};

    use super::*;

    #[derive(Debug, thiserror::Error)]
    #[error("postgres://admin:supersecret@10.0.0.9/prod")]
    struct SecretCause;

    #[test]
    fn maps_all_internal_readiness_and_corrupt_fact_fail_closed_with_zero_diagnostics() {
        let redacted_errors = [
            ApplicationError::internal("SQL_PANIC", "db host=10.0.0.9")
                .with_detail("SELECT password FROM users")
                .with_hint("check pg_hba.conf")
                .with_invalid_parameter(InvalidParameter::new("internal_col", "secret"))
                .with_source(SecretCause),
            ApplicationError::bad_gateway("UPSTREAM_FAIL", "api_key=sk-live")
                .with_detail("raw upstream stacktrace")
                .with_source(SecretCause),
            ApplicationError::unavailable("REDIS_DOWN", "redis://secret")
                .with_detail("connection refused 10.0.0.2:6379"),
            ApplicationError::service_not_ready("Service not ready")
                .with_detail("pool warming 10.0.0.3")
                .with_source(SecretCause),
            ApplicationError::from_definition(ErrorDefinition::SERVICE_NOT_READY)
                .with_detail("pg startup 10.0.0.4")
                .with_hint("retry later"),
            ApplicationError::gateway_timeout("GW_TIMEOUT", "internal timeout")
                .with_detail("backend timed out"),
            ApplicationError::from(DataIntegrityError::with_source(
                "ledger_entries",
                "amount_minor",
                "negative balance row_id=42",
                SecretCause,
            ))
            .with_detail("raw corrupt row")
            .with_hint("repair table"),
            // Even a public error with a DataIntegrityError in its source chain MUST short-circuit
            // via ErrorExposure::CorruptFact redaction.
            ApplicationError::bad_request("BAD_ROW", "bad row")
                .with_detail("should never leak")
                .with_source(DataIntegrityError::new("accounts", "state", "invalid enum")),
            ApplicationError::service_not_ready("Service not ready")
                .with_source(DataIntegrityError::new("health", "state", "corrupt")),
        ];

        for err in redacted_errors {
            assert_ne!(err.exposure(), ErrorExposure::Public);
            let mapped = map_application_error_to_jsonrpc(&err);
            assert_eq!(mapped.code, ErrorCode::INTERNAL_ERROR);
            assert_eq!(mapped.message, DEFAULT_INTERNAL_JSONRPC_MESSAGE);
            assert_eq!(mapped.data, None);

            let serialized = serde_json::to_string(&mapped).unwrap();
            for secret in [
                "supersecret",
                "10.0.0",
                "SQL_PANIC",
                "password",
                "pg_hba",
                "sk-live",
                "REDIS_DOWN",
                "ledger_entries",
                "amount_minor",
                "row_id=42",
                "accounts",
                "should never leak",
                "Service not ready",
                "SERVICE_NOT_READY",
                "health",
            ] {
                assert!(
                    !serialized.contains(secret),
                    "redacted JSON-RPC payload leaked `{secret}`: {serialized}"
                );
            }
        }
    }

    #[test]
    fn maps_public_error_kinds_directly_to_jsonrpc_codes_without_leaking_source() {
        // NotFound -> RESOURCE_NOT_FOUND (-32002)
        let not_found =
            ApplicationError::not_found("ITEM_MISSING", "Item not found").with_source(SecretCause);
        let mapped_404 = map_application_error_to_jsonrpc(&not_found);
        assert_eq!(mapped_404.code, ErrorCode::RESOURCE_NOT_FOUND);
        assert_eq!(mapped_404.message, "Item not found");
        let data_404 = mapped_404.data.as_ref().unwrap();
        assert_eq!(data_404["code"], "ITEM_MISSING");
        assert_eq!(data_404["status"], 404);
        assert!(
            !serde_json::to_string(&mapped_404)
                .unwrap()
                .contains("supersecret")
        );

        // Validation -> INVALID_PARAMS (-32602) with invalidParams & hint
        let mut errs = ValidationErrors::new();
        errs.push_with_allowed("mode", "unsupported option", ["fast", "accurate"]);
        let val_err = errs
            .into_application_error("VALIDATION_ERROR", "Validation failed")
            .with_detail("One or more tool parameters are invalid")
            .with_hint("Use mode=fast or mode=accurate")
            .with_source(SecretCause);
        let mapped_422 = map_application_error_to_jsonrpc(&val_err);
        assert_eq!(mapped_422.code, ErrorCode::INVALID_PARAMS);
        assert_eq!(
            mapped_422.message,
            "One or more tool parameters are invalid"
        );
        let data_422 = mapped_422.data.as_ref().unwrap();
        assert_eq!(data_422["code"], "VALIDATION_ERROR");
        assert_eq!(data_422["status"], 422);
        assert_eq!(data_422["hint"], "Use mode=fast or mode=accurate");
        assert_eq!(data_422["invalidParams"][0]["name"], "mode");
        assert!(
            !serde_json::to_string(&mapped_422)
                .unwrap()
                .contains("supersecret")
        );

        // BadRequest -> INVALID_PARAMS (-32602)
        let bad_req = ApplicationError::bad_request("INVALID_ID", "Invalid identifier");
        let mapped_bad = map_application_error_to_jsonrpc(&bad_req);
        assert_eq!(mapped_bad.code, ErrorCode::INVALID_PARAMS);
        assert_eq!(mapped_bad.data.as_ref().unwrap()["status"], 400);

        // UnsupportedOperation -> METHOD_NOT_FOUND (-32601) directly by ErrorKind
        let method_err =
            ApplicationError::unsupported_operation("METHOD_NOT_FOUND", "Operation not supported");
        let mapped_method = map_application_error_to_jsonrpc(&method_err);
        assert_eq!(mapped_method.code, ErrorCode::METHOD_NOT_FOUND);
        assert_eq!(
            mapped_method.data.as_ref().unwrap()["code"],
            "METHOD_NOT_FOUND"
        );
        assert_eq!(mapped_method.data.as_ref().unwrap()["status"], 405);

        // Other public ErrorKinds -> INVALID_REQUEST (-32600), with wire data.status projected
        // via svrkit_http::status_code
        for err in [
            ApplicationError::unauthenticated("UNAUTHENTICATED", "Auth required"),
            ApplicationError::forbidden("FORBIDDEN", "Access denied"),
            ApplicationError::timeout("REQUEST_TIMEOUT", "Request timed out"),
            ApplicationError::conflict("CONFLICT", "Conflict"),
            ApplicationError::precondition_failed("PRECONDITION_FAILED", "ETag mismatch"),
            ApplicationError::payload_too_large("PAYLOAD_TOO_LARGE", "Too large"),
            ApplicationError::unsupported_media_type("UNSUPPORTED_MEDIA", "Unsupported media type"),
            ApplicationError::precondition_required("PRECONDITION_REQUIRED", "If-Match required"),
            ApplicationError::rate_limited("RATE_LIMITED", "Slow down"),
        ] {
            let mapped = map_application_error_to_jsonrpc(&err);
            assert_eq!(mapped.code, ErrorCode::INVALID_REQUEST);
            assert_eq!(
                mapped.data.as_ref().unwrap()["status"],
                svrkit_http::status_code(&err)
            );
        }

        // Direct ErrorKind -> ErrorCode exhaustive sanity check for internal kinds
        for internal_kind in [
            ErrorKind::Internal,
            ErrorKind::BadGateway,
            ErrorKind::Unavailable,
            ErrorKind::GatewayTimeout,
        ] {
            assert_eq!(jsonrpc_error_code(internal_kind), ErrorCode::INTERNAL_ERROR);
        }
    }

    #[test]
    fn maps_with_custom_policy_codes_static_message_and_redacts_all_internal_and_corrupt_fact() {
        let policy = McpErrorPolicy::new()
            .with_error_codes(1001, 1002)
            .with_public_message("MCP request rejected")
            .with_title_in_data(true)
            .with_internal_error_data("INTERNAL_ERROR", "Service temporarily unavailable");

        // Auth public errors (Unauthenticated / Forbidden) -> 1001, uniform public message,
        // data.{code,title,status,hint}, never source
        for err in [
            ApplicationError::unauthenticated("TOKEN_EXPIRED", "Token expired")
                .with_detail("expired at 123")
                .with_hint("re-authenticate")
                .with_source(SecretCause),
            ApplicationError::forbidden("ACCESS_DENIED", "Access denied")
                .with_hint("request elevated scope")
                .with_source(SecretCause),
        ] {
            let mapped = map_application_error_to_jsonrpc_with_policy(&err, &policy);
            assert_eq!(mapped.code, ErrorCode(1001));
            assert_eq!(mapped.message, "MCP request rejected");
            let data = mapped.data.as_ref().unwrap();
            assert_eq!(data["code"], err.code());
            assert_eq!(data["title"], err.title());
            assert_eq!(data["status"], svrkit_http::status_code(&err));
            assert!(data["hint"].is_string());
            let raw = serde_json::to_string(&mapped).unwrap();
            assert!(!raw.contains("supersecret"));
            assert!(!raw.contains("10.0.0.9"));
        }

        // Non-auth public errors -> 1002, uniform public message, data.{code,title,status,...}, never source
        let mut errs = ValidationErrors::new();
        errs.push("limit", "must be positive");
        let val_err = errs
            .into_application_error("INVALID_INPUT", "Invalid input")
            .with_hint("pass limit >= 1")
            .with_source(SecretCause);
        let mapped_val = map_application_error_to_jsonrpc_with_policy(&val_err, &policy);
        assert_eq!(mapped_val.code, ErrorCode(1002));
        assert_eq!(mapped_val.message, "MCP request rejected");
        let val_data = mapped_val.data.as_ref().unwrap();
        assert_eq!(val_data["code"], "INVALID_INPUT");
        assert_eq!(val_data["title"], "Invalid input");
        assert_eq!(val_data["status"], 422);
        assert_eq!(val_data["hint"], "pass limit >= 1");
        assert_eq!(val_data["invalidParams"][0]["name"], "limit");
        assert!(
            !serde_json::to_string(&mapped_val)
                .unwrap()
                .contains("supersecret")
        );

        let not_found =
            ApplicationError::not_found("ITEM_MISSING", "Item not found").with_source(SecretCause);
        let mapped_nf = map_application_error_to_jsonrpc_with_policy(&not_found, &policy);
        assert_eq!(mapped_nf.code, ErrorCode(1002));
        assert_eq!(mapped_nf.message, "MCP request rejected");
        assert_eq!(mapped_nf.data.as_ref().unwrap()["code"], "ITEM_MISSING");
        assert_eq!(mapped_nf.data.as_ref().unwrap()["title"], "Item not found");

        // ALL internal, ServiceNotReady, and DataIntegrityError errors (including nested in public
        // errors) MUST redact to ONLY the static policy-allowed `{code, title}` fields with ZERO
        // internal data details or source causes leaked!
        for err in [
            ApplicationError::internal("SQL_PANIC", "db host=10.0.0.9")
                .with_detail("SELECT password FROM users")
                .with_hint("check pg_hba.conf")
                .with_invalid_parameter(InvalidParameter::new("internal_col", "secret"))
                .with_source(SecretCause),
            ApplicationError::bad_gateway("UPSTREAM_FAIL", "api_key=sk-live")
                .with_detail("raw upstream trace")
                .with_source(SecretCause),
            ApplicationError::unavailable("REDIS_DOWN", "redis://secret")
                .with_detail("connection refused")
                .with_hint("restart redis"),
            ApplicationError::service_not_ready("Service not ready")
                .with_detail("pool warming")
                .with_source(SecretCause),
            ApplicationError::from_definition(ErrorDefinition::SERVICE_NOT_READY)
                .with_detail("pool warming"),
            ApplicationError::gateway_timeout("GW_TIMEOUT", "backend timeout"),
            ApplicationError::from(DataIntegrityError::with_source(
                "ledger_entries",
                "amount_minor",
                "negative row_id=42",
                SecretCause,
            ))
            .with_detail("raw corrupt row")
            .with_hint("repair table"),
            ApplicationError::forbidden("FORBIDDEN_WITH_CORRUPT", "should not leak")
                .with_source(DataIntegrityError::new("accounts", "state", "bad enum")),
        ] {
            let mapped = map_application_error_to_jsonrpc_with_policy(&err, &policy);
            assert_eq!(mapped.code, ErrorCode(1002));
            assert_eq!(mapped.message, "MCP request rejected");
            assert_eq!(
                mapped.data,
                Some(serde_json::json!({
                    "code": "INTERNAL_ERROR",
                    "title": "Service temporarily unavailable",
                }))
            );
            assert_eq!(mapped.data.as_ref().unwrap().as_object().unwrap().len(), 2);
            let raw = serde_json::to_string(&mapped).unwrap();
            for secret in [
                "supersecret",
                "10.0.0",
                "SQL_PANIC",
                "password",
                "pg_hba",
                "sk-live",
                "REDIS_DOWN",
                "restart redis",
                "ledger_entries",
                "amount_minor",
                "row_id=42",
                "accounts",
                "should not leak",
                "Service not ready",
                "SERVICE_NOT_READY",
            ] {
                assert!(
                    !raw.contains(secret),
                    "custom policy leaked `{secret}` on redacted error: {raw}"
                );
            }
        }

        // Custom codes without title_in_data keep data: None on internal/readiness/corrupt errors
        let minimal_custom = McpErrorPolicy::new().with_error_codes(1001, 1002);
        for err in [
            ApplicationError::internal("LEAK", "secret"),
            ApplicationError::service_not_ready("Service not ready"),
            ApplicationError::from(DataIntegrityError::new("items", "state", "corrupt")),
        ] {
            let mapped_min = map_application_error_to_jsonrpc_with_policy(&err, &minimal_custom);
            assert_eq!(mapped_min.code, ErrorCode(1002));
            assert_eq!(mapped_min.message, DEFAULT_INTERNAL_JSONRPC_MESSAGE);
            assert_eq!(mapped_min.data, None);
        }
    }
}
