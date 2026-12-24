//! Pure, fail-closed mapping from [`svrkit_core::ApplicationError`] to real [`rmcp::ErrorData`].
//!
//! All `5xx` errors and any error carrying a [`svrkit_core::CorruptFact`] anywhere in its source
//! chain are unconditionally redacted to JSON-RPC `-32603` (`Internal error`) with `data: None`,
//! ensuring zero internal diagnostics (SQL, hostnames, table/field names, hints, details, or
//! source chains) cross the MCP JSON-RPC boundary.

use std::borrow::Cow;

pub use rmcp::ErrorData;
pub use rmcp::model::ErrorCode;
use serde_json::{Map, Value};
use svrkit_core::{ApplicationError, ErrorKind};

use crate::pure::McpErrorPolicy;

/// Static JSON-RPC error message emitted for all redacted `5xx` and `CorruptFact` errors.
pub const DEFAULT_INTERNAL_JSONRPC_MESSAGE: &str = "Internal error";

/// Purely maps an [`ApplicationError`] into a real [`rmcp::ErrorData`] using standard `rmcp`
/// defaults ([`McpErrorPolicy::default`]).
///
/// # Security guarantees
/// - Any [`ApplicationError::is_corrupt_fact`] or [`ApplicationError::is_server_error`] (`status >= 500`)
///   short-circuits to `ErrorData::internal_error("Internal error", None)` with **no** `code`,
///   `title`, `detail`, `hint`, `invalidParams`, `status`, or `.source()` fields exposed.
/// - Safe `4xx` errors never expose `.diagnostic_source()`.
#[must_use]
pub fn map_application_error_to_jsonrpc(err: &ApplicationError) -> ErrorData {
    map_application_error_to_jsonrpc_with_policy(err, &McpErrorPolicy::default())
}

/// Purely maps an [`ApplicationError`] into a real [`rmcp::ErrorData`] according to an explicit
/// [`McpErrorPolicy`].
///
/// # Security guarantees
/// - All `5xx` errors (`status >= 500`, including `502`/`503`/`504`/`SERVICE_NOT_READY`) and any
///   error carrying a [`svrkit_core::CorruptFact`] in its source chain ALWAYS short-circuit to
///   fail-closed redaction: original `code`, `title`, `detail`, `hint`, `invalidParams`, entity/
///   field names, and `.source()` are never emitted. When [`McpErrorPolicy::includes_title_in_data`]
///   is `true`, only the static caller-configured `internal_error_code` and `internal_error_title`
///   are placed in `data`; otherwise `data` is `None`.
/// - Safe `4xx` errors never expose `.diagnostic_source()`.
#[must_use]
pub fn map_application_error_to_jsonrpc_with_policy(
    err: &ApplicationError,
    policy: &McpErrorPolicy,
) -> ErrorData {
    if err.is_corrupt_fact() || err.is_server_error() {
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
        return ErrorData::new(code, message, data);
    }

    let status = err.status_code();
    let is_auth = matches!(
        err.kind(),
        ErrorKind::Unauthenticated | ErrorKind::Forbidden
    );
    let code = if is_auth {
        policy
            .auth_error_code()
            .map_or_else(|| jsonrpc_error_code(err.kind(), status), ErrorCode)
    } else {
        policy
            .other_error_code()
            .map_or_else(|| jsonrpc_error_code(err.kind(), status), ErrorCode)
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
                .unwrap_or_else(|| Cow::Borrowed(err.kind().default_title()))
        });

    let mut data = Map::new();
    data.insert("code".to_owned(), Value::String(err.code().to_owned()));
    if policy.includes_title_in_data() {
        data.insert("title".to_owned(), Value::String(err.title().to_owned()));
    }
    data.insert("status".to_owned(), Value::from(status));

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

const fn jsonrpc_error_code(kind: ErrorKind, status: u16) -> ErrorCode {
    if status == 405 {
        return ErrorCode::METHOD_NOT_FOUND;
    }
    match kind {
        ErrorKind::NotFound => ErrorCode::RESOURCE_NOT_FOUND,
        ErrorKind::Validation => ErrorCode::INVALID_PARAMS,
        ErrorKind::BadRequest if status == 400 => ErrorCode::INVALID_PARAMS,
        _ => ErrorCode::INVALID_REQUEST,
    }
}

#[cfg(test)]
mod tests {
    use svrkit_core::{CorruptFact, InvalidParameter, ValidationErrors};

    use super::*;

    #[derive(Debug, thiserror::Error)]
    #[error("postgres://admin:supersecret@10.0.0.9/prod")]
    struct SecretCause;

    #[test]
    fn maps_all_5xx_and_corrupt_fact_fail_closed_with_zero_diagnostics() {
        let server_errors = [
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
            ApplicationError::gateway_timeout("GW_TIMEOUT", "internal timeout")
                .with_detail("backend timed out"),
            ApplicationError::from(CorruptFact::with_source(
                "ledger_entries",
                "amount_minor",
                "negative balance row_id=42",
                SecretCause,
            ))
            .with_detail("raw corrupt row")
            .with_hint("repair table"),
            // Even a 4xx with a CorruptFact in its source chain MUST short-circuit to 500 redaction.
            ApplicationError::bad_request("BAD_ROW", "bad row")
                .with_detail("should never leak")
                .with_source(CorruptFact::new("accounts", "state", "invalid enum")),
        ];

        for err in server_errors {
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
            ] {
                assert!(
                    !serialized.contains(secret),
                    "5xx/CorruptFact JSON-RPC payload leaked `{secret}`: {serialized}"
                );
            }
        }
    }

    #[test]
    fn maps_4xx_errors_to_standard_jsonrpc_codes_without_leaking_source() {
        // 404 -> RESOURCE_NOT_FOUND (-32002)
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

        // 422 -> INVALID_PARAMS (-32602) with invalidParams & hint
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

        // 400 -> INVALID_PARAMS (-32602)
        let bad_req = ApplicationError::bad_request("INVALID_ID", "Invalid identifier");
        assert_eq!(
            map_application_error_to_jsonrpc(&bad_req).code,
            ErrorCode::INVALID_PARAMS
        );

        // 405 -> METHOD_NOT_FOUND (-32601)
        let method_err =
            ApplicationError::method_not_allowed("METHOD_NOT_ALLOWED", "Method Not Allowed");
        assert_eq!(
            map_application_error_to_jsonrpc(&method_err).code,
            ErrorCode::METHOD_NOT_FOUND
        );

        // 401/403/409/412/413/429 -> INVALID_REQUEST (-32600)
        for err in [
            ApplicationError::unauthenticated("UNAUTHENTICATED", "Auth required"),
            ApplicationError::forbidden("FORBIDDEN", "Access denied"),
            ApplicationError::conflict("CONFLICT", "Conflict"),
            ApplicationError::precondition_failed("PRECONDITION_FAILED", "ETag mismatch"),
            ApplicationError::payload_too_large("PAYLOAD_TOO_LARGE", "Too large"),
            ApplicationError::rate_limited("RATE_LIMITED", "Slow down"),
        ] {
            let mapped = map_application_error_to_jsonrpc(&err);
            assert_eq!(mapped.code, ErrorCode::INVALID_REQUEST);
            assert_eq!(mapped.data.as_ref().unwrap()["status"], err.status_code());
        }
    }

    #[test]
    fn maps_with_custom_policy_codes_static_message_and_redacts_all_5xx_and_corrupt_fact() {
        let policy = McpErrorPolicy::new()
            .with_error_codes(1001, 1002)
            .with_public_message("MCP request rejected")
            .with_title_in_data(true)
            .with_internal_error_data("INTERNAL_ERROR", "Service temporarily unavailable");

        // Auth 4xx (401/403) -> 1001, uniform public message, data.{code,title,hint}, never source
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
            assert!(data["hint"].is_string());
            let raw = serde_json::to_string(&mapped).unwrap();
            assert!(!raw.contains("supersecret"));
            assert!(!raw.contains("10.0.0.9"));
        }

        // Non-auth 4xx (400/404/409/422) -> 1002, uniform public message, data.{code,title,...}, never source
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

        // ALL 5xx (500/502/503/504/service_not_ready) and CorruptFact (including nested in 4xx)
        // MUST redact to static policy internal_error_code/title with ZERO internal causes leaked!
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
            ApplicationError::gateway_timeout("GW_TIMEOUT", "backend timeout"),
            ApplicationError::from(CorruptFact::with_source(
                "ledger_entries",
                "amount_minor",
                "negative row_id=42",
                SecretCause,
            ))
            .with_detail("raw corrupt row")
            .with_hint("repair table"),
            ApplicationError::forbidden("FORBIDDEN_WITH_CORRUPT", "should not leak")
                .with_source(CorruptFact::new("accounts", "state", "bad enum")),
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
            ] {
                assert!(
                    !raw.contains(secret),
                    "custom policy leaked `{secret}` on 5xx/CorruptFact: {raw}"
                );
            }
        }

        // Custom codes without title_in_data keep data: None on 5xx/CorruptFact
        let minimal_custom = McpErrorPolicy::new().with_error_codes(1001, 1002);
        let mapped_min = map_application_error_to_jsonrpc_with_policy(
            &ApplicationError::internal("LEAK", "secret"),
            &minimal_custom,
        );
        assert_eq!(mapped_min.code, ErrorCode(1002));
        assert_eq!(mapped_min.message, DEFAULT_INTERNAL_JSONRPC_MESSAGE);
        assert_eq!(mapped_min.data, None);
    }
}
