//! Pure, fail-closed mapping from [`svrkit_core::ApplicationError`] to real [`rmcp::ErrorData`]
//! and JSON-RPC 2.0 §5 compliant error envelope serialization (always including `"id"`).
//!
//! All redaction and JSON-RPC error code decisions strictly enforce standard JSON-RPC 2.0 error
//! codes (`-32700..-32000`) driven directly by [`ApplicationError::exposure`] and
//! [`ApplicationError::kind`]:
//! - [`ErrorExposure::RedactedInternal`], [`ErrorExposure::ServiceNotReady`], and
//!   [`ErrorExposure::CorruptFact`] unconditionally short-circuit to fail-closed redaction
//!   (JSON-RPC `-32603` `"Internal error"`), ensuring zero internal diagnostics cross the MCP
//!   JSON-RPC boundary.
//! - [`ErrorKind::UnsupportedOperation`] maps directly to [`ErrorCode::METHOD_NOT_FOUND`]
//!   (`-32601`).
//! - Every serialized [`JsonRpcErrorEnvelope`] always includes `"jsonrpc": "2.0"` and the
//!   mandatory `"id"` member (`"id": null` when unknown/unparsed, or echoed string/number `"id"`).

use std::borrow::Cow;

pub use rmcp::ErrorData;
pub use rmcp::model::ErrorCode;
use serde::Serialize;
use serde_json::{Map, Value, json};
use svrkit_core::{ApplicationError, ErrorExposure, ErrorKind};

use crate::policy::McpErrorPolicy;
pub use crate::risk::{
    HUMAN_CONFIRMATION_REQUIRED_CODE, HUMAN_CONFIRMATION_REQUIRED_JSONRPC_CODE, JsonRpcId,
    ToolRiskRejection, extract_jsonrpc_id,
};

/// Static JSON-RPC error message emitted for all redacted internal, `ServiceNotReady`, and
/// [`svrkit_core::DataIntegrityError`] errors.
pub const DEFAULT_INTERNAL_JSONRPC_MESSAGE: &str = "Internal error";

/// Standard JSON-RPC 2.0 error code (`-32003`) for autonomous calls blocked by
/// [`crate::risk::AiRiskTier::HumanOnlyCommit`].
pub const HUMAN_CONFIRMATION_REQUIRED_ERROR_CODE: ErrorCode =
    ErrorCode(HUMAN_CONFIRMATION_REQUIRED_JSONRPC_CODE);

/// JSON-RPC 2.0 §5 compliant error response envelope guaranteeing `"jsonrpc": "2.0"` and the
/// mandatory `"id"` member (`null`, number, or string).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct JsonRpcErrorEnvelope {
    jsonrpc: &'static str,
    id: JsonRpcId,
    error: ErrorData,
}

impl JsonRpcErrorEnvelope {
    /// Creates a JSON-RPC 2.0 error envelope pairing `id` (or [`JsonRpcId::Null`]) with `error`.
    #[must_use]
    pub const fn new(id: JsonRpcId, error: ErrorData) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            error,
        }
    }

    /// Maps an [`ApplicationError`] through `policy` into a compliant JSON-RPC 2.0 error envelope.
    #[must_use]
    pub fn from_application_error(
        id: JsonRpcId,
        err: &ApplicationError,
        policy: &McpErrorPolicy,
    ) -> Self {
        Self::new(
            id,
            map_application_error_to_jsonrpc_with_policy(err, policy),
        )
    }

    /// Constructs a structured JSON-RPC 2.0 error envelope for a [`ToolRiskRejection`]
    /// (`HUMAN_CONFIRMATION_REQUIRED`, code `-32003`, mandatory `"id"`).
    #[must_use]
    pub fn human_confirmation_required(rejection: &ToolRiskRejection) -> Self {
        let error = ErrorData::new(
            HUMAN_CONFIRMATION_REQUIRED_ERROR_CODE,
            Cow::Borrowed("Tool invocation requires explicit human confirmation"),
            Some(json!({
                "code": HUMAN_CONFIRMATION_REQUIRED_CODE,
                "tier": rejection.tier().as_str(),
                "tool": rejection.tool_name(),
                "status": 403,
            })),
        );
        Self::new(rejection.id().clone(), error)
    }

    /// Returns the JSON-RPC version string (`"2.0"`).
    #[must_use]
    pub const fn jsonrpc(&self) -> &'static str {
        self.jsonrpc
    }

    /// Returns the JSON-RPC request identifier echoed in this envelope.
    #[must_use]
    pub const fn id(&self) -> &JsonRpcId {
        &self.id
    }

    /// Returns the structured [`ErrorData`] payload.
    #[must_use]
    pub const fn error(&self) -> &ErrorData {
        &self.error
    }

    /// Serializes this envelope into UTF-8 JSON bytes, falling back to a spec-compliant
    /// `"id": null` internal error payload if serialization fails.
    #[must_use]
    pub fn to_json_bytes_lossy(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_else(|_| {
            br#"{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"Internal error"}}"#
                .to_vec()
        })
    }
}

/// Purely maps an [`ApplicationError`] into a real [`rmcp::ErrorData`] using standard JSON-RPC
/// 2.0 defaults ([`McpErrorPolicy::default`]).
#[must_use]
pub fn map_application_error_to_jsonrpc(err: &ApplicationError) -> ErrorData {
    map_application_error_to_jsonrpc_with_policy(err, &McpErrorPolicy::default())
}

/// Purely maps an [`ApplicationError`] into a real [`rmcp::ErrorData`] according to an explicit
/// [`McpErrorPolicy`], strictly enforcing standard JSON-RPC 2.0 `-32700..-32000` error codes.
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
    let code = jsonrpc_error_code(kind);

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
    ErrorData::new(ErrorCode::INTERNAL_ERROR, message, data)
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
mod tests {
    use svrkit_core::{DataIntegrityError, ErrorDefinition, InvalidParameter, ValidationErrors};

    use super::*;
    use crate::risk::AiRiskTier;

    #[derive(Debug, thiserror::Error)]
    #[error("postgres://admin:supersecret@10.0.0.9/prod")]
    struct SecretCause;

    #[test]
    fn maps_all_internal_readiness_and_corrupt_fact_fail_closed_with_zero_diagnostics()
    -> Result<(), serde_json::Error> {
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
            ApplicationError::bad_request("BAD_ROW", "bad row")
                .with_detail("should never leak")
                .with_source(DataIntegrityError::new("accounts", "state", "invalid enum")),
        ];

        for err in redacted_errors {
            assert_ne!(err.exposure(), ErrorExposure::Public);
            let mapped = map_application_error_to_jsonrpc(&err);
            assert_eq!(mapped.code, ErrorCode::INTERNAL_ERROR);
            assert_eq!(mapped.message, DEFAULT_INTERNAL_JSONRPC_MESSAGE);
            assert_eq!(mapped.data, None);

            let serialized = serde_json::to_string(&mapped)?;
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
            ] {
                assert!(
                    !serialized.contains(secret),
                    "redacted JSON-RPC payload leaked `{secret}`: {serialized}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn jsonrpc_error_envelope_always_serializes_mandatory_id_field_and_standard_codes()
    -> Result<(), serde_json::Error> {
        let mut errs = ValidationErrors::new();
        errs.push_with_allowed("mode", "unsupported option", ["fast", "accurate"]);
        let val_err = errs
            .into_application_error("VALIDATION_ERROR", "Validation failed")
            .with_detail("One or more tool parameters are invalid")
            .with_hint("Use mode=fast or mode=accurate")
            .with_source(SecretCause);

        let policy = McpErrorPolicy::new()
            .with_title_in_data(true)
            .with_internal_error_data("INTERNAL_ERROR", "Service temporarily unavailable");

        // Null ID case
        let null_env =
            JsonRpcErrorEnvelope::from_application_error(JsonRpcId::Null, &val_err, &policy);
        let null_val: Value = serde_json::from_slice(&null_env.to_json_bytes_lossy())?;
        assert_eq!(null_val.get("jsonrpc"), Some(&json!("2.0")));
        assert_eq!(null_val.get("id"), Some(&Value::Null));
        assert_eq!(null_val.pointer("/error/code"), Some(&json!(-32602)));
        assert_eq!(
            null_val.pointer("/error/data/code"),
            Some(&json!("VALIDATION_ERROR"))
        );
        assert_eq!(
            null_val.pointer("/error/data/title"),
            Some(&json!("Validation failed"))
        );
        assert!(!null_val.to_string().contains("supersecret"));

        // Echoed string ID case for HumanOnlyCommit rejection
        let rejection = ToolRiskRejection::new(
            JsonRpcId::String("call-9".to_owned()),
            "wire.transfer",
            AiRiskTier::HumanOnlyCommit,
        );
        let risk_env = JsonRpcErrorEnvelope::human_confirmation_required(&rejection);
        let risk_val: Value = serde_json::from_slice(&risk_env.to_json_bytes_lossy())?;
        assert_eq!(risk_val.get("jsonrpc"), Some(&json!("2.0")));
        assert_eq!(risk_val.get("id"), Some(&json!("call-9")));
        assert_eq!(risk_val.pointer("/error/code"), Some(&json!(-32003)));
        assert_eq!(
            risk_val.pointer("/error/data/code"),
            Some(&json!("HUMAN_CONFIRMATION_REQUIRED"))
        );
        assert_eq!(
            risk_val.pointer("/error/data/tier"),
            Some(&json!("human_only_commit"))
        );
        assert_eq!(
            risk_val.pointer("/error/data/tool"),
            Some(&json!("wire.transfer"))
        );

        // Echoed numeric ID case for internal error redaction (stays -32603!)
        let corrupt = ApplicationError::from(DataIntegrityError::new("items", "state", "bad row"));
        let int_env =
            JsonRpcErrorEnvelope::from_application_error(JsonRpcId::Number(77), &corrupt, &policy);
        let int_val: Value = serde_json::from_slice(&int_env.to_json_bytes_lossy())?;
        assert_eq!(int_val.get("id"), Some(&json!(77)));
        assert_eq!(int_val.pointer("/error/code"), Some(&json!(-32603)));
        assert_eq!(
            int_val.pointer("/error/data"),
            Some(&json!({
                "code": "INTERNAL_ERROR",
                "title": "Service temporarily unavailable",
            }))
        );
        Ok(())
    }
}
