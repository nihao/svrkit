//! Neutral error-chain diagnostic formatting, pluggable secret/PII redaction,
//! canonical HTTP [`ErrorKind`] taxonomy, and RFC 9457 Problem Details core helpers.

use std::error::Error;
use std::fmt;

use serde::{Deserialize, Serialize};

/// Canonical HTTP error categories with default status codes, machine-readable codes, and titles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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

/// Structured invalid-parameter entry for RFC 9457 Problem Details validation errors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProblemInvalidParam {
    pub name: String,
    pub reason: String,
}

/// Sanitizes optional RFC 9457 fields for `5xx` responses so internal diagnostics never leak.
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

/// Pluggable diagnostic redactor invoked while formatting an [`ErrorChain`].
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

/// Formats an error and its `.source()` chain for structured logs, short-circuiting with a
/// redacted message whenever an optional [`DiagnosticRedactor`] matches any cause in the chain.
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

    fn redact_sensitive(cause: &(dyn Error + 'static)) -> Option<String> {
        cause
            .downcast_ref::<SensitiveCause>()
            .map(|_| "REDACTED_DATABASE_ERROR".to_owned())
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
    fn sanitize_server_problem_fields_strips_5xx_details_and_preserves_4xx() {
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
            Some("sqlx pool exhausted: host=db-internal".into()),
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
}
