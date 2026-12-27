//! Pure HTTP status code retryability classification backed by [`svrkit_core::RetryClass`].

use http::StatusCode;
use svrkit_core::RetryClass;

/// Returns `true` when an HTTP status code is conventionally transient (`408/429/500/502/503/504`).
#[must_use]
pub const fn is_transient_http_status(status: u16) -> bool {
    matches!(status, 408 | 429 | 500 | 502 | 503 | 504)
}

/// Classifies an [`http::StatusCode`] into [`RetryClass::Transient`] or [`RetryClass::Permanent`].
#[must_use]
pub const fn classify_http_status(status: StatusCode) -> RetryClass {
    classify_http_status_code(status.as_u16())
}

/// Classifies a raw numeric HTTP status code into [`RetryClass::Transient`] or
/// [`RetryClass::Permanent`].
#[must_use]
pub const fn classify_http_status_code(status: u16) -> RetryClass {
    if is_transient_http_status(status) {
        RetryClass::Transient
    } else {
        RetryClass::Permanent
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_status_classification_matches_transient_and_permanent_matrix() {
        for status in [
            StatusCode::REQUEST_TIMEOUT,
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::BAD_GATEWAY,
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::GATEWAY_TIMEOUT,
        ] {
            assert!(is_transient_http_status(status.as_u16()));
            assert_eq!(classify_http_status(status), RetryClass::Transient);
            assert_eq!(
                classify_http_status_code(status.as_u16()),
                RetryClass::Transient
            );
        }
        for status in [
            StatusCode::OK,
            StatusCode::BAD_REQUEST,
            StatusCode::UNAUTHORIZED,
            StatusCode::FORBIDDEN,
            StatusCode::NOT_FOUND,
            StatusCode::CONFLICT,
            StatusCode::PRECONDITION_FAILED,
            StatusCode::UNPROCESSABLE_ENTITY,
        ] {
            assert!(!is_transient_http_status(status.as_u16()));
            assert_eq!(classify_http_status(status), RetryClass::Permanent);
            assert_eq!(
                classify_http_status_code(status.as_u16()),
                RetryClass::Permanent
            );
        }
    }
}
