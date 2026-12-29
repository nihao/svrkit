//! RFC 9457 `application/problem+json` Axum response builder.

use axum::body::Body;
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::response::Response;
use serde::Serialize;

use crate::protocol::problem::{HEADER_CORRELATION_ID, PROBLEM_JSON_CONTENT_TYPE};

const FALLBACK_SERIALIZATION_ERROR_BODY: &[u8] =
    br#"{"status":500,"title":"Internal Server Error","detail":"failed to serialize problem response"}"#;

/// Serializes `problem` into an RFC 9457 `application/problem+json` HTTP [`Response`].
///
/// Attaches `x-correlation-id` when `correlation_id` is `Some` and forms a valid HTTP header
/// value. Never panics: if JSON serialization fails, falls back cleanly to a minimal static
/// `500 Internal Server Error` problem payload.
#[must_use]
pub(crate) fn problem_json_response<T: Serialize>(
    status: StatusCode,
    correlation_id: Option<&str>,
    problem: &T,
) -> Response {
    let (final_status, body) = match serde_json::to_vec(problem) {
        Ok(bytes) => (status, Body::from(bytes)),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Body::from(FALLBACK_SERIALIZATION_ERROR_BODY),
        ),
    };

    let mut response = Response::new(body);
    *response.status_mut() = final_status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(PROBLEM_JSON_CONTENT_TYPE),
    );

    if let Some(id) = correlation_id.map(str::trim).filter(|s| !s.is_empty())
        && let Ok(value) = HeaderValue::from_str(id)
    {
        response
            .headers_mut()
            .insert(HeaderName::from_static(HEADER_CORRELATION_ID), value);
    }

    response
}

#[cfg(test)]
#[expect(clippy::indexing_slicing, reason = "unit test assertions")]
mod tests {
    use axum::body::to_bytes;
    use serde::Serialize;

    use super::*;

    #[derive(Serialize)]
    struct SampleProblem {
        status: u16,
        title: &'static str,
        detail: &'static str,
    }

    #[tokio::test]
    async fn problem_json_response_sets_status_content_type_and_correlation_id() {
        let problem = SampleProblem {
            status: 422,
            title: "Unprocessable Entity",
            detail: "invalid field",
        };
        let resp =
            problem_json_response(StatusCode::UNPROCESSABLE_ENTITY, Some("corr-123"), &problem);

        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE),
            Some(&HeaderValue::from_static(PROBLEM_JSON_CONTENT_TYPE))
        );
        assert_eq!(
            resp.headers().get(HEADER_CORRELATION_ID),
            Some(&HeaderValue::from_static("corr-123"))
        );

        let bytes = to_bytes(resp.into_body(), 1024)
            .await
            .expect("body readable");
        let parsed: serde_json::Value =
            serde_json::from_slice(&bytes).expect("valid JSON problem payload");
        assert_eq!(parsed["status"], 422);
        assert_eq!(parsed["title"], "Unprocessable Entity");
        assert_eq!(parsed["detail"], "invalid field");
    }

    #[tokio::test]
    async fn problem_json_response_falls_back_on_serialization_error_and_ignores_bad_header() {
        struct FailingSerialize;
        impl Serialize for FailingSerialize {
            fn serialize<S: serde::Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("boom"))
            }
        }

        let resp = problem_json_response(
            StatusCode::BAD_REQUEST,
            Some("invalid\r\nheader"),
            &FailingSerialize,
        );
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE),
            Some(&HeaderValue::from_static(PROBLEM_JSON_CONTENT_TYPE))
        );
        assert!(resp.headers().get(HEADER_CORRELATION_ID).is_none());

        let bytes = to_bytes(resp.into_body(), 1024)
            .await
            .expect("fallback body readable");
        let parsed: serde_json::Value =
            serde_json::from_slice(&bytes).expect("valid fallback JSON");
        assert_eq!(parsed["status"], 500);
    }
}
