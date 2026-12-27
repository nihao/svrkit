//! Conditional request precondition extractor: [`PreconditionHeaders`].

use crate::protocol::etag::{
    ConditionalMethod, IfMatchOutcome, IfNoneMatchOutcome, PreconditionError, evaluate_if_match,
    evaluate_if_none_match, require_if_match,
};
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{Method, header};
use svrkit_core::ApplicationError;

use crate::response::ApiError;

/// Extracts validated UTF-8 `If-Match` and `If-None-Match` header lists for RFC 9110 evaluation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PreconditionHeaders {
    if_match: Vec<String>,
    if_none_match: Vec<String>,
}

impl PreconditionHeaders {
    /// Returns all raw `If-Match` header values.
    #[must_use]
    pub fn if_match(&self) -> &[String] {
        &self.if_match
    }

    /// Returns all raw `If-None-Match` header values.
    #[must_use]
    pub fn if_none_match(&self) -> &[String] {
        &self.if_none_match
    }

    /// Returns `true` if at least one `If-Match` header was sent.
    #[must_use]
    pub fn has_if_match(&self) -> bool {
        !self.if_match.is_empty()
    }

    /// Returns `true` if at least one `If-None-Match` header was sent.
    #[must_use]
    pub fn has_if_none_match(&self) -> bool {
        !self.if_none_match.is_empty()
    }

    /// Evaluates optional `If-Match` using RFC 9110 strong comparison.
    pub fn evaluate_if_match(
        &self,
        current_etag: Option<&str>,
    ) -> Result<IfMatchOutcome, ApiError> {
        evaluate_if_match(&self.if_match, current_etag).map_err(|_| {
            ApiError::new(ApplicationError::bad_request(
                "INVALID_IF_MATCH",
                "Malformed If-Match header",
            ))
        })
    }

    /// Enforces a required `If-Match` precondition (`428` missing, `400` malformed, `412` mismatch).
    pub fn require_if_match(&self, current_etag: Option<&str>) -> Result<(), ApiError> {
        require_if_match(&self.if_match, current_etag).map_err(|err| match err {
            PreconditionError::MissingIfMatch => {
                ApiError::new(ApplicationError::precondition_required(
                    "PRECONDITION_REQUIRED",
                    "If-Match header is required",
                ))
            }
            PreconditionError::MalformedIfMatch => ApiError::new(ApplicationError::bad_request(
                "INVALID_IF_MATCH",
                "Malformed If-Match header",
            )),
            PreconditionError::PreconditionFailed => {
                ApiError::new(ApplicationError::precondition_failed(
                    "PRECONDITION_FAILED",
                    "If-Match precondition failed",
                ))
            }
        })
    }

    /// Evaluates `If-None-Match` using RFC 9110 weak comparison and `method` branching.
    pub fn evaluate_if_none_match(
        &self,
        current_etag: Option<&str>,
        method: &Method,
    ) -> Result<IfNoneMatchOutcome, ApiError> {
        let cond_method = ConditionalMethod::from_method(method);
        evaluate_if_none_match(&self.if_none_match, current_etag, cond_method).map_err(|_| {
            ApiError::new(ApplicationError::bad_request(
                "INVALID_IF_NONE_MATCH",
                "Malformed If-None-Match header",
            ))
        })
    }
}

impl<S: Send + Sync> FromRequestParts<S> for PreconditionHeaders {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let mut if_match = Vec::new();
        for raw in parts.headers.get_all(header::IF_MATCH) {
            let s = raw.to_str().map_err(|_| {
                ApiError::new(ApplicationError::bad_request(
                    "INVALID_IF_MATCH",
                    "If-Match header is not valid ASCII/UTF-8",
                ))
            })?;
            if_match.push(s.to_owned());
        }

        let mut if_none_match = Vec::new();
        for raw in parts.headers.get_all(header::IF_NONE_MATCH) {
            let s = raw.to_str().map_err(|_| {
                ApiError::new(ApplicationError::bad_request(
                    "INVALID_IF_NONE_MATCH",
                    "If-None-Match header is not valid ASCII/UTF-8",
                ))
            })?;
            if_none_match.push(s.to_owned());
        }

        Ok(Self {
            if_match,
            if_none_match,
        })
    }
}
