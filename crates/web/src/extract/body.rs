//! Axum bounded body reading helpers.

use axum::body::{Body, Bytes, to_bytes};
use tokio::time::Instant;

/// Errors returned by [`read_bounded_body`].
#[derive(Debug, thiserror::Error)]
pub enum BodyReadError {
    #[error("request body read exceeded server deadline")]
    Timeout(#[source] tokio::time::error::Elapsed),
    #[error("request body exceeded byte limit")]
    LengthLimit,
    #[error("failed to read request body")]
    InvalidBody(#[source] axum::Error),
}

/// Returns `true` if any error in `error`'s `.source()` chain is an
/// [`http_body_util::LengthLimitError`].
#[must_use]
pub fn is_length_limit_error(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut current = Some(error);
    while let Some(err) = current {
        if err.is::<http_body_util::LengthLimitError>() {
            return true;
        }
        current = err.source();
    }
    false
}

/// Reads an HTTP body up to `limit` bytes before `deadline`.
pub async fn read_bounded_body(
    body: Body,
    limit: usize,
    deadline: Instant,
) -> Result<Bytes, BodyReadError> {
    tokio::time::timeout_at(deadline, to_bytes(body, limit))
        .await
        .map_err(BodyReadError::Timeout)?
        .map_err(|err| {
            if is_length_limit_error(&err) {
                BodyReadError::LengthLimit
            } else {
                BodyReadError::InvalidBody(err)
            }
        })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn read_bounded_body_enforces_limit() -> Result<(), Box<dyn std::error::Error>> {
        let dl = Instant::now() + Duration::from_secs(5);
        assert_eq!(
            read_bounded_body(Body::from("hello"), 8, dl)
                .await?
                .as_ref(),
            b"hello"
        );
        assert!(matches!(
            read_bounded_body(Body::from("0123456789"), 4, dl).await,
            Err(BodyReadError::LengthLimit)
        ));
        Ok(())
    }
}
