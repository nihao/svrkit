//! Ergonomic cursor and numbered pagination Axum extractors backed by `svrkit-core` pagination
//! primitives ([`PageLimit`], [`CursorPage`], [`NumberedPage`], and bounded Base64URL JSON cursors).

use core::ops::Deref;

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use svrkit_core::pagination::DEFAULT_MAX_CURSOR_BYTES;
use svrkit_core::{
    ApplicationError, CursorPage, NumberedPage, PageLimit, decode_optional_bounded_json_cursor,
    encode_bounded_json_cursor,
};

use crate::request::Query;
use crate::response::{ApiError, IntoApiResult as _};

#[derive(Debug, Deserialize)]
struct RawCursorQuery {
    limit: Option<usize>,
    cursor: Option<String>,
}

/// Validated keyset/cursor pagination parameters extracted by [`CursorQuery`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CursorRequest<C> {
    limit: PageLimit,
    cursor: Option<C>,
}

impl<C> CursorRequest<C> {
    /// Returns the validated non-zero [`PageLimit`].
    #[must_use]
    pub const fn limit(&self) -> PageLimit {
        self.limit
    }

    /// Returns `limit + 1` as `i64` for SQL lookahead `LIMIT $n` bindings.
    #[must_use]
    pub const fn fetch_limit_i64(&self) -> i64 {
        self.limit.fetch_limit_i64()
    }

    /// Borrows the decoded cursor, if supplied by the caller.
    #[must_use]
    pub const fn cursor(&self) -> Option<&C> {
        self.cursor.as_ref()
    }

    /// Consumes this request and returns `(limit, cursor)`.
    #[must_use]
    pub fn into_parts(self) -> (PageLimit, Option<C>) {
        (self.limit, self.cursor)
    }

    /// Truncates lookahead `rows` to `self.limit()` and encodes `next_cursor` as a bounded
    /// Base64URL JSON string when `rows.len() > self.limit().get()`.
    pub fn paginate_encoded<T>(
        &self,
        rows: Vec<T>,
        make_cursor: impl FnOnce(&T) -> C,
    ) -> Result<CursorPage<T, String>, ApplicationError>
    where
        C: Serialize,
    {
        self.limit
            .try_paginate(rows, |last| {
                encode_bounded_json_cursor(&make_cursor(last), DEFAULT_MAX_CURSOR_BYTES)
            })
            .map_err(ApplicationError::from)
    }
}

/// Problem-JSON Axum extractor parsing `?limit=<n>&cursor=<base64url>` with compile-time default
/// and maximum limit bounds (`DEFAULT_LIMIT = 20`, `MAX_LIMIT = 100`).
///
/// Rejects out-of-range limits with `400 INVALID_PAGE_LIMIT` and malformed/oversized cursors with
/// `400 INVALID_CURSOR`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CursorQuery<C, const DEFAULT_LIMIT: usize = 20, const MAX_LIMIT: usize = 100>(
    pub CursorRequest<C>,
);

impl<C, const DEFAULT_LIMIT: usize, const MAX_LIMIT: usize>
    CursorQuery<C, DEFAULT_LIMIT, MAX_LIMIT>
{
    /// Unwraps the inner [`CursorRequest<C>`].
    #[must_use]
    pub fn into_inner(self) -> CursorRequest<C> {
        self.0
    }
}

impl<C, const DEFAULT_LIMIT: usize, const MAX_LIMIT: usize> Deref
    for CursorQuery<C, DEFAULT_LIMIT, MAX_LIMIT>
{
    type Target = CursorRequest<C>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<S, C, const DEFAULT_LIMIT: usize, const MAX_LIMIT: usize> FromRequestParts<S>
    for CursorQuery<C, DEFAULT_LIMIT, MAX_LIMIT>
where
    S: Send + Sync,
    C: DeserializeOwned + Send,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let Query(raw) = Query::<RawCursorQuery>::from_request_parts(parts, state).await?;
        let limit = PageLimit::resolve(raw.limit, DEFAULT_LIMIT, MAX_LIMIT).into_api()?;
        let cursor = decode_optional_bounded_json_cursor::<C>(
            raw.cursor.as_deref(),
            DEFAULT_MAX_CURSOR_BYTES,
        )
        .into_api()?;
        Ok(Self(CursorRequest { limit, cursor }))
    }
}

#[derive(Debug, Deserialize)]
struct RawNumberedQuery {
    page: Option<u64>,
    #[serde(alias = "pageSize", alias = "limit")]
    page_size: Option<usize>,
}

/// Validated 1-based offset pagination parameters extracted by [`NumberedQuery`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NumberedRequest {
    page: u64,
    page_size: PageLimit,
    offset: i64,
}

impl NumberedRequest {
    /// Returns the validated 1-based page number (`>= 1`).
    #[must_use]
    pub const fn page(self) -> u64 {
        self.page
    }

    /// Returns the validated non-zero page size.
    #[must_use]
    pub const fn page_size(self) -> PageLimit {
        self.page_size
    }

    /// Returns `page_size` as `i64` for SQL `LIMIT $n` bindings.
    #[must_use]
    pub const fn limit_i64(self) -> i64 {
        self.page_size.as_non_zero().get() as i64
    }

    /// Returns the overflow-checked 0-based row offset `(page - 1) * page_size` for SQL `OFFSET`.
    #[must_use]
    pub const fn offset_i64(self) -> i64 {
        self.offset
    }

    /// Wraps fetched `items` and `total_count` into a [`NumberedPage<T>`].
    #[must_use]
    pub fn paginate<T>(self, items: Vec<T>, total_count: u64) -> NumberedPage<T> {
        NumberedPage::new(items, self.page, self.page_size.get() as u64, total_count)
    }
}

/// Problem-JSON Axum extractor parsing `?page=<1..>&page_size=<1..MAX_LIMIT>` (also accepting
/// `pageSize` / `limit` aliases) with checked `i64` SQL offset calculation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NumberedQuery<const DEFAULT_LIMIT: usize = 20, const MAX_LIMIT: usize = 100>(
    pub NumberedRequest,
);

impl<const DEFAULT_LIMIT: usize, const MAX_LIMIT: usize> NumberedQuery<DEFAULT_LIMIT, MAX_LIMIT> {
    /// Unwraps the inner [`NumberedRequest`].
    #[must_use]
    pub const fn into_inner(self) -> NumberedRequest {
        self.0
    }
}

impl<const DEFAULT_LIMIT: usize, const MAX_LIMIT: usize> Deref
    for NumberedQuery<DEFAULT_LIMIT, MAX_LIMIT>
{
    type Target = NumberedRequest;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<S, const DEFAULT_LIMIT: usize, const MAX_LIMIT: usize> FromRequestParts<S>
    for NumberedQuery<DEFAULT_LIMIT, MAX_LIMIT>
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let Query(raw) = Query::<RawNumberedQuery>::from_request_parts(parts, state).await?;
        let page = raw.page.unwrap_or(1);
        if page == 0 {
            return Err(ApiError::new(
                ApplicationError::bad_request("INVALID_PAGE", "Invalid page number")
                    .with_detail("page must be >= 1"),
            ));
        }
        let page_size = PageLimit::resolve(raw.page_size, DEFAULT_LIMIT, MAX_LIMIT).into_api()?;
        let Some(offset) = NumberedPage::<()>::checked_offset_i64(page, page_size.get() as u64)
        else {
            return Err(ApiError::new(
                ApplicationError::bad_request("INVALID_PAGE", "Pagination offset overflow")
                    .with_detail("requested page and page_size exceed addressable range"),
            ));
        };
        Ok(Self(NumberedRequest {
            page,
            page_size,
            offset,
        }))
    }
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::routing::get;
    use serde::{Deserialize, Serialize};
    use svrkit_core::encode_json_cursor;
    use tower::ServiceExt as _;

    use super::*;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct ItemCursor {
        id: String,
    }

    #[tokio::test]
    async fn cursor_query_decodes_valid_and_rejects_bad_limit_or_cursor() {
        let app = Router::new().route(
            "/items",
            get(
                |CursorQuery(req): CursorQuery<ItemCursor, 10, 50>| async move {
                    let page = req
                        .paginate_encoded(vec!["a", "b", "c"], |last| ItemCursor {
                            id: (*last).to_owned(),
                        })
                        .expect("paginate");
                    format!(
                        "limit={};cur={:?};next={}",
                        req.limit().get(),
                        req.cursor().map(|c| c.id.as_str()),
                        page.next_cursor.is_some()
                    )
                },
            ),
        );

        let cur = encode_json_cursor(&ItemCursor {
            id: "item-1".to_owned(),
        })
        .expect("encode");
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/items?limit=2&cursor={cur}"))
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("oneshot");
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024)
            .await
            .expect("body");
        assert_eq!(
            std::str::from_utf8(&bytes).expect("utf8"),
            "limit=2;cur=Some(\"item-1\");next=true"
        );

        // Over max limit -> 400
        let bad_limit = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/items?limit=51")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("oneshot");
        assert_eq!(bad_limit.status(), StatusCode::BAD_REQUEST);

        // Bad cursor -> 400
        let bad_cur = app
            .oneshot(
                Request::builder()
                    .uri("/items?cursor=!!!not-base64!!!")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("oneshot");
        assert_eq!(bad_cur.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn numbered_query_computes_offset_and_rejects_zero_or_overflow() {
        let app = Router::new().route(
            "/grid",
            get(|NumberedQuery(req): NumberedQuery<15, 50>| async move {
                format!(
                    "page={};limit={};offset={}",
                    req.page(),
                    req.limit_i64(),
                    req.offset_i64()
                )
            }),
        );

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/grid?page=3&page_size=25")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("oneshot");
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024)
            .await
            .expect("body");
        assert_eq!(
            std::str::from_utf8(&bytes).expect("utf8"),
            "page=3;limit=25;offset=50"
        );

        let zero_page = app
            .oneshot(
                Request::builder()
                    .uri("/grid?page=0")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("oneshot");
        assert_eq!(zero_page.status(), StatusCode::BAD_REQUEST);
    }
}
