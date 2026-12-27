//! Pure HTTP status code retryability classification backed by [`svrkit_http::status_retry`].

pub use svrkit_http::status_retry::{
    classify_http_status_code as classify_http_status, is_transient_http_status,
};
