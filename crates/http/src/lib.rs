#![forbid(unsafe_code)]
//! Composable Axum 0.8 HTTP primitives organized by request lifecycle (`protocol`, `request`,
//! `response`, `middleware`, `routing`, `security`) while retaining all `0.2.0` module paths
//! (`admission`, `cors`, `headers`, `module`, `observation`, `problem`, `stack`).

pub mod admission;
pub mod cors;
pub mod headers;
pub mod middleware;
pub mod module;
pub mod observation;
pub mod problem;
pub mod protocol;
pub mod request;
pub mod response;
pub mod routing;
pub mod security;
pub mod stack;
