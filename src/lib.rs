#![forbid(unsafe_code)]
//! `svrkit` — safe, lightweight Rust HTTP server foundation kit.
//!
//! Public APIs are organized strictly by namespaced module re-exports gated by Cargo features:
//!
//! - **Zero-Tokio kernel** (always enabled): [`core`] (semantic errors, idempotency, pagination,
//!   crypto, retry classification, typed IDs/timestamps, zero-I/O `Clock`; opt-in `aead` for
//!   deterministic AES-256-GCM envelope encryption, `money` for exact
//!   minor-unit arithmetic and `outbox` for transactional outbox domain model, worker, and SQL
//!   stores), [`config`] (settings validation, `${ENV}` templates, redacted secrets, optional
//!   `toml`/`dotenv`), and [`runtime`] (`EpochClock` implementing `core::Clock`,
//!   `CancellationToken`, pure readiness, plus optional `telemetry` and `rustls-ring` process
//!   bootstrap; enable `runtime` for Tokio lifecycle, `ReadinessRegistry`, `TaskSupervisor`, and
//!   bounded blocking executors).
//! - **Pure HTTP protocol** (`http`, zero Axum/Tokio): RFC 9457 Problem Details and HTTP status
//!   projection, `409`/`422` idempotency mismatch mapping, Basic/Bearer header parsing,
//!   origin/cookie/CSRF rules, strict `HttpBaseUrl` hygiene, `OutboundUrlPolicy`, webhook HMAC
//!   verification, ETags, safe `Content-Disposition` formatting, and incremental SSE decoding.
//! - **Web & host composition**:
//!   - `axum`: assemble routes with `svrkit::axum::RouterBuilder::new()` (recommended
//!     `HttpDefaults` 1 MiB body limit, 512 global in-flight guardrail with health-probe
//!     exemption, 15s header timeout, security headers, single span, and `404`/`405` Problem
//!     fallbacks) or `RouterBuilder::bare()` (raw Axum), isolated `RouteGroup`s, `ApiError`,
//!     `ReplyWithEtag::from_idempotent`, and `health_router`.
//!   - `server` (default): run any built router with `svrkit::server::Server`, `StartupContext`,
//!     and `ServerParts` for graceful drain and supervised task cleanup.
//!   - `testing`: drive routers in-process with `svrkit::testing::{TestContext, TestClient}`
//!     sharing one controllable clock, readiness registry, and metrics collector.
//! - **Optional adapters**: `iam` (composes `iam-access` + `iam-identity`, with stateless
//!   credentials/sessions in `svrkit::iam::credential` / `svrkit::iam::identity`; opt-in
//!   `iam-password` for Argon2id), `http-client` (exposes `http_client` with `OutboundUrlPolicy`;
//!   add `http-client-router` for zero-port in-memory `axum::Router` transport and
//!   `http-client-oidc` for bounded `oauth2` v5 `AsyncHttpClient` transport at
//!   `http_client::oidc`), `notify` (zero-Tokio
//!   multi-channel core; enable `notify-http` for Webhook/IM/HTTP-Email providers), `workflow`
//!   (zero-Tokio FSM & approval engine; automatically enables `svrkit::workflow::sql` when
//!   combined with `sqlite`/`postgres`), `ledger` (zero-Tokio double-entry ledger & holds with
//!   weak-dep `sqlite`/`postgres`), `payment` (zero-Tokio channel-neutral payment/refund FSM,
//!   gateway port & reconciliation with weak-dep `sqlite`/`postgres`), `llm`, `s3-presign`
//!   (exposes `object_store` with zero-Tokio SigV4; add `object-store` for async storage backends),
//!   `openapi` (plus `openapi-export`, `openapi-axum`, `openapi-utoipa`, `openapi-schemars`,
//!   `openapi-scalar`), `sqlite` / `postgres` (unified `svrkit::db` powered by `sqlx 0.8`),
//!   `wechat` / `wechat-miniapp` / `wechat-pay-v3` (provider-layer WeChat Mini Program codecs,
//!   crypto, OpenAPI client, and WeChat Pay v3 gateway/webhook adapter), and
//!   `mcp-gateway` (exposes `mcp_gateway`).
//! - **Selective prelude**: import [`prelude`] for the 15 highest-frequency names matching active
//!   features without glob-exporting third-party crates.
#![cfg_attr(
    all(doctest, feature = "server", feature = "testing"),
    doc = include_str!("../README.md")
)]

pub mod prelude;

pub use svrkit_config as config;
pub use svrkit_core as core;
pub use svrkit_runtime as runtime;

#[cfg(feature = "axum")]
pub use svrkit_axum as axum;
#[cfg(any(feature = "sqlite", feature = "postgres"))]
pub use svrkit_db as db;
#[cfg(feature = "http")]
pub use svrkit_http as http;
#[cfg(feature = "http-client")]
pub use svrkit_http_client as http_client;
#[cfg(any(
    feature = "iam-access",
    feature = "iam-identity",
    feature = "iam-password"
))]
pub use svrkit_iam as iam;
#[cfg(feature = "ledger")]
pub use svrkit_ledger as ledger;
#[cfg(feature = "llm")]
pub use svrkit_llm as llm;
#[cfg(feature = "mcp-gateway")]
pub use svrkit_mcp_gateway as mcp_gateway;
#[cfg(feature = "notify")]
pub use svrkit_notify as notify;
#[cfg(feature = "s3-presign")]
pub use svrkit_object_store as object_store;
#[cfg(feature = "openapi")]
pub use svrkit_openapi as openapi;
#[cfg(feature = "payment")]
pub use svrkit_payment as payment;
#[cfg(feature = "server")]
pub use svrkit_server as server;
#[cfg(feature = "testing")]
pub use svrkit_testing as testing;
#[cfg(feature = "wechat")]
pub use svrkit_wechat as wechat;
#[cfg(feature = "workflow")]
pub use svrkit_workflow as workflow;
