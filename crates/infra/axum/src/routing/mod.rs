//! Generic modular routing primitives: [`RouteModule`], [`RouteGroup`], and [`RouterBuilder`]
//! supporting both already-bound `Router<()>` and shared-state `Router<S>` composition, isolated
//! per-group limits/timeouts/concurrency/layers, recommended [`crate::stack::HttpDefaults`], and
//! single-span global observation.
//!
//! Standalone routers such as [`crate::health::health_router`] or audited OpenAPI routers from
//! `svrkit-openapi` compose directly through [`RouterBuilder::merge`] and
//! [`RouterBuilder::merge_stateless`].

mod builder;
mod group;

pub use builder::RouterBuilder;
pub use group::{RouteGroup, RouteModule};
