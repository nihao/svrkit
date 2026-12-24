//! Composable Axum HTTP primitives: strict headers, CORS policies, concurrency/body admission,
//! correlation/UUIDv7 observation middleware, RFC 9457 problem responses, modular app builders,
//! and reusable middleware stacks.

pub mod admission;
pub mod cors;
pub mod headers;
pub mod module;
pub mod observation;
pub mod problem;
pub mod stack;
