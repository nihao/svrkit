//! Composable Axum HTTP primitives: strict headers, CORS policies, concurrency/body admission,
//! correlation/UUIDv7 observation helpers, and reusable middleware stacks.

pub mod admission;
pub mod cors;
pub mod headers;
pub mod observation;
pub mod stack;
