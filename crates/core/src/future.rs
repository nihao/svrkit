//! Canonical boxed `Send` future alias shared across dyn-compatible workspace traits.

use core::future::Future;
use core::pin::Pin;

/// Canonical boxed `Send` future alias used by object-safe async traits across `svrkit`.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
