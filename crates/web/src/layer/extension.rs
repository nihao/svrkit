//! Zero-allocation, zero-`Box::pin` generic Tower [`Layer`] / [`Service`] injecting a typed
//! value into `http::Request::extensions_mut()`.

use std::task::{Context, Poll};

use http::Request;
use tower::{Layer, Service};

/// Generic Tower [`Layer`] attaching a cloned `T` to every incoming request's extensions.
#[derive(Debug, Clone, Copy)]
pub struct ExtensionLayer<T> {
    value: T,
}

impl<T> ExtensionLayer<T> {
    /// Creates an [`ExtensionLayer`] that inserts `value` into request extensions.
    #[must_use]
    pub const fn new(value: T) -> Self {
        Self { value }
    }

    /// Borrows the stored extension value.
    #[must_use]
    pub const fn value(&self) -> &T {
        &self.value
    }
}

impl<S, T: Clone> Layer<S> for ExtensionLayer<T> {
    type Service = ExtensionService<S, T>;

    fn layer(&self, inner: S) -> Self::Service {
        ExtensionService {
            inner,
            value: self.value.clone(),
        }
    }
}

/// Zero-allocation Tower [`Service`] produced by [`ExtensionLayer`].
#[derive(Debug, Clone)]
pub struct ExtensionService<S, T> {
    inner: S,
    value: T,
}

impl<S, T, ReqBody> Service<Request<ReqBody>> for ExtensionService<S, T>
where
    S: Service<Request<ReqBody>>,
    T: Clone + Send + Sync + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = S::Future;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<ReqBody>) -> Self::Future {
        req.extensions_mut().insert(self.value.clone());
        self.inner.call(req)
    }
}
