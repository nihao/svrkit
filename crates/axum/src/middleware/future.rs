//! Zero-allocation fast-path response future for Tower middleware.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

/// Response future for Tower middleware supporting zero-heap-allocation synchronous
/// short-circuits ([`Self::Immediate`]) alongside asynchronous downstream execution
/// ([`Self::Boxed`]).
pub enum ResponseFuture<Res, Err> {
    Immediate(Option<Result<Res, Err>>),
    Boxed(Pin<Box<dyn Future<Output = Result<Res, Err>> + Send>>),
}

impl<Res, Err> Unpin for ResponseFuture<Res, Err> {}

impl<Res, Err> ResponseFuture<Res, Err> {
    /// Returns a future that immediately resolves to `res` with zero heap allocation.
    #[must_use]
    pub const fn immediate(res: Result<Res, Err>) -> Self {
        Self::Immediate(Some(res))
    }

    /// Boxes an asynchronous response future for downstream execution.
    #[must_use]
    pub fn boxed<F>(fut: F) -> Self
    where
        F: Future<Output = Result<Res, Err>> + Send + 'static,
    {
        Self::Boxed(Box::pin(fut))
    }
}

impl<Res, Err> Future for ResponseFuture<Res, Err> {
    type Output = Result<Res, Err>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.get_mut() {
            Self::Immediate(slot) => match slot.take() {
                Some(res) => Poll::Ready(res),
                None => Poll::Pending,
            },
            Self::Boxed(fut) => fut.as_mut().poll(cx),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn response_future_resolves_immediate_and_boxed_paths() {
        let imm: ResponseFuture<u32, &'static str> = ResponseFuture::immediate(Ok(42));
        assert_eq!(imm.await, Ok(42));

        let imm_err: ResponseFuture<u32, &'static str> = ResponseFuture::immediate(Err("denied"));
        assert_eq!(imm_err.await, Err("denied"));

        let boxed: ResponseFuture<u32, &'static str> = ResponseFuture::boxed(async {
            tokio::task::yield_now().await;
            Ok(99)
        });
        assert_eq!(boxed.await, Ok(99));
    }
}
