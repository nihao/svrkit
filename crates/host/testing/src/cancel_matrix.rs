//! Per-`.await` suspension-point cancel-safety matrix utility ([`CancelMatrixPoll`],
//! [`run_cancel_matrix`]) and deterministic [`YieldOnce`] yield boundary.
//!
//! Systematically drops an async state machine at every `Poll::Pending` suspension index
//! `0..=N` and verifies caller-supplied post-drop invariants (such as restored semaphore permits,
//! released RAII guards, or recorded `RequestOutcome::Dropped` hooks) before running a final pass
//! to completion.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

/// Deterministic single-`.await` suspension boundary that yields [`Poll::Pending`] exactly once
/// (waking immediately) before resolving to `()`.
#[derive(Debug, Default)]
pub struct YieldOnce {
    yielded: bool,
}

impl YieldOnce {
    /// Creates a fresh [`YieldOnce`] future.
    #[must_use]
    pub const fn new() -> Self {
        Self { yielded: false }
    }
}

impl Future for YieldOnce {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.yielded {
            Poll::Ready(())
        } else {
            self.yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

/// Summary returned by [`CancelMatrixPoll::run`] / [`run_cancel_matrix`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CancelMatrixReport<T> {
    /// Number of `Poll::Pending` suspension points observed during the final completed pass.
    pub total_pending_steps: usize,
    /// Number of early-drop indices (`0..dropped_steps_tested`) exercised and verified.
    pub dropped_steps_tested: usize,
    /// Output produced by the final completed pass.
    pub final_output: T,
}

/// Manual poll driver exercising early-drop cancellation across `Poll::Pending` boundaries.
#[derive(Debug, Clone, Copy, Default)]
pub struct CancelMatrixPoll;

impl CancelMatrixPoll {
    /// Polls `fut` using [`Waker::noop`] and drops it immediately after observing
    /// `drop_after_pending` [`Poll::Pending`] transitions:
    /// - `Some(0)`: drops `fut` immediately before its first poll (`(None, 0)`).
    /// - `Some(k)` (`k >= 1`): drops `fut` immediately upon observing the `k`-th `Poll::Pending`.
    /// - `None`: polls `fut` until `Poll::Ready(output)` is returned.
    #[must_use]
    pub fn poll_until_drop<F: Future>(
        fut: F,
        drop_after_pending: Option<usize>,
    ) -> (Option<F::Output>, usize) {
        if drop_after_pending == Some(0) {
            drop(fut);
            return (None, 0);
        }

        let mut pinned = std::pin::pin!(fut);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut pending_seen = 0_usize;

        loop {
            match pinned.as_mut().poll(&mut cx) {
                Poll::Ready(out) => return (Some(out), pending_seen),
                Poll::Pending => {
                    pending_seen += 1;
                    if drop_after_pending.is_some_and(|target| pending_seen >= target) {
                        return (None, pending_seen);
                    }
                }
            }
        }
    }

    /// Exercises early drops at every suspension point `0..max_steps` for futures constructed by
    /// `make_fut`, invoking `assert_post_drop(k)` after each early drop at index `k`, and then
    /// runs a final pass to completion.
    ///
    /// Stops exploring drop indices early as soon as a constructed future completes with fewer
    /// than `k` `Poll::Pending` transitions, returning that completed pass as `final_output`.
    pub fn run<MakeFut, Fut, Check, E>(
        max_steps: usize,
        mut make_fut: MakeFut,
        mut assert_post_drop: Check,
    ) -> Result<CancelMatrixReport<Fut::Output>, E>
    where
        MakeFut: FnMut() -> Fut,
        Fut: Future,
        Check: FnMut(usize) -> Result<(), E>,
    {
        let mut dropped_steps_tested = 0_usize;

        for drop_at in 0..max_steps {
            let (out, seen) = Self::poll_until_drop(make_fut(), Some(drop_at));
            if let Some(final_output) = out {
                return Ok(CancelMatrixReport {
                    total_pending_steps: seen,
                    dropped_steps_tested,
                    final_output,
                });
            }
            assert_post_drop(drop_at)?;
            dropped_steps_tested += 1;
        }

        let (final_output, total_pending_steps) = Self::poll_to_completion(make_fut());
        Ok(CancelMatrixReport {
            total_pending_steps,
            dropped_steps_tested,
            final_output,
        })
    }

    /// Polls `fut` to completion using [`Waker::noop`], returning `(output, pending_steps)`.
    #[must_use]
    pub fn poll_to_completion<F: Future>(fut: F) -> (F::Output, usize) {
        let mut pinned = std::pin::pin!(fut);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut pending_seen = 0_usize;

        loop {
            match pinned.as_mut().poll(&mut cx) {
                Poll::Ready(out) => return (out, pending_seen),
                Poll::Pending => pending_seen += 1,
            }
        }
    }
}

/// Convenience entry point delegating to [`CancelMatrixPoll::run`].
pub fn run_cancel_matrix<MakeFut, Fut, Check, E>(
    max_steps: usize,
    make_fut: MakeFut,
    assert_post_drop: Check,
) -> Result<CancelMatrixReport<Fut::Output>, E>
where
    MakeFut: FnMut() -> Fut,
    Fut: Future,
    Check: FnMut(usize) -> Result<(), E>,
{
    CancelMatrixPoll::run(max_steps, make_fut, assert_post_drop)
}
