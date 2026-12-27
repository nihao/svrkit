//! Local filesystem [`crate::ObjectStorage`] backend with atomic same-directory temporary writes,
//! read/write concurrency bulkheads, bounded byte-range reads, and stale temp-file cleanup.

mod fs_util;
mod ops;
mod storage;

#[cfg(test)]
mod tests;

pub use storage::{CleanupReport, LocalFsConfig, LocalFsStorage};
