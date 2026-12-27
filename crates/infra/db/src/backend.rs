//! Shared database backend discriminants, execution results, durability modes, and writer lock
//! wait statistics.

use std::fmt;
#[cfg(feature = "sqlite")]
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Deserialize;

/// Active database driver backend backing a [`crate::Db`] or [`crate::DbTx`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DbBackend {
    Sqlite,
    Postgres,
}

impl DbBackend {
    /// Returns the lowercase canonical backend name (`"sqlite"` or `"postgres"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sqlite => "sqlite",
            Self::Postgres => "postgres",
        }
    }

    /// Returns `" FOR UPDATE"` on PostgreSQL and `""` on SQLite (whose write transactions already
    /// serialize via `BEGIN IMMEDIATE`).
    #[must_use]
    pub const fn for_update_clause(self) -> &'static str {
        match self {
            Self::Sqlite => "",
            Self::Postgres => " FOR UPDATE",
        }
    }
}

impl fmt::Display for DbBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Result summary returned by executing a DML statement on [`crate::DbTx`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DbExecResult {
    pub rows_affected: u64,
}

impl DbExecResult {
    /// Returns the number of rows affected by the statement.
    #[must_use]
    pub const fn rows_affected(self) -> u64 {
        self.rows_affected
    }
}

/// SQLite `PRAGMA synchronous` durability mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SynchronousMode {
    /// `PRAGMA synchronous = NORMAL;` — standard safe and fast WAL default.
    #[default]
    Normal,
    /// `PRAGMA synchronous = FULL;` — maximum durability with extra fsync overhead.
    Full,
}

#[cfg(feature = "sqlite")]
impl SynchronousMode {
    pub(crate) const fn pragma_sql(self) -> &'static str {
        match self {
            Self::Normal => "PRAGMA synchronous = NORMAL;",
            Self::Full => "PRAGMA synchronous = FULL;",
        }
    }
}

/// Lock-free microsecond wait-time statistics for acquiring the dedicated SQLite writer connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WriteLockWaitStats {
    pub acquisitions: u64,
    pub total_wait_micros: u64,
    pub max_wait_micros: u64,
    pub last_wait_micros: u64,
}

impl WriteLockWaitStats {
    /// Returns the mean wait duration in microseconds (`0` when `acquisitions == 0`).
    #[must_use]
    pub const fn avg_wait_micros(&self) -> u64 {
        match self.total_wait_micros.checked_div(self.acquisitions) {
            Some(avg) => avg,
            None => 0,
        }
    }
}

#[cfg(feature = "sqlite")]
#[derive(Default)]
pub(crate) struct AtomicWriteLockWaitStats {
    acquisitions: AtomicU64,
    total_wait_micros: AtomicU64,
    max_wait_micros: AtomicU64,
    last_wait_micros: AtomicU64,
}

#[cfg(feature = "sqlite")]
impl AtomicWriteLockWaitStats {
    pub(crate) fn record(&self, wait_micros: u64) {
        self.acquisitions.fetch_add(1, Ordering::AcqRel);
        self.total_wait_micros
            .fetch_add(wait_micros, Ordering::Relaxed);
        self.max_wait_micros
            .fetch_max(wait_micros, Ordering::Relaxed);
        self.last_wait_micros.store(wait_micros, Ordering::Relaxed);
    }

    pub(crate) fn snapshot(&self) -> WriteLockWaitStats {
        WriteLockWaitStats {
            acquisitions: self.acquisitions.load(Ordering::Acquire),
            total_wait_micros: self.total_wait_micros.load(Ordering::Relaxed),
            max_wait_micros: self.max_wait_micros.load(Ordering::Relaxed),
            last_wait_micros: self.last_wait_micros.load(Ordering::Relaxed),
        }
    }
}
