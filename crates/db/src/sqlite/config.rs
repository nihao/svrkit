//! Hardened SQLite pool configuration ([`SqlitePoolConfig`], 100% private fields + builder).

use std::path::Path;
use std::time::Duration;

use svrkit_core::runtime::EpochClock;

use crate::sqlite::error::SqliteError;
use crate::sqlite::uri::ParsedSqliteUri;

/// Default reader pool size (`4`).
pub const DEFAULT_MAX_READ_CONNECTIONS: u32 = 4;
/// Default connection acquire timeout (`5s`).
pub const DEFAULT_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);
/// Default SQLite `PRAGMA busy_timeout` (`5s`).
pub const DEFAULT_BUSY_TIMEOUT: Duration = Duration::from_secs(5);
/// Default SQLite WAL auto-checkpoint threshold (`1000` pages).
pub const DEFAULT_WAL_AUTOCHECKPOINT: u32 = 1000;

/// Durable `PRAGMA synchronous` posture for file-backed SQLite WAL pools.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SqliteSynchronous {
    /// `PRAGMA synchronous = NORMAL;` (standard WAL balance: crash-safe with high throughput).
    #[default]
    Normal,
    /// `PRAGMA synchronous = FULL;` (strict fsync on every transaction commit).
    Full,
}

impl SqliteSynchronous {
    #[must_use]
    pub const fn pragma_sql(self) -> &'static str {
        match self {
            Self::Normal => "PRAGMA synchronous = NORMAL;",
            Self::Full => "PRAGMA synchronous = FULL;",
        }
    }
}

/// Hardened 1-writer + N-reader SQLite pool configuration (100% private fields + builder).
#[derive(Debug, Clone)]
pub struct SqlitePoolConfig {
    database_url: String,
    max_read_connections: u32,
    acquire_timeout: Duration,
    busy_timeout: Duration,
    foreign_keys: bool,
    synchronous: SqliteSynchronous,
    wal_autocheckpoint: Option<u32>,
    disable_statement_logging: bool,
    clock: EpochClock,
}

impl SqlitePoolConfig {
    /// Creates a hardened [`SqlitePoolConfig`] targeting `database_url`.
    #[must_use]
    pub fn new(database_url: impl Into<String>) -> Self {
        Self {
            database_url: database_url.into(),
            max_read_connections: DEFAULT_MAX_READ_CONNECTIONS,
            acquire_timeout: DEFAULT_ACQUIRE_TIMEOUT,
            busy_timeout: DEFAULT_BUSY_TIMEOUT,
            foreign_keys: true,
            synchronous: SqliteSynchronous::Normal,
            wal_autocheckpoint: Some(DEFAULT_WAL_AUTOCHECKPOINT),
            disable_statement_logging: true,
            clock: EpochClock::system(),
        }
    }

    /// Creates a hardened [`SqlitePoolConfig`] for an isolated shared-cache in-memory database.
    #[must_use]
    pub fn in_memory() -> Self {
        Self::new(":memory:")
    }

    /// Creates a hardened [`SqlitePoolConfig`] targeting a filesystem database at `path`.
    #[must_use]
    pub fn file(path: impl AsRef<Path>) -> Self {
        Self::new(format!("sqlite:{}", path.as_ref().display()))
    }

    /// Sets the reader pool maximum connection count (must be `>= 1`).
    #[must_use]
    pub const fn with_max_read_connections(mut self, max_read_connections: u32) -> Self {
        self.max_read_connections = max_read_connections;
        self
    }

    /// Sets the pool acquire timeout applied to BOTH writer and reader pools (must be `> 0`).
    #[must_use]
    pub const fn with_acquire_timeout(mut self, acquire_timeout: Duration) -> Self {
        self.acquire_timeout = acquire_timeout;
        self
    }

    /// Sets SQLite's `busy_timeout` applied to BOTH writer and reader connections (must be `> 0`).
    #[must_use]
    pub const fn with_busy_timeout(mut self, busy_timeout: Duration) -> Self {
        self.busy_timeout = busy_timeout;
        self
    }

    /// Enables or disables `PRAGMA foreign_keys` (defaults to `true`).
    #[must_use]
    pub const fn with_foreign_keys(mut self, foreign_keys: bool) -> Self {
        self.foreign_keys = foreign_keys;
        self
    }

    /// Sets `PRAGMA synchronous` (`Normal` or `Full`) for file-backed WAL pools.
    #[must_use]
    pub const fn with_synchronous(mut self, synchronous: SqliteSynchronous) -> Self {
        self.synchronous = synchronous;
        self
    }

    /// Sets optional `PRAGMA wal_autocheckpoint` page threshold for file-backed WAL pools.
    #[must_use]
    pub const fn with_wal_autocheckpoint(mut self, pages: Option<u32>) -> Self {
        self.wal_autocheckpoint = pages;
        self
    }

    /// Controls whether `sqlx` SQL statement debug logging is disabled (defaults to `true`).
    #[must_use]
    pub const fn with_disable_statement_logging(mut self, disable: bool) -> Self {
        self.disable_statement_logging = disable;
        self
    }

    /// Overrides the injected [`EpochClock`].
    #[must_use]
    pub fn with_clock(mut self, clock: EpochClock) -> Self {
        self.clock = clock;
        self
    }

    #[must_use]
    pub fn database_url(&self) -> &str {
        &self.database_url
    }

    #[must_use]
    pub const fn max_read_connections(&self) -> u32 {
        self.max_read_connections
    }

    #[must_use]
    pub const fn acquire_timeout(&self) -> Duration {
        self.acquire_timeout
    }

    #[must_use]
    pub const fn busy_timeout(&self) -> Duration {
        self.busy_timeout
    }

    #[must_use]
    pub const fn foreign_keys(&self) -> bool {
        self.foreign_keys
    }

    #[must_use]
    pub const fn synchronous(&self) -> SqliteSynchronous {
        self.synchronous
    }

    #[must_use]
    pub const fn wal_autocheckpoint(&self) -> Option<u32> {
        self.wal_autocheckpoint
    }

    #[must_use]
    pub const fn disable_statement_logging(&self) -> bool {
        self.disable_statement_logging
    }

    #[must_use]
    pub const fn clock(&self) -> &EpochClock {
        &self.clock
    }

    /// Validates all configuration bounds and URI parameters, returning the parsed URI and
    /// validated `busy_timeout` in milliseconds.
    pub fn validate(&self) -> Result<(ParsedSqliteUri, u32), SqliteError> {
        if self.max_read_connections == 0 {
            return Err(SqliteError::InvalidConfig(
                "max_read_connections must be at least 1".to_owned(),
            ));
        }
        if self.acquire_timeout.is_zero() {
            return Err(SqliteError::InvalidConfig(
                "acquire_timeout must be greater than zero".to_owned(),
            ));
        }
        if self.busy_timeout.is_zero() {
            return Err(SqliteError::InvalidConfig(
                "busy_timeout must be greater than zero".to_owned(),
            ));
        }
        let busy_ms_i32 = i32::try_from(self.busy_timeout.as_millis()).map_err(|_| {
            SqliteError::InvalidConfig("busy_timeout exceeds i32::MAX milliseconds".to_owned())
        })?;
        let busy_ms = u32::try_from(busy_ms_i32)
            .map_err(|_| SqliteError::InvalidConfig("busy_timeout must be positive".to_owned()))?;
        if let Some(pages) = self.wal_autocheckpoint
            && pages == 0
        {
            return Err(SqliteError::InvalidConfig(
                "wal_autocheckpoint must be >= 1 page when set".to_owned(),
            ));
        }
        let parsed = ParsedSqliteUri::parse(&self.database_url)?;
        Ok((parsed, busy_ms))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_validation_enforces_positive_bounds_and_uri() -> Result<(), Box<dyn std::error::Error>>
    {
        let cfg = SqlitePoolConfig::in_memory()
            .with_max_read_connections(6)
            .with_acquire_timeout(Duration::from_secs(3))
            .with_busy_timeout(Duration::from_secs(4))
            .with_foreign_keys(true)
            .with_synchronous(SqliteSynchronous::Full);
        let (parsed, busy_ms) = cfg.validate()?;
        assert!(parsed.is_in_memory());
        assert_eq!(busy_ms, 4_000);
        assert_eq!(cfg.max_read_connections(), 6);
        assert_eq!(cfg.acquire_timeout(), Duration::from_secs(3));
        assert_eq!(cfg.synchronous(), SqliteSynchronous::Full);

        assert!(
            SqlitePoolConfig::in_memory()
                .with_max_read_connections(0)
                .validate()
                .is_err()
        );
        assert!(
            SqlitePoolConfig::in_memory()
                .with_acquire_timeout(Duration::ZERO)
                .validate()
                .is_err()
        );
        assert!(
            SqlitePoolConfig::in_memory()
                .with_busy_timeout(Duration::ZERO)
                .validate()
                .is_err()
        );
        assert!(
            SqlitePoolConfig::in_memory()
                .with_wal_autocheckpoint(Some(0))
                .validate()
                .is_err()
        );
        Ok(())
    }
}
