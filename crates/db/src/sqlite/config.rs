//! Hardened SQLite pool configuration ([`SqlitePoolConfig`]).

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

/// Hardened 1-writer + N-reader SQLite pool configuration.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct SqlitePoolConfig {
    /// Target SQLite URL (`:memory:`, `file:...`, or `sqlite:...`).
    pub database_url: String,
    /// Reader pool maximum connection count (must be `>= 1`).
    pub max_read_connections: u32,
    /// Pool acquire timeout applied to both writer and reader pools (must be `> 0`).
    pub acquire_timeout: Duration,
    /// SQLite `PRAGMA busy_timeout` applied to both writer and reader connections (must be `> 0`).
    pub busy_timeout: Duration,
    /// Enables or disables `PRAGMA foreign_keys` (`true` by default).
    pub foreign_keys: bool,
    /// `PRAGMA synchronous` posture for file-backed WAL pools.
    pub synchronous: SqliteSynchronous,
    /// Optional `PRAGMA wal_autocheckpoint` page threshold for file-backed WAL pools.
    pub wal_autocheckpoint: Option<u32>,
    /// Disables `sqlx` SQL statement debug logging (`true` by default).
    pub disable_statement_logging: bool,
    /// Injected wall-clock source.
    pub clock: EpochClock,
}

impl Default for SqlitePoolConfig {
    fn default() -> Self {
        Self::in_memory()
    }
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
        let mut cfg = SqlitePoolConfig::in_memory();
        cfg.max_read_connections = 6;
        cfg.acquire_timeout = Duration::from_secs(3);
        cfg.busy_timeout = Duration::from_secs(4);
        cfg.foreign_keys = true;
        cfg.synchronous = SqliteSynchronous::Full;
        let (parsed, busy_ms) = cfg.validate()?;
        assert!(parsed.is_in_memory());
        assert_eq!(busy_ms, 4_000);
        assert_eq!(cfg.max_read_connections, 6);
        assert_eq!(cfg.acquire_timeout, Duration::from_secs(3));
        assert_eq!(cfg.synchronous, SqliteSynchronous::Full);

        let mut bad = SqlitePoolConfig::in_memory();
        bad.max_read_connections = 0;
        assert!(bad.validate().is_err());

        let mut bad = SqlitePoolConfig::in_memory();
        bad.acquire_timeout = Duration::ZERO;
        assert!(bad.validate().is_err());

        let mut bad = SqlitePoolConfig::in_memory();
        bad.busy_timeout = Duration::ZERO;
        assert!(bad.validate().is_err());

        let mut bad = SqlitePoolConfig::in_memory();
        bad.wal_autocheckpoint = Some(0);
        assert!(bad.validate().is_err());
        Ok(())
    }
}
