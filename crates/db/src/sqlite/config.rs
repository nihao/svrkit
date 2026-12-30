//! Hardened SQLite pool configuration ([`SqlitePoolConfig`]).

use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Deserializer};
use svrkit_core::config::{ConfigIssues, ValidateConfig};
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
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

#[derive(Deserialize)]
struct RawSqlitePoolConfig {
    #[serde(default = "default_sqlite_url")]
    database_url: String,
    #[serde(default = "default_max_read_connections")]
    max_read_connections: u32,
    #[serde(default = "default_acquire_timeout_ms")]
    acquire_timeout_ms: u64,
    #[serde(default = "default_busy_timeout_ms")]
    busy_timeout_ms: u64,
    #[serde(default = "default_true")]
    foreign_keys: bool,
    #[serde(default)]
    synchronous: SqliteSynchronous,
    #[serde(default = "default_wal_autocheckpoint")]
    wal_autocheckpoint: Option<u32>,
    #[serde(default = "default_true")]
    disable_statement_logging: bool,
}

fn default_sqlite_url() -> String {
    ":memory:".to_owned()
}

const fn default_max_read_connections() -> u32 {
    DEFAULT_MAX_READ_CONNECTIONS
}

const fn default_acquire_timeout_ms() -> u64 {
    5_000
}

const fn default_busy_timeout_ms() -> u64 {
    5_000
}

const fn default_true() -> bool {
    true
}

const fn default_wal_autocheckpoint() -> Option<u32> {
    Some(DEFAULT_WAL_AUTOCHECKPOINT)
}

impl<'de> Deserialize<'de> for SqlitePoolConfig {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawSqlitePoolConfig::deserialize(deserializer)?;
        let mut cfg = Self::new(raw.database_url);
        cfg.max_read_connections = raw.max_read_connections;
        cfg.acquire_timeout = Duration::from_millis(raw.acquire_timeout_ms);
        cfg.busy_timeout = Duration::from_millis(raw.busy_timeout_ms);
        cfg.foreign_keys = raw.foreign_keys;
        cfg.synchronous = raw.synchronous;
        cfg.wal_autocheckpoint = raw.wal_autocheckpoint;
        cfg.disable_statement_logging = raw.disable_statement_logging;
        Ok(cfg)
    }
}

impl ValidateConfig for SqlitePoolConfig {
    fn validate(&self, issues: &mut ConfigIssues) {
        if self.max_read_connections == 0 {
            issues.push(
                "sqlite.max_read_connections",
                "max_read_connections must be at least 1",
            );
        }
        if self.acquire_timeout.is_zero() {
            issues.push(
                "sqlite.acquire_timeout",
                "acquire_timeout must be greater than zero",
            );
        }
        if self.busy_timeout.is_zero() {
            issues.push(
                "sqlite.busy_timeout",
                "busy_timeout must be greater than zero",
            );
        } else if i32::try_from(self.busy_timeout.as_millis()).is_err() {
            issues.push(
                "sqlite.busy_timeout",
                "busy_timeout exceeds i32::MAX milliseconds",
            );
        }
        if let Some(pages) = self.wal_autocheckpoint
            && pages == 0
        {
            issues.push(
                "sqlite.wal_autocheckpoint",
                "wal_autocheckpoint must be >= 1 page when set",
            );
        }
        if let Err(err) = ParsedSqliteUri::parse(&self.database_url) {
            issues.push("sqlite.database_url", err.to_string());
        }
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

        let parsed: SqlitePoolConfig = serde_json::from_value(serde_json::json!({
            "database_url": ":memory:",
            "max_read_connections": 8,
            "acquire_timeout_ms": 2500,
            "busy_timeout_ms": 3000,
            "synchronous": "full",
            "wal_autocheckpoint": 500
        }))?;
        assert_eq!(parsed.max_read_connections, 8);
        assert_eq!(parsed.acquire_timeout, Duration::from_millis(2500));
        assert_eq!(parsed.busy_timeout, Duration::from_millis(3000));
        assert_eq!(parsed.synchronous, SqliteSynchronous::Full);
        assert_eq!(parsed.wal_autocheckpoint, Some(500));

        let mut issues = ConfigIssues::new();
        ValidateConfig::validate(&parsed, &mut issues);
        assert!(issues.is_empty());

        let mut bad_cfg = SqlitePoolConfig::in_memory();
        bad_cfg.max_read_connections = 0;
        bad_cfg.busy_timeout = Duration::ZERO;
        let mut bad_issues = ConfigIssues::new();
        ValidateConfig::validate(&bad_cfg, &mut bad_issues);
        assert_eq!(bad_issues.len(), 2);
        Ok(())
    }
}
