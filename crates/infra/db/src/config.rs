//! Unified deserializable [`DbConfig`], SQLite pool configuration, and hardened PostgreSQL
//! session/pool configuration (`SET search_path = pg_catalog, "{app_schema}"`).

use std::fmt;
use std::time::Duration;

use serde::Deserialize;
use svrkit_config::{ConfigIssues, require_non_empty, require_positive_u32, require_positive_u64};
use svrkit_core::SecretString;
use svrkit_runtime::EpochClock;

use crate::backend::{DbBackend, SynchronousMode};
use crate::error::DbError;
use crate::identifier::{MAX_PG_IDENTIFIER_LEN, validate_pg_identifier};

/// Default number of SQLite WAL read-only connections in file mode.
pub const DEFAULT_READ_POOL_SIZE: usize = 4;

/// Default SQLite `PRAGMA busy_timeout` duration (`5s`).
pub const DEFAULT_BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// Default pool acquire timeout (`2s`).
pub const DEFAULT_POOL_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(2);

/// Default pool idle connection timeout (`5m`).
pub const DEFAULT_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Default pool maximum connection lifetime (`30m`).
pub const DEFAULT_POOL_MAX_LIFETIME: Duration = Duration::from_secs(1800);

/// Minimum clamped PG `statement_timeout` in milliseconds (never `0`).
pub const MIN_STATEMENT_TIMEOUT_MS: u64 = 50;
/// Maximum clamped PG `statement_timeout` in milliseconds (`5m`).
pub const MAX_STATEMENT_TIMEOUT_MS: u64 = 300_000;

/// Minimum clamped PG `lock_timeout` in milliseconds (never `0`).
pub const MIN_LOCK_TIMEOUT_MS: u64 = 50;
/// Maximum clamped PG `lock_timeout` in milliseconds (`60s`).
pub const MAX_LOCK_TIMEOUT_MS: u64 = 60_000;

/// Minimum clamped PG `idle_in_transaction_session_timeout` in milliseconds (never `0`).
pub const MIN_IDLE_IN_TX_TIMEOUT_MS: u64 = 50;
/// Maximum clamped PG `idle_in_transaction_session_timeout` in milliseconds (`60s`).
pub const MAX_IDLE_IN_TX_TIMEOUT_MS: u64 = 60_000;

/// Default hardened PG `statement_timeout` (`30s`).
pub const DEFAULT_STATEMENT_TIMEOUT: Duration = Duration::from_secs(30);
/// Default hardened PG `lock_timeout` (`5s`).
pub const DEFAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(5);
/// Default hardened PG `idle_in_transaction_session_timeout` (`10s`).
pub const DEFAULT_IDLE_IN_TX_TIMEOUT: Duration = Duration::from_secs(10);

/// Clamps a duration to `[min_ms, max_ms]` milliseconds without overflow.
#[must_use]
pub fn clamp_timeout_ms(duration: Duration, min_ms: u64, max_ms: u64) -> u64 {
    let raw = u64::try_from(duration.as_millis()).unwrap_or(max_ms);
    raw.clamp(min_ms, max_ms)
}

/// Hardened PostgreSQL `search_path` posture (`D0.6-3`).
///
/// `pg_catalog` is ALWAYS pinned first to prevent CVE-2018-1058 function/operator shadowing.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum PgSearchPath {
    /// Strict `SET search_path = pg_catalog;` (requires explicit `"schema"."table"` references).
    #[default]
    CatalogOnly,
    /// Controlled application schema `SET search_path = pg_catalog, "{app_schema}";`
    /// allowing unqualified table names while keeping `pg_catalog` first.
    CatalogThenSchema(String),
}

impl PgSearchPath {
    /// Creates a validated `pg_catalog, "{app_schema}"` search path.
    pub fn catalog_then_schema(schema: &str) -> Result<Self, DbError> {
        validate_pg_identifier(schema)?;
        Ok(Self::CatalogThenSchema(schema.to_owned()))
    }

    /// Returns the exact SQL `SET search_path = ...` clause (without trailing semicolon).
    #[must_use]
    pub fn set_sql(&self) -> String {
        match self {
            Self::CatalogOnly => "SET search_path = pg_catalog".to_owned(),
            Self::CatalogThenSchema(schema) => {
                format!("SET search_path = pg_catalog, \"{schema}\"")
            }
        }
    }

    /// Returns the exact value PostgreSQL reports via `pg_catalog.current_setting('search_path')`.
    #[must_use]
    pub fn expected_setting(&self) -> String {
        match self {
            Self::CatalogOnly => "pg_catalog".to_owned(),
            Self::CatalogThenSchema(schema) => format!("pg_catalog, \"{schema}\""),
        }
    }
}

/// Per-connection PostgreSQL session hardening parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgSessionConfig {
    pub search_path: PgSearchPath,
    pub statement_timeout: Option<Duration>,
    pub lock_timeout: Option<Duration>,
    pub idle_in_transaction_session_timeout: Option<Duration>,
}

impl PgSessionConfig {
    /// Hardened application defaults: `search_path = pg_catalog`, `statement_timeout = 30s`,
    /// `lock_timeout = 5s`, `idle_in_transaction_session_timeout = 10s`.
    #[must_use]
    pub const fn hardened() -> Self {
        Self {
            search_path: PgSearchPath::CatalogOnly,
            statement_timeout: Some(DEFAULT_STATEMENT_TIMEOUT),
            lock_timeout: Some(DEFAULT_LOCK_TIMEOUT),
            idle_in_transaction_session_timeout: Some(DEFAULT_IDLE_IN_TX_TIMEOUT),
        }
    }

    /// Administrative session defaults: pins `search_path = pg_catalog` without imposing short
    /// statement/lock timeouts.
    #[must_use]
    pub const fn admin() -> Self {
        Self {
            search_path: PgSearchPath::CatalogOnly,
            statement_timeout: None,
            lock_timeout: None,
            idle_in_transaction_session_timeout: None,
        }
    }

    /// Configures a validated application schema after `pg_catalog`:
    /// `SET search_path = pg_catalog, "{schema}";`.
    pub fn with_app_schema(mut self, schema: &str) -> Result<Self, DbError> {
        self.search_path = PgSearchPath::catalog_then_schema(schema)?;
        Ok(self)
    }

    #[must_use]
    pub fn with_search_path(mut self, search_path: PgSearchPath) -> Self {
        self.search_path = search_path;
        self
    }

    #[must_use]
    pub const fn with_statement_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.statement_timeout = timeout;
        self
    }

    #[must_use]
    pub const fn with_lock_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.lock_timeout = timeout;
        self
    }

    #[must_use]
    pub const fn with_idle_in_transaction_session_timeout(
        mut self,
        timeout: Option<Duration>,
    ) -> Self {
        self.idle_in_transaction_session_timeout = timeout;
        self
    }

    /// Validates the configured `search_path` identifier (if any).
    pub fn validate(&self) -> Result<(), DbError> {
        if let PgSearchPath::CatalogThenSchema(schema) = &self.search_path {
            validate_pg_identifier(schema)?;
        }
        Ok(())
    }
}

impl Default for PgSessionConfig {
    fn default() -> Self {
        Self::hardened()
    }
}

/// Builds the deterministic `after_connect` SQL statement string for `session`.
#[must_use]
pub fn build_session_init_sql(session: &PgSessionConfig) -> String {
    let mut parts = vec![session.search_path.set_sql()];
    if let Some(timeout) = session.statement_timeout {
        let ms = clamp_timeout_ms(timeout, MIN_STATEMENT_TIMEOUT_MS, MAX_STATEMENT_TIMEOUT_MS);
        parts.push(format!("SET statement_timeout = '{ms}ms'"));
    }
    if let Some(timeout) = session.lock_timeout {
        let ms = clamp_timeout_ms(timeout, MIN_LOCK_TIMEOUT_MS, MAX_LOCK_TIMEOUT_MS);
        parts.push(format!("SET lock_timeout = '{ms}ms'"));
    }
    if let Some(timeout) = session.idle_in_transaction_session_timeout {
        let ms = clamp_timeout_ms(
            timeout,
            MIN_IDLE_IN_TX_TIMEOUT_MS,
            MAX_IDLE_IN_TX_TIMEOUT_MS,
        );
        parts.push(format!(
            "SET idle_in_transaction_session_timeout = '{ms}ms'"
        ));
    }
    let mut sql = parts.join("; ");
    sql.push(';');
    sql
}

/// Builds the exact `after_release` cleanliness SQL verifying `search_path`,
/// `transaction_read_only = 'off'`, no assigned transaction ID, and clean statement timestamp.
#[must_use]
pub fn build_after_release_health_sql(search_path: &PgSearchPath) -> String {
    let expected = search_path.expected_setting();
    format!(
        "SELECT \
            pg_catalog.current_setting('search_path') = '{expected}' \
            AND pg_catalog.current_setting('transaction_read_only') = 'off' \
            AND pg_catalog.pg_current_xact_id_if_assigned() IS NULL \
            AND pg_catalog.now() = pg_catalog.statement_timestamp()"
    )
}

/// Configuration for opening a SQLite [`crate::Db`].
#[derive(Debug, Clone)]
pub struct SqlitePoolConfig {
    /// Number of read-only WAL reader connections in file mode (`>= 1`).
    pub read_pool_size: usize,
    /// `PRAGMA busy_timeout` duration applied to every connection.
    pub busy_timeout: Duration,
    /// `PRAGMA synchronous` durability mode applied to the writer connection.
    pub synchronous: SynchronousMode,
    /// Enforces `PRAGMA foreign_keys = ON` on every connection when `true`.
    pub foreign_keys: bool,
    /// Optional `PRAGMA wal_autocheckpoint` page threshold applied to the writer connection.
    pub wal_autocheckpoint: Option<u32>,
    /// Clock used for migrations and helper timestamps.
    pub clock: EpochClock,
}

impl Default for SqlitePoolConfig {
    fn default() -> Self {
        Self {
            read_pool_size: DEFAULT_READ_POOL_SIZE,
            busy_timeout: DEFAULT_BUSY_TIMEOUT,
            synchronous: SynchronousMode::Normal,
            foreign_keys: true,
            wal_autocheckpoint: None,
            clock: EpochClock::system(),
        }
    }
}

impl SqlitePoolConfig {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub const fn with_read_pool_size(mut self, read_pool_size: usize) -> Self {
        self.read_pool_size = read_pool_size;
        self
    }

    #[must_use]
    pub const fn with_busy_timeout(mut self, busy_timeout: Duration) -> Self {
        self.busy_timeout = busy_timeout;
        self
    }

    #[must_use]
    pub const fn with_synchronous(mut self, synchronous: SynchronousMode) -> Self {
        self.synchronous = synchronous;
        self
    }

    #[must_use]
    pub const fn with_foreign_keys(mut self, foreign_keys: bool) -> Self {
        self.foreign_keys = foreign_keys;
        self
    }

    #[must_use]
    pub const fn with_wal_autocheckpoint(mut self, pages: u32) -> Self {
        self.wal_autocheckpoint = Some(pages);
        self
    }

    #[must_use]
    pub fn with_clock(mut self, clock: EpochClock) -> Self {
        self.clock = clock;
        self
    }

    #[cfg(feature = "sqlite")]
    pub(crate) fn validate(&self, file_mode: bool) -> Result<u64, DbError> {
        if file_mode && self.read_pool_size == 0 {
            return Err(DbError::InvalidConfig(
                "read_pool_size must be at least 1 in file mode".to_owned(),
            ));
        }
        u64::try_from(self.busy_timeout.as_millis())
            .map_err(|_| DbError::InvalidConfig("busy_timeout exceeds supported range".to_owned()))
    }
}

/// Value-typed configuration for constructing a hardened PostgreSQL [`crate::Db`].
#[derive(Debug, Clone)]
pub struct PgPoolConfig {
    pub max_connections: u32,
    pub min_connections: u32,
    pub acquire_timeout: Duration,
    pub idle_timeout: Option<Duration>,
    pub max_lifetime: Option<Duration>,
    pub test_before_acquire: bool,
    pub application_name: Option<String>,
    pub disable_statement_logging: bool,
    pub session: PgSessionConfig,
    pub clock: EpochClock,
}

impl PgPoolConfig {
    /// Hardened runtime pool defaults: pinned `search_path`, bounded timeouts,
    /// `disable_statement_logging = true`, and `after_release` dirty-session verification.
    #[must_use]
    pub fn hardened(max_connections: u32) -> Self {
        Self {
            max_connections,
            min_connections: 0,
            acquire_timeout: DEFAULT_POOL_ACQUIRE_TIMEOUT,
            idle_timeout: Some(DEFAULT_POOL_IDLE_TIMEOUT),
            max_lifetime: Some(DEFAULT_POOL_MAX_LIFETIME),
            test_before_acquire: false,
            application_name: None,
            disable_statement_logging: true,
            session: PgSessionConfig::hardened(),
            clock: EpochClock::system(),
        }
    }

    /// Administrative pool defaults without short statement/lock timeouts.
    #[must_use]
    pub fn admin(max_connections: u32) -> Self {
        Self {
            max_connections,
            min_connections: 0,
            acquire_timeout: Duration::from_secs(10),
            idle_timeout: Some(DEFAULT_POOL_IDLE_TIMEOUT),
            max_lifetime: Some(DEFAULT_POOL_MAX_LIFETIME),
            test_before_acquire: false,
            application_name: None,
            disable_statement_logging: false,
            session: PgSessionConfig::admin(),
            clock: EpochClock::system(),
        }
    }

    /// Sets `SET search_path = pg_catalog, "{schema}";` for unqualified application tables.
    pub fn with_app_schema(mut self, schema: &str) -> Result<Self, DbError> {
        self.session = self.session.with_app_schema(schema)?;
        Ok(self)
    }

    #[must_use]
    pub const fn with_min_connections(mut self, min_connections: u32) -> Self {
        self.min_connections = min_connections;
        self
    }

    #[must_use]
    pub const fn with_acquire_timeout(mut self, timeout: Duration) -> Self {
        self.acquire_timeout = timeout;
        self
    }

    #[must_use]
    pub const fn with_idle_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.idle_timeout = timeout;
        self
    }

    #[must_use]
    pub const fn with_max_lifetime(mut self, lifetime: Option<Duration>) -> Self {
        self.max_lifetime = lifetime;
        self
    }

    #[must_use]
    pub const fn with_test_before_acquire(mut self, enabled: bool) -> Self {
        self.test_before_acquire = enabled;
        self
    }

    #[must_use]
    pub fn with_application_name(mut self, name: impl Into<String>) -> Self {
        self.application_name = Some(name.into());
        self
    }

    #[must_use]
    pub const fn with_disable_statement_logging(mut self, disabled: bool) -> Self {
        self.disable_statement_logging = disabled;
        self
    }

    #[must_use]
    pub fn with_session(mut self, session: PgSessionConfig) -> Self {
        self.session = session;
        self
    }

    #[must_use]
    pub fn with_clock(mut self, clock: EpochClock) -> Self {
        self.clock = clock;
        self
    }

    /// Validates pool bounds, `application_name`, and `session.search_path`.
    pub fn validate(&self) -> Result<(), DbError> {
        if self.max_connections == 0 {
            return Err(DbError::InvalidConfig(
                "max_connections must be greater than zero".to_owned(),
            ));
        }
        if self.min_connections > self.max_connections {
            return Err(DbError::InvalidConfig(format!(
                "min_connections ({}) exceeds max_connections ({})",
                self.min_connections, self.max_connections
            )));
        }
        if self.acquire_timeout.is_zero() {
            return Err(DbError::InvalidConfig(
                "acquire_timeout must be greater than zero".to_owned(),
            ));
        }
        if let Some(name) = &self.application_name
            && (name.trim().is_empty()
                || name.len() > MAX_PG_IDENTIFIER_LEN
                || name.chars().any(char::is_control))
        {
            return Err(DbError::InvalidConfig(
                "invalid PostgreSQL application_name".to_owned(),
            ));
        }
        self.session.validate()?;
        Ok(())
    }
}

const fn default_max_connections() -> u32 {
    16
}

const fn default_read_pool_size() -> usize {
    DEFAULT_READ_POOL_SIZE
}

const fn default_acquire_timeout_ms() -> u64 {
    DEFAULT_POOL_ACQUIRE_TIMEOUT.as_millis() as u64
}

const fn default_busy_timeout_ms() -> u64 {
    DEFAULT_BUSY_TIMEOUT.as_millis() as u64
}

const fn default_true() -> bool {
    true
}

/// Standard composable database configuration slice (`Deserialize` + `.validate(&mut ConfigIssues)`)
/// supporting seamless switching between `:memory:` SQLite, WAL SQLite files, and hardened
/// PostgreSQL via `url`.
#[derive(Clone, Deserialize)]
pub struct DbConfig {
    /// Connection URL (`sqlite::memory:`, `sqlite://app.db`, `postgres://...`, `postgresql://...`).
    pub url: SecretString,
    /// Optional controlled PostgreSQL application schema (`SET search_path = pg_catalog, "{schema}"`).
    /// When `None`, defaults to `public` for PostgreSQL unless `strict_catalog_only` is `true`.
    #[serde(default)]
    pub app_schema: Option<String>,
    /// When `true` on PostgreSQL, pins `SET search_path = pg_catalog` strictly (requires explicit
    /// schema-qualified table names).
    #[serde(default)]
    pub strict_catalog_only: bool,
    /// Maximum PostgreSQL pool connections.
    #[serde(default = "default_max_connections")]
    pub max_connections: u32,
    /// Minimum PostgreSQL pool connections.
    #[serde(default)]
    pub min_connections: u32,
    /// Number of SQLite WAL read-only connections in file mode.
    #[serde(default = "default_read_pool_size")]
    pub read_pool_size: usize,
    /// Pool acquire timeout in milliseconds.
    #[serde(default = "default_acquire_timeout_ms")]
    pub acquire_timeout_ms: u64,
    /// SQLite `PRAGMA busy_timeout` in milliseconds.
    #[serde(default = "default_busy_timeout_ms")]
    pub busy_timeout_ms: u64,
    /// Optional PG `statement_timeout` override in milliseconds (`None` uses hardened `30s` default).
    #[serde(default)]
    pub statement_timeout_ms: Option<u64>,
    /// Optional PG `lock_timeout` override in milliseconds (`None` uses hardened `5s` default).
    #[serde(default)]
    pub lock_timeout_ms: Option<u64>,
    /// Optional PG `idle_in_transaction_session_timeout` override in milliseconds (`None` uses `10s`).
    #[serde(default)]
    pub idle_in_tx_timeout_ms: Option<u64>,
    /// SQLite `PRAGMA synchronous` durability mode.
    #[serde(default)]
    pub synchronous: SynchronousMode,
    /// Enforces SQLite `PRAGMA foreign_keys = ON`.
    #[serde(default = "default_true")]
    pub foreign_keys: bool,
    /// Disables SQLx statement logging on PostgreSQL connections.
    #[serde(default = "default_true")]
    pub disable_statement_logging: bool,
    /// Optional PostgreSQL `application_name`.
    #[serde(default)]
    pub application_name: Option<String>,
}

impl fmt::Debug for DbConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DbConfig")
            .field("url", &"[REDACTED]")
            .field("app_schema", &self.app_schema)
            .field("strict_catalog_only", &self.strict_catalog_only)
            .field("max_connections", &self.max_connections)
            .field("min_connections", &self.min_connections)
            .field("read_pool_size", &self.read_pool_size)
            .field("acquire_timeout_ms", &self.acquire_timeout_ms)
            .field("busy_timeout_ms", &self.busy_timeout_ms)
            .field("synchronous", &self.synchronous)
            .field("foreign_keys", &self.foreign_keys)
            .field("disable_statement_logging", &self.disable_statement_logging)
            .field("application_name", &self.application_name)
            .finish()
    }
}

impl DbConfig {
    /// Creates a [`DbConfig`] with hardened defaults for the given connection `url`.
    #[must_use]
    pub fn new(url: impl Into<SecretString>) -> Self {
        Self {
            url: url.into(),
            app_schema: None,
            strict_catalog_only: false,
            max_connections: default_max_connections(),
            min_connections: 0,
            read_pool_size: default_read_pool_size(),
            acquire_timeout_ms: default_acquire_timeout_ms(),
            busy_timeout_ms: default_busy_timeout_ms(),
            statement_timeout_ms: None,
            lock_timeout_ms: None,
            idle_in_tx_timeout_ms: None,
            synchronous: SynchronousMode::Normal,
            foreign_keys: true,
            disable_statement_logging: true,
            application_name: None,
        }
    }

    /// Creates a [`DbConfig`] targeting an in-memory SQLite database (`sqlite::memory:`).
    #[must_use]
    pub fn in_memory() -> Self {
        Self::new("sqlite::memory:")
    }

    /// Sets the controlled PostgreSQL application schema (`SET search_path = pg_catalog, "{schema}"`).
    #[must_use]
    pub fn with_app_schema(mut self, schema: impl Into<String>) -> Self {
        self.app_schema = Some(schema.into());
        self.strict_catalog_only = false;
        self
    }

    /// Enables strict `SET search_path = pg_catalog` mode on PostgreSQL.
    #[must_use]
    pub const fn with_strict_catalog_only(mut self, enabled: bool) -> Self {
        self.strict_catalog_only = enabled;
        self
    }

    /// Detects the target [`DbBackend`] from the URL scheme.
    pub fn detect_backend(&self) -> Result<DbBackend, DbError> {
        let raw = self.url.expose_secret().trim();
        if raw.starts_with("sqlite:") || raw == ":memory:" {
            Ok(DbBackend::Sqlite)
        } else if raw.starts_with("postgres://") || raw.starts_with("postgresql://") {
            Ok(DbBackend::Postgres)
        } else {
            Err(DbError::InvalidConfig(
                "database url must start with `sqlite:`, `postgres://`, or `postgresql://`"
                    .to_owned(),
            ))
        }
    }

    /// Validates all configuration invariants and records any issues into `issues`.
    pub fn validate(&self, issues: &mut ConfigIssues) {
        let _ = issues.record(
            "db.url",
            require_non_empty("db", "url", self.url.expose_secret()),
        );
        let _ = issues.record("db.url", self.detect_backend());
        let _ = issues.record(
            "db.max_connections",
            require_positive_u32("db", "max_connections", self.max_connections),
        );
        if self.min_connections > self.max_connections {
            issues.push(
                "db.min_connections",
                format!(
                    "min_connections ({}) exceeds max_connections ({})",
                    self.min_connections, self.max_connections
                ),
            );
        }
        let _ = issues.record(
            "db.read_pool_size",
            require_positive_u64("db", "read_pool_size", self.read_pool_size as u64),
        );
        let _ = issues.record(
            "db.acquire_timeout_ms",
            require_positive_u64("db", "acquire_timeout_ms", self.acquire_timeout_ms),
        );
        if let Some(schema) = &self.app_schema {
            let _ = issues.record("db.app_schema", validate_pg_identifier(schema));
        }
        if let Some(name) = &self.application_name
            && (name.trim().is_empty()
                || name.len() > MAX_PG_IDENTIFIER_LEN
                || name.chars().any(char::is_control))
        {
            issues.push("db.application_name", "invalid PostgreSQL application_name");
        }
    }

    /// Converts SQLite settings from this [`DbConfig`] into a [`SqlitePoolConfig`].
    #[must_use]
    pub fn to_sqlite_pool_config(&self, clock: EpochClock) -> SqlitePoolConfig {
        SqlitePoolConfig {
            read_pool_size: self.read_pool_size,
            busy_timeout: Duration::from_millis(self.busy_timeout_ms),
            synchronous: self.synchronous,
            foreign_keys: self.foreign_keys,
            wal_autocheckpoint: None,
            clock,
        }
    }

    /// Converts PostgreSQL settings from this [`DbConfig`] into a validated [`PgPoolConfig`].
    pub fn to_pg_pool_config(&self, clock: EpochClock) -> Result<PgPoolConfig, DbError> {
        let search_path = if self.strict_catalog_only {
            PgSearchPath::CatalogOnly
        } else {
            let schema = self.app_schema.as_deref().unwrap_or("public");
            PgSearchPath::catalog_then_schema(schema)?
        };
        let session = PgSessionConfig {
            search_path,
            statement_timeout: Some(
                self.statement_timeout_ms
                    .map_or(DEFAULT_STATEMENT_TIMEOUT, Duration::from_millis),
            ),
            lock_timeout: Some(
                self.lock_timeout_ms
                    .map_or(DEFAULT_LOCK_TIMEOUT, Duration::from_millis),
            ),
            idle_in_transaction_session_timeout: Some(
                self.idle_in_tx_timeout_ms
                    .map_or(DEFAULT_IDLE_IN_TX_TIMEOUT, Duration::from_millis),
            ),
        };
        let cfg = PgPoolConfig {
            max_connections: self.max_connections,
            min_connections: self.min_connections,
            acquire_timeout: Duration::from_millis(self.acquire_timeout_ms),
            idle_timeout: Some(DEFAULT_POOL_IDLE_TIMEOUT),
            max_lifetime: Some(DEFAULT_POOL_MAX_LIFETIME),
            test_before_acquire: false,
            application_name: self.application_name.clone(),
            disable_statement_logging: self.disable_statement_logging,
            session,
            clock,
        };
        cfg.validate()?;
        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pg_session_pins_pg_catalog_first_and_clamps_timeouts() {
        let strict = build_session_init_sql(&PgSessionConfig::admin());
        assert_eq!(strict, "SET search_path = pg_catalog;");

        let app = PgSessionConfig::hardened()
            .with_app_schema("app")
            .expect("valid schema")
            .with_statement_timeout(Some(Duration::ZERO))
            .with_lock_timeout(Some(Duration::from_secs(999)));
        let sql = build_session_init_sql(&app);
        assert_eq!(
            sql,
            "SET search_path = pg_catalog, \"app\"; SET statement_timeout = '50ms'; SET lock_timeout = '60000ms'; SET idle_in_transaction_session_timeout = '10000ms';"
        );
        let health = build_after_release_health_sql(&app.search_path);
        assert!(
            health.contains("pg_catalog.current_setting('search_path') = 'pg_catalog, \"app\"'")
        );
    }

    #[test]
    fn db_config_redacts_url_and_validates_fields() {
        let cfg = DbConfig::new("postgres://user:supersecret@localhost/app").with_app_schema("app");
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("supersecret"));
        assert!(dbg.contains("[REDACTED]"));

        let mut issues = ConfigIssues::new();
        cfg.validate(&mut issues);
        assert!(issues.is_empty());
        assert_eq!(cfg.detect_backend().expect("pg"), DbBackend::Postgres);
    }
}
