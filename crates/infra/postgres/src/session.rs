//! Pure, zero-I/O PostgreSQL per-connection session hardening configuration and timeout
//! clamping (`SK-AR-02`).

use std::time::Duration;

/// Minimum clamped `statement_timeout` in milliseconds (never `0`, which disables PG timeouts).
pub const MIN_STATEMENT_TIMEOUT_MS: u64 = 50;
/// Maximum clamped `statement_timeout` in milliseconds (`5` minutes).
pub const MAX_STATEMENT_TIMEOUT_MS: u64 = 300_000;

/// Minimum clamped `lock_timeout` in milliseconds (never `0`, which disables PG timeouts).
pub const MIN_LOCK_TIMEOUT_MS: u64 = 50;
/// Maximum clamped `lock_timeout` in milliseconds (`60` seconds).
pub const MAX_LOCK_TIMEOUT_MS: u64 = 60_000;

/// Minimum clamped `idle_in_transaction_session_timeout` in milliseconds (never `0`).
pub const MIN_IDLE_IN_TX_TIMEOUT_MS: u64 = 50;
/// Maximum clamped `idle_in_transaction_session_timeout` in milliseconds (`60` seconds).
pub const MAX_IDLE_IN_TX_TIMEOUT_MS: u64 = 60_000;

/// Default hardened `statement_timeout` (`30s`).
pub const DEFAULT_STATEMENT_TIMEOUT: Duration = Duration::from_secs(30);
/// Default hardened `lock_timeout` (`5s`).
pub const DEFAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(5);
/// Default hardened `idle_in_transaction_session_timeout` (`10s`).
pub const DEFAULT_IDLE_IN_TX_TIMEOUT: Duration = Duration::from_secs(10);

/// Per-connection PostgreSQL session hardening parameters.
///
/// `search_path` is unconditionally pinned to `pg_catalog` on every connection.
/// Configured timeouts are clamped into safe non-zero millisecond bounds so a zero duration can
/// never accidentally disable PostgreSQL's server-side guards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PgSessionConfig {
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
            statement_timeout: Some(DEFAULT_STATEMENT_TIMEOUT),
            lock_timeout: Some(DEFAULT_LOCK_TIMEOUT),
            idle_in_transaction_session_timeout: Some(DEFAULT_IDLE_IN_TX_TIMEOUT),
        }
    }

    /// Administrative session defaults: pins `search_path = pg_catalog` without imposing short
    /// statement/lock timeouts (suitable for DDL/migrations).
    #[must_use]
    pub const fn admin() -> Self {
        Self {
            statement_timeout: None,
            lock_timeout: None,
            idle_in_transaction_session_timeout: None,
        }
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
}

impl Default for PgSessionConfig {
    fn default() -> Self {
        Self::hardened()
    }
}

/// Clamps a duration to `[min_ms, max_ms]` milliseconds without overflow.
#[must_use]
pub fn clamp_timeout_ms(duration: Duration, min_ms: u64, max_ms: u64) -> u64 {
    let raw = u64::try_from(duration.as_millis()).unwrap_or(max_ms);
    raw.clamp(min_ms, max_ms)
}

/// Builds the deterministic `after_connect` SQL statement string for `session`.
///
/// Always starts with `SET search_path = pg_catalog;`.
#[must_use]
pub fn build_session_init_sql(session: &PgSessionConfig) -> String {
    let mut parts = vec!["SET search_path = pg_catalog".to_owned()];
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_init_sql_pins_search_path_and_clamps_timeouts() {
        let low = build_session_init_sql(
            &PgSessionConfig::hardened()
                .with_statement_timeout(Some(Duration::ZERO))
                .with_lock_timeout(Some(Duration::from_millis(1)))
                .with_idle_in_transaction_session_timeout(Some(Duration::from_millis(5))),
        );
        assert_eq!(
            low,
            "SET search_path = pg_catalog; SET statement_timeout = '50ms'; SET lock_timeout = '50ms'; SET idle_in_transaction_session_timeout = '50ms';"
        );

        let high = build_session_init_sql(
            &PgSessionConfig::hardened()
                .with_statement_timeout(Some(Duration::from_secs(9_999)))
                .with_lock_timeout(Some(Duration::from_secs(999)))
                .with_idle_in_transaction_session_timeout(Some(Duration::MAX)),
        );
        assert_eq!(
            high,
            "SET search_path = pg_catalog; SET statement_timeout = '300000ms'; SET lock_timeout = '60000ms'; SET idle_in_transaction_session_timeout = '60000ms';"
        );

        let admin = build_session_init_sql(&PgSessionConfig::admin());
        assert_eq!(admin, "SET search_path = pg_catalog;");
    }
}
