//! Declarative, serde-deserializable [`HttpServerConfig`] slice for `svrkit-server`.

use std::net::{AddrParseError, SocketAddr};
use std::time::Duration;

use serde::Deserialize;

use crate::server::Server;
use crate::shutdown::GRACEFUL_SHUTDOWN_TIMEOUT;

const DEFAULT_BIND_ADDR: &str = "127.0.0.1:8080";
const DEFAULT_DRAIN_TIMEOUT_MS: u64 = 30_000;

fn default_bind_addr() -> String {
    DEFAULT_BIND_ADDR.to_owned()
}

const fn default_drain_timeout_ms() -> u64 {
    DEFAULT_DRAIN_TIMEOUT_MS
}

/// Composable, `#[derive(Deserialize)]` HTTP server configuration slice embedding cleanly into
/// downstream application settings structs.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct HttpServerConfig {
    /// TCP socket address to bind (defaults to `"127.0.0.1:8080"`).
    #[serde(default = "default_bind_addr")]
    pub bind: String,
    /// Graceful connection drain timeout in milliseconds (defaults to `30_000`, matching
    /// [`GRACEFUL_SHUTDOWN_TIMEOUT`]).
    #[serde(default = "default_drain_timeout_ms")]
    pub drain_timeout_ms: u64,
    /// Optional post-drain background task cleanup timeout in milliseconds.
    #[serde(default)]
    pub cleanup_timeout_ms: Option<u64>,
}

impl Default for HttpServerConfig {
    fn default() -> Self {
        Self {
            bind: default_bind_addr(),
            drain_timeout_ms: DEFAULT_DRAIN_TIMEOUT_MS,
            cleanup_timeout_ms: None,
        }
    }
}

impl HttpServerConfig {
    /// Creates an [`HttpServerConfig`] bound to `bind` with default shutdown timeouts.
    #[must_use]
    pub fn new(bind: impl Into<String>) -> Self {
        Self {
            bind: bind.into(),
            ..Self::default()
        }
    }

    /// Parses [`Self::bind`] into a [`SocketAddr`].
    pub fn parse_bind_addr(&self) -> Result<SocketAddr, AddrParseError> {
        self.bind.trim().parse()
    }

    /// Returns the effective graceful connection drain [`Duration`] (falling back to
    /// [`GRACEFUL_SHUTDOWN_TIMEOUT`] if `drain_timeout_ms == 0`).
    #[must_use]
    pub const fn drain_timeout(&self) -> Duration {
        if self.drain_timeout_ms == 0 {
            GRACEFUL_SHUTDOWN_TIMEOUT
        } else {
            Duration::from_millis(self.drain_timeout_ms)
        }
    }

    /// Builds a configured [`Server`] from this config slice.
    pub fn into_server(&self) -> Result<Server, AddrParseError> {
        let addr = self.parse_bind_addr()?;
        let mut server = Server::new(addr).with_drain_timeout(self.drain_timeout());
        if let Some(ms) = self.cleanup_timeout_ms
            && ms > 0
        {
            server = server.with_cleanup_timeout(Duration::from_millis(ms));
        }
        Ok(server)
    }
}
