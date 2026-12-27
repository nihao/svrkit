//! Declarative, serde-deserializable [`ServerConfig`] slice for `svrkit-server`.

use std::net::{AddrParseError, SocketAddr};
use std::time::Duration;

use serde::Deserialize;
use svrkit_core::config::{
    ConfigIssues, ValidateConfig, require_non_zero_duration_ms,
    require_optional_non_zero_duration_ms,
};
use svrkit_core::runtime::TelemetryConfig;

use crate::server::Server;
use crate::shutdown::{GRACEFUL_SHUTDOWN_TIMEOUT, ProtocolLimits};

pub use svrkit_core::config::RuntimeEnv;

const DEFAULT_BIND_ADDR: &str = "127.0.0.1:8080";
const DEFAULT_DRAIN_TIMEOUT_MS: u64 = 30_000;

/// Default HTTP/1.1 header read timeout (`10s`) defending against Slowloris attacks.
pub const DEFAULT_HTTP1_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Default HTTP/1.1 per-connection maximum buffer size (`64 KiB`).
pub const DEFAULT_HTTP1_MAX_BUF_SIZE: usize = 64 * 1024;
/// Minimum HTTP/1.1 per-connection buffer size accepted by `hyper` (`8 KiB`).
pub const MIN_HTTP1_MAX_BUF_SIZE: usize = 8 * 1024;

/// Default HTTP/2 maximum concurrent streams per connection (`128`).
pub const DEFAULT_HTTP2_MAX_CONCURRENT_STREAMS: u32 = 128;
/// Default HTTP/2 maximum local-error reset streams before `GOAWAY` (`100`, Rapid Reset defense).
pub const DEFAULT_HTTP2_MAX_LOCAL_ERROR_RESET_STREAMS: usize = 100;
/// Default HTTP/2 keep-alive PING interval (`30s`).
pub const DEFAULT_HTTP2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(30);
/// Default HTTP/2 keep-alive PING acknowledgement timeout (`10s`).
pub const DEFAULT_HTTP2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(10);
/// Default HTTP/2 initial per-stream flow-control window (`64 KiB`).
pub const DEFAULT_HTTP2_INITIAL_STREAM_WINDOW_SIZE: u32 = 64 * 1024;
/// Default HTTP/2 initial connection flow-control window (`1 MiB`).
pub const DEFAULT_HTTP2_INITIAL_CONNECTION_WINDOW_SIZE: u32 = 1024 * 1024;

fn default_bind_addr() -> String {
    DEFAULT_BIND_ADDR.to_owned()
}

const fn default_drain_timeout_ms() -> u64 {
    DEFAULT_DRAIN_TIMEOUT_MS
}

const fn default_http1_header_read_timeout_ms() -> u64 {
    10_000
}

const fn default_http1_max_buf_size() -> usize {
    DEFAULT_HTTP1_MAX_BUF_SIZE
}

const fn default_http2_max_concurrent_streams() -> u32 {
    DEFAULT_HTTP2_MAX_CONCURRENT_STREAMS
}

const fn default_http2_max_local_error_reset_streams() -> usize {
    DEFAULT_HTTP2_MAX_LOCAL_ERROR_RESET_STREAMS
}

const fn default_http2_keep_alive_interval_ms() -> Option<u64> {
    Some(30_000)
}

const fn default_http2_keep_alive_timeout_ms() -> u64 {
    10_000
}

const fn default_http2_initial_stream_window_size() -> u32 {
    DEFAULT_HTTP2_INITIAL_STREAM_WINDOW_SIZE
}

const fn default_http2_initial_connection_window_size() -> u32 {
    DEFAULT_HTTP2_INITIAL_CONNECTION_WINDOW_SIZE
}

/// Composable, `#[derive(Deserialize)]` HTTP/1.1 + HTTP/2 server configuration slice with
/// encapsulated fields and fail-safe Slowloris / Rapid Reset defaults.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    #[serde(default)]
    env: RuntimeEnv,
    #[serde(default)]
    telemetry: TelemetryConfig,
    #[serde(default = "default_bind_addr")]
    bind: String,
    #[serde(default = "default_drain_timeout_ms")]
    drain_timeout_ms: u64,
    #[serde(default)]
    cleanup_timeout_ms: Option<u64>,
    #[serde(default)]
    close_timeout_ms: Option<u64>,
    #[serde(default = "default_http1_header_read_timeout_ms")]
    http1_header_read_timeout_ms: u64,
    #[serde(default = "default_http1_max_buf_size")]
    http1_max_buf_size: usize,
    #[serde(default = "default_http2_max_concurrent_streams")]
    http2_max_concurrent_streams: u32,
    #[serde(default = "default_http2_max_local_error_reset_streams")]
    http2_max_local_error_reset_streams: usize,
    #[serde(default = "default_http2_keep_alive_interval_ms")]
    http2_keep_alive_interval_ms: Option<u64>,
    #[serde(default = "default_http2_keep_alive_timeout_ms")]
    http2_keep_alive_timeout_ms: u64,
    #[serde(default = "default_http2_initial_stream_window_size")]
    http2_initial_stream_window_size: u32,
    #[serde(default = "default_http2_initial_connection_window_size")]
    http2_initial_connection_window_size: u32,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            env: RuntimeEnv::default(),
            telemetry: TelemetryConfig::default(),
            bind: default_bind_addr(),
            drain_timeout_ms: DEFAULT_DRAIN_TIMEOUT_MS,
            cleanup_timeout_ms: None,
            close_timeout_ms: None,
            http1_header_read_timeout_ms: default_http1_header_read_timeout_ms(),
            http1_max_buf_size: DEFAULT_HTTP1_MAX_BUF_SIZE,
            http2_max_concurrent_streams: DEFAULT_HTTP2_MAX_CONCURRENT_STREAMS,
            http2_max_local_error_reset_streams: DEFAULT_HTTP2_MAX_LOCAL_ERROR_RESET_STREAMS,
            http2_keep_alive_interval_ms: default_http2_keep_alive_interval_ms(),
            http2_keep_alive_timeout_ms: default_http2_keep_alive_timeout_ms(),
            http2_initial_stream_window_size: DEFAULT_HTTP2_INITIAL_STREAM_WINDOW_SIZE,
            http2_initial_connection_window_size: DEFAULT_HTTP2_INITIAL_CONNECTION_WINDOW_SIZE,
        }
    }
}

fn duration_to_ms_u64(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

impl ServerConfig {
    /// Creates a [`ServerConfig`] bound to `bind` with hardened protocol and shutdown defaults.
    #[must_use]
    pub fn new(bind: impl Into<String>) -> Self {
        Self {
            bind: bind.into(),
            ..Self::default()
        }
    }

    /// Overrides the deployment [`RuntimeEnv`] (`development`, `test`, `production`).
    #[must_use]
    pub const fn with_env(mut self, env: RuntimeEnv) -> Self {
        self.env = env;
        self
    }

    /// Overrides the embedded [`TelemetryConfig`] used by [`Server::init_tracing`].
    #[must_use]
    pub fn with_telemetry(mut self, telemetry: TelemetryConfig) -> Self {
        self.telemetry = telemetry;
        self
    }

    /// Overrides the TCP socket bind address string (for example `"0.0.0.0:8080"`).
    #[must_use]
    pub fn with_bind_addr(mut self, bind: impl Into<String>) -> Self {
        self.bind = bind.into();
        self
    }

    /// Overrides the graceful connection drain timeout.
    #[must_use]
    pub fn with_drain_timeout(mut self, timeout: Duration) -> Self {
        self.drain_timeout_ms = duration_to_ms_u64(timeout);
        self
    }

    /// Overrides the post-drain cleanup timeout covering `after_drain` hooks and task cleanup.
    #[must_use]
    pub fn with_cleanup_timeout(mut self, timeout: Duration) -> Self {
        self.cleanup_timeout_ms = Some(duration_to_ms_u64(timeout));
        self
    }

    /// Overrides the Stage 4 resource close timeout covering LIFO `on_close` hooks after all
    /// supervised workers have exited.
    #[must_use]
    pub fn with_close_timeout(mut self, timeout: Duration) -> Self {
        self.close_timeout_ms = Some(duration_to_ms_u64(timeout));
        self
    }

    /// Overrides the HTTP/1.1 header read timeout (Slowloris defense).
    #[must_use]
    pub fn with_http1_header_read_timeout(mut self, timeout: Duration) -> Self {
        self.http1_header_read_timeout_ms = duration_to_ms_u64(timeout);
        self
    }

    /// Overrides the HTTP/1.1 maximum per-connection buffer size (clamped to at least
    /// [`MIN_HTTP1_MAX_BUF_SIZE`] when applied).
    #[must_use]
    pub const fn with_http1_max_buf_size(mut self, max_bytes: usize) -> Self {
        self.http1_max_buf_size = max_bytes;
        self
    }

    /// Overrides the HTTP/2 maximum concurrent streams per connection.
    #[must_use]
    pub const fn with_http2_max_concurrent_streams(mut self, max_streams: u32) -> Self {
        self.http2_max_concurrent_streams = max_streams;
        self
    }

    /// Overrides the HTTP/2 maximum local-error reset streams before sending `GOAWAY`.
    #[must_use]
    pub const fn with_http2_max_local_error_reset_streams(mut self, max_resets: usize) -> Self {
        self.http2_max_local_error_reset_streams = max_resets;
        self
    }

    /// Overrides the HTTP/2 keep-alive PING interval (`None` disables keep-alive PINGs).
    #[must_use]
    pub fn with_http2_keep_alive_interval(mut self, interval: Option<Duration>) -> Self {
        self.http2_keep_alive_interval_ms = interval.map(duration_to_ms_u64);
        self
    }

    /// Overrides the HTTP/2 keep-alive PING acknowledgement timeout.
    #[must_use]
    pub fn with_http2_keep_alive_timeout(mut self, timeout: Duration) -> Self {
        self.http2_keep_alive_timeout_ms = duration_to_ms_u64(timeout);
        self
    }

    /// Overrides the HTTP/2 initial stream flow-control window size in bytes.
    #[must_use]
    pub const fn with_http2_initial_stream_window_size(mut self, bytes: u32) -> Self {
        self.http2_initial_stream_window_size = bytes;
        self
    }

    /// Overrides the HTTP/2 initial connection flow-control window size in bytes.
    #[must_use]
    pub const fn with_http2_initial_connection_window_size(mut self, bytes: u32) -> Self {
        self.http2_initial_connection_window_size = bytes;
        self
    }

    /// Returns the configured [`RuntimeEnv`].
    #[must_use]
    pub const fn env(&self) -> RuntimeEnv {
        self.env
    }

    /// Returns the raw configured [`TelemetryConfig`].
    #[must_use]
    pub const fn telemetry(&self) -> &TelemetryConfig {
        &self.telemetry
    }

    /// Returns a [`TelemetryConfig`] with any unset [`svrkit_core::runtime::LogFormat`] resolved from
    /// [`Self::env`] (`Json` in production, `Compact` in development/test).
    #[must_use]
    pub fn resolved_telemetry(&self) -> TelemetryConfig {
        self.telemetry
            .clone()
            .resolve_for_production(self.env.is_production())
    }

    /// Returns the raw configured bind address string.
    #[must_use]
    pub fn bind_addr(&self) -> &str {
        &self.bind
    }

    /// Parses [`Self::bind_addr`] into a [`SocketAddr`].
    pub fn parse_bind_addr(&self) -> Result<SocketAddr, AddrParseError> {
        self.bind.trim().parse()
    }

    /// Returns the effective graceful connection drain [`Duration`] (falling back to
    /// [`GRACEFUL_SHUTDOWN_TIMEOUT`] if configured as zero).
    #[must_use]
    pub const fn drain_timeout(&self) -> Duration {
        if self.drain_timeout_ms == 0 {
            GRACEFUL_SHUTDOWN_TIMEOUT
        } else {
            Duration::from_millis(self.drain_timeout_ms)
        }
    }

    /// Returns the optional post-drain cleanup [`Duration`] (`None` if unset or zero).
    #[must_use]
    pub const fn cleanup_timeout(&self) -> Option<Duration> {
        match self.cleanup_timeout_ms {
            Some(ms) if ms > 0 => Some(Duration::from_millis(ms)),
            _ => None,
        }
    }

    /// Returns the optional Stage 4 resource close [`Duration`] (`None` if unset or zero).
    #[must_use]
    pub const fn close_timeout(&self) -> Option<Duration> {
        match self.close_timeout_ms {
            Some(ms) if ms > 0 => Some(Duration::from_millis(ms)),
            _ => None,
        }
    }

    /// Returns the effective HTTP/1.1 header read timeout (falling back to
    /// [`DEFAULT_HTTP1_HEADER_READ_TIMEOUT`] if zero).
    #[must_use]
    pub const fn http1_header_read_timeout(&self) -> Duration {
        if self.http1_header_read_timeout_ms == 0 {
            DEFAULT_HTTP1_HEADER_READ_TIMEOUT
        } else {
            Duration::from_millis(self.http1_header_read_timeout_ms)
        }
    }

    /// Returns the effective HTTP/1.1 maximum per-connection buffer size (at least
    /// [`MIN_HTTP1_MAX_BUF_SIZE`]).
    #[must_use]
    pub const fn http1_max_buf_size(&self) -> usize {
        if self.http1_max_buf_size < MIN_HTTP1_MAX_BUF_SIZE {
            MIN_HTTP1_MAX_BUF_SIZE
        } else {
            self.http1_max_buf_size
        }
    }

    /// Returns the effective HTTP/2 maximum concurrent streams per connection (at least `1`).
    #[must_use]
    pub const fn http2_max_concurrent_streams(&self) -> u32 {
        if self.http2_max_concurrent_streams == 0 {
            DEFAULT_HTTP2_MAX_CONCURRENT_STREAMS
        } else {
            self.http2_max_concurrent_streams
        }
    }

    /// Returns the effective HTTP/2 maximum local-error reset streams (at least `1`).
    #[must_use]
    pub const fn http2_max_local_error_reset_streams(&self) -> usize {
        if self.http2_max_local_error_reset_streams == 0 {
            DEFAULT_HTTP2_MAX_LOCAL_ERROR_RESET_STREAMS
        } else {
            self.http2_max_local_error_reset_streams
        }
    }

    /// Returns the optional HTTP/2 keep-alive PING interval (`None` if disabled or zero).
    #[must_use]
    pub const fn http2_keep_alive_interval(&self) -> Option<Duration> {
        match self.http2_keep_alive_interval_ms {
            Some(ms) if ms > 0 => Some(Duration::from_millis(ms)),
            _ => None,
        }
    }

    /// Returns the effective HTTP/2 keep-alive PING timeout (falling back to
    /// [`DEFAULT_HTTP2_KEEP_ALIVE_TIMEOUT`] if zero).
    #[must_use]
    pub const fn http2_keep_alive_timeout(&self) -> Duration {
        if self.http2_keep_alive_timeout_ms == 0 {
            DEFAULT_HTTP2_KEEP_ALIVE_TIMEOUT
        } else {
            Duration::from_millis(self.http2_keep_alive_timeout_ms)
        }
    }

    /// Returns the effective HTTP/2 initial per-stream window size.
    #[must_use]
    pub const fn http2_initial_stream_window_size(&self) -> u32 {
        if self.http2_initial_stream_window_size == 0 {
            DEFAULT_HTTP2_INITIAL_STREAM_WINDOW_SIZE
        } else {
            self.http2_initial_stream_window_size
        }
    }

    /// Returns the effective HTTP/2 initial connection window size.
    #[must_use]
    pub const fn http2_initial_connection_window_size(&self) -> u32 {
        if self.http2_initial_connection_window_size == 0 {
            DEFAULT_HTTP2_INITIAL_CONNECTION_WINDOW_SIZE
        } else {
            self.http2_initial_connection_window_size
        }
    }

    pub(crate) const fn protocol_limits(&self) -> ProtocolLimits {
        ProtocolLimits {
            http1_header_read_timeout: self.http1_header_read_timeout(),
            http1_max_buf_size: self.http1_max_buf_size(),
            http2_max_concurrent_streams: self.http2_max_concurrent_streams(),
            http2_max_local_error_reset_streams: self.http2_max_local_error_reset_streams(),
            http2_keep_alive_interval: self.http2_keep_alive_interval(),
            http2_keep_alive_timeout: self.http2_keep_alive_timeout(),
            http2_initial_stream_window_size: self.http2_initial_stream_window_size(),
            http2_initial_connection_window_size: self.http2_initial_connection_window_size(),
        }
    }

    /// Builds a configured [`Server`] from this config slice.
    pub fn into_server(&self) -> Result<Server, AddrParseError> {
        Server::from_config(self)
    }
}

impl ValidateConfig for ServerConfig {
    fn validate(&self, issues: &mut ConfigIssues) {
        if let Err(err) = self.parse_bind_addr() {
            issues.push("server.bind", err);
        }
        let _ = issues.record(
            "server.drain_timeout_ms",
            require_non_zero_duration_ms("server", "drain_timeout_ms", self.drain_timeout_ms),
        );
        let _ = issues.record(
            "server.cleanup_timeout_ms",
            require_optional_non_zero_duration_ms(
                "server",
                "cleanup_timeout_ms",
                self.cleanup_timeout_ms,
            ),
        );
        let _ = issues.record(
            "server.close_timeout_ms",
            require_optional_non_zero_duration_ms(
                "server",
                "close_timeout_ms",
                self.close_timeout_ms,
            ),
        );
    }
}
