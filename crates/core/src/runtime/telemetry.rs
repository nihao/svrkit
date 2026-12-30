//! Explicit, idempotent process-global `tracing` subscriber initialization helpers.
//!
//! Per `svrkit` architecture rules, library code **never** installs a global `tracing`
//! subscriber implicitly. Application composition roots (`fn main`) invoke [`try_init_tracing`]
//! explicitly when desired, passing a configured [`TelemetryConfig`].

use crate::config::{ConfigIssues, ValidateConfig, require_non_empty};

/// Default tracing filter directive used when neither an explicit filter nor `RUST_LOG` is set.
pub const DEFAULT_LOG_FILTER: &str = "info";

/// Log formatting mode selected explicitly by the application composition root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogFormat {
    /// Human-readable compact output (recommended for development and tests).
    #[default]
    Compact,
    /// Structured JSON output (recommended for production).
    Json,
}

impl LogFormat {
    /// Maps a production-environment flag to its recommended [`LogFormat`]:
    /// `true` -> [`LogFormat::Json`], `false` -> [`LogFormat::Compact`].
    #[must_use]
    pub const fn for_production(is_production: bool) -> Self {
        if is_production {
            Self::Json
        } else {
            Self::Compact
        }
    }
}

/// Unified telemetry configuration for [`try_init_tracing`], embeddable directly into downstream
/// `#[derive(Deserialize)]` settings structs.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct TelemetryConfig {
    /// Explicit output format; `None` resolves to `Compact` (or via [`Self::resolve_for_production`]).
    pub format: Option<LogFormat>,
    /// Explicit `EnvFilter` directive taking precedence over `RUST_LOG`.
    pub filter: Option<String>,
    /// Fallback `EnvFilter` directive used when neither `filter` nor `RUST_LOG` is set.
    pub default_filter: String,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            format: None,
            filter: None,
            default_filter: DEFAULT_LOG_FILTER.to_owned(),
        }
    }
}

impl ValidateConfig for TelemetryConfig {
    fn validate(&self, issues: &mut ConfigIssues) {
        let _ = issues.record(
            "telemetry.default_filter",
            require_non_empty("telemetry", "default_filter", &self.default_filter),
        );
        if !self.default_filter.trim().is_empty()
            && let Err(err) = tracing_subscriber::EnvFilter::try_new(self.default_filter.trim())
        {
            issues.push(
                "telemetry.default_filter",
                format!("invalid tracing filter directive: {err}"),
            );
        }
        if let Some(filter) = &self.filter {
            let trimmed = filter.trim();
            if trimmed.is_empty() {
                issues.push("telemetry.filter", "must not be empty when set");
            } else if let Err(err) = tracing_subscriber::EnvFilter::try_new(trimmed) {
                issues.push(
                    "telemetry.filter",
                    format!("invalid tracing filter directive: {err}"),
                );
            }
        }
    }
}

impl TelemetryConfig {
    /// Creates a [`TelemetryConfig`] with an explicit [`LogFormat`].
    #[must_use]
    pub fn new(format: LogFormat) -> Self {
        Self {
            format: Some(format),
            ..Self::default()
        }
    }

    /// Resolves an unset [`LogFormat`] according to `is_production` (`Json` in production,
    /// `Compact` otherwise), preserving any explicitly configured format.
    #[must_use]
    pub const fn resolve_for_production(mut self, is_production: bool) -> Self {
        if self.format.is_none() {
            self.format = Some(LogFormat::for_production(is_production));
        }
        self
    }

    /// Returns the effective [`LogFormat`] (defaults to [`LogFormat::Compact`] if unset).
    #[must_use]
    pub const fn resolved_format(&self) -> LogFormat {
        match self.format {
            Some(fmt) => fmt,
            None => LogFormat::Compact,
        }
    }
}

/// Idempotent outcome returned by [`try_init_tracing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TracingInitOutcome {
    /// This call installed the global default `tracing` subscriber using `format`.
    Installed { format: LogFormat },
    /// A global default `tracing` subscriber was already installed and was left untouched.
    AlreadyInstalled,
}

/// Errors returned by [`try_init_tracing`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TracingInitError {
    #[error("invalid tracing filter directive `{directive}`: {reason}")]
    InvalidFilter { directive: String, reason: String },
}

fn build_env_filter(
    config: &TelemetryConfig,
) -> Result<tracing_subscriber::EnvFilter, TracingInitError> {
    let explicit = config
        .filter
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let raw_env = if explicit.is_none() {
        std::env::var("RUST_LOG")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    } else {
        None
    };

    let directive = explicit
        .or(raw_env.as_deref())
        .unwrap_or(config.default_filter.as_str());

    tracing_subscriber::EnvFilter::try_new(directive).map_err(|err| {
        TracingInitError::InvalidFilter {
            directive: directive.to_owned(),
            reason: err.to_string(),
        }
    })
}

/// Explicitly and idempotently initializes the process-global `tracing` subscriber according to
/// `config`.
pub fn try_init_tracing(config: &TelemetryConfig) -> Result<TracingInitOutcome, TracingInitError> {
    let filter = build_env_filter(config)?;
    let format = config.resolved_format();

    let install_result = match format {
        LogFormat::Compact => {
            let subscriber = tracing_subscriber::fmt()
                .with_env_filter(filter)
                .compact()
                .finish();
            tracing::subscriber::set_global_default(subscriber)
        }
        LogFormat::Json => {
            let subscriber = tracing_subscriber::fmt()
                .with_env_filter(filter)
                .json()
                .with_current_span(true)
                .with_span_list(false)
                .finish();
            tracing::subscriber::set_global_default(subscriber)
        }
    };

    match install_result {
        Ok(()) => Ok(TracingInitOutcome::Installed { format }),
        Err(_) => Ok(TracingInitOutcome::AlreadyInstalled),
    }
}

#[cfg(test)]
#[expect(clippy::indexing_slicing, reason = "unit test assertions")]
mod tests {
    use std::io;
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Clone, Default)]
    struct BufferWriter(Arc<Mutex<Vec<u8>>>);

    impl BufferWriter {
        fn contents(&self) -> String {
            let bytes = self.0.lock().expect("lock").clone();
            String::from_utf8(bytes).expect("utf8")
        }
    }

    impl io::Write for BufferWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().expect("lock").extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for BufferWriter {
        type Writer = Self;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    #[test]
    fn log_format_selection_and_deserialization_are_deterministic() {
        assert_eq!(LogFormat::for_production(false), LogFormat::Compact);
        assert_eq!(LogFormat::for_production(true), LogFormat::Json);

        let dev_cfg = TelemetryConfig::new(LogFormat::Compact);
        assert_eq!(dev_cfg.resolved_format(), LogFormat::Compact);
        assert_eq!(dev_cfg.default_filter, DEFAULT_LOG_FILTER);

        let mut prod_cfg = TelemetryConfig::default().resolve_for_production(true);
        assert_eq!(prod_cfg.resolved_format(), LogFormat::Json);

        prod_cfg.format = Some(LogFormat::Compact);
        assert_eq!(prod_cfg.resolved_format(), LogFormat::Compact);

        let parsed: TelemetryConfig =
            serde_json::from_str(r#"{"format":"json","filter":"debug"}"#).expect("deser");
        assert_eq!(parsed.resolved_format(), LogFormat::Json);
        assert_eq!(parsed.filter.as_deref(), Some("debug"));
    }

    #[test]
    fn compact_and_json_formats_render_expected_wire_output() {
        let dev_buf = BufferWriter::default();
        let mut dev_cfg = TelemetryConfig::new(LogFormat::Compact);
        dev_cfg.filter = Some("info".to_owned());
        let dev_filter = build_env_filter(&dev_cfg).expect("filter");
        let dev_sub = tracing_subscriber::fmt()
            .with_env_filter(dev_filter)
            .with_writer(dev_buf.clone())
            .with_ansi(false)
            .compact()
            .finish();
        tracing::subscriber::with_default(dev_sub, || {
            tracing::info!(event = "boot", "hello dev");
        });
        let dev_out = dev_buf.contents();
        assert!(dev_out.contains("hello dev"));

        let prod_buf = BufferWriter::default();
        let mut prod_cfg = TelemetryConfig::new(LogFormat::Json);
        prod_cfg.filter = Some("info".to_owned());
        let prod_filter = build_env_filter(&prod_cfg).expect("filter");
        let prod_sub = tracing_subscriber::fmt()
            .with_env_filter(prod_filter)
            .with_writer(prod_buf.clone())
            .json()
            .with_current_span(true)
            .with_span_list(false)
            .finish();
        tracing::subscriber::with_default(prod_sub, || {
            tracing::info!(event = "boot", "hello prod");
        });
        let prod_out = prod_buf.contents();
        let parsed: serde_json::Value =
            serde_json::from_str(prod_out.trim()).expect("valid json log line");
        assert_eq!(parsed["level"], "INFO");
        assert_eq!(parsed["fields"]["message"], "hello prod");
        assert_eq!(parsed["fields"]["event"], "boot");
    }

    #[test]
    fn try_init_tracing_rejects_invalid_filter_and_is_idempotent() {
        let mut bad = TelemetryConfig::new(LogFormat::Compact);
        bad.filter = Some("=[invalid".to_owned());
        let err = try_init_tracing(&bad).expect_err("invalid filter must fail");
        assert!(matches!(err, TracingInitError::InvalidFilter { .. }));

        let mut first_cfg = TelemetryConfig::new(LogFormat::Compact);
        first_cfg.filter = Some("warn".to_owned());
        let first = try_init_tracing(&first_cfg).expect("first init ok");
        assert!(matches!(
            first,
            TracingInitOutcome::Installed {
                format: LogFormat::Compact
            } | TracingInitOutcome::AlreadyInstalled
        ));

        let mut second_cfg = TelemetryConfig::new(LogFormat::Json);
        second_cfg.filter = Some("info".to_owned());
        let second = try_init_tracing(&second_cfg).expect("second init ok");
        assert_eq!(second, TracingInitOutcome::AlreadyInstalled);
    }
}
