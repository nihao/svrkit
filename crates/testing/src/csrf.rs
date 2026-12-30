//! Configurable CSRF test strategies for [`crate::TestRequestBuilder::with_csrf`].

use std::fmt;
use std::sync::Arc;

use axum::http::HeaderName;
use svrkit_web::layer::DEFAULT_CSRF_HEADER;
use svrkit_web::protocol::{CsrfPolicy, derive_csrf_token};

/// Custom pure CSRF token derivation callback.
pub type CustomCsrfDeriver = Arc<dyn Fn(&str) -> Result<String, TestCsrfError> + Send + Sync>;

/// Error returned when deriving a CSRF header value in [`TestCsrfConfig`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TestCsrfError {
    /// Failed to derive a CSRF token using the configured policy or custom callback.
    #[error("csrf derivation failed: {0}")]
    DerivationFailed(String),
}

/// Derivation mode used by [`TestCsrfConfig`].
#[derive(Clone)]
pub enum TestCsrfMode {
    /// Sends the passed token/cookie directly in the configured CSRF header.
    ExplicitHeader,
    /// Derives the CSRF header value from a session cookie via `svrkit-web`'s [`CsrfPolicy`].
    Policy(CsrfPolicy),
    /// Custom pure derivation callback for bespoke CSRF derivation schemes.
    Custom(CustomCsrfDeriver),
}

/// Test-harness CSRF strategy attached to a [`crate::TestClient`] or [`crate::TestContext`].
///
/// Controls how [`crate::TestRequestBuilder::with_csrf`] populates the CSRF request header
/// (and optionally the bound session cookie and `Origin` header).
#[non_exhaustive]
#[derive(Clone)]
pub struct TestCsrfConfig {
    /// CSRF request header name (defaults to `x-csrf-token`).
    pub header_name: HeaderName,
    /// Optional session cookie name auto-attached as `<cookie_name>=<cookie>`.
    pub session_cookie_name: Option<String>,
    /// Optional default `Origin` header value attached when absent.
    pub default_origin: Option<String>,
    /// Derivation mode producing the CSRF header value.
    pub mode: TestCsrfMode,
}

impl fmt::Debug for TestCsrfConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mode_label = match &self.mode {
            TestCsrfMode::ExplicitHeader => "explicit_header",
            TestCsrfMode::Policy(_) => "csrf_policy",
            TestCsrfMode::Custom(_) => "custom_deriver",
        };
        f.debug_struct("TestCsrfConfig")
            .field("header_name", &self.header_name)
            .field("session_cookie_name", &self.session_cookie_name)
            .field("default_origin", &self.default_origin)
            .field("mode", &mode_label)
            .finish()
    }
}

impl Default for TestCsrfConfig {
    fn default() -> Self {
        Self::explicit_header()
    }
}

impl TestCsrfConfig {
    /// Default strategy: echoes the value passed to `with_csrf(value)` directly in
    /// `x-csrf-token`.
    #[must_use]
    pub fn explicit_header() -> Self {
        Self {
            header_name: HeaderName::from_static(DEFAULT_CSRF_HEADER),
            session_cookie_name: None,
            default_origin: None,
            mode: TestCsrfMode::ExplicitHeader,
        }
    }

    /// Strategy using [`CsrfPolicy`] to derive the Double-Submit CSRF header from the session
    /// cookie value passed to `with_csrf(cookie)`.
    #[must_use]
    pub fn from_policy(policy: CsrfPolicy) -> Self {
        Self {
            header_name: HeaderName::from_static(DEFAULT_CSRF_HEADER),
            session_cookie_name: None,
            default_origin: None,
            mode: TestCsrfMode::Policy(policy),
        }
    }

    /// Strategy using a caller-supplied derivation closure.
    #[must_use]
    pub fn custom<F>(derive: F) -> Self
    where
        F: Fn(&str) -> Result<String, TestCsrfError> + Send + Sync + 'static,
    {
        Self {
            header_name: HeaderName::from_static(DEFAULT_CSRF_HEADER),
            session_cookie_name: None,
            default_origin: None,
            mode: TestCsrfMode::Custom(Arc::new(derive)),
        }
    }

    /// Derives the CSRF header value from `cookie` according to this strategy.
    pub fn derive_header_value(&self, cookie: &str) -> Result<String, TestCsrfError> {
        match &self.mode {
            TestCsrfMode::ExplicitHeader => Ok(cookie.to_owned()),
            TestCsrfMode::Policy(policy) => derive_csrf_token(policy, cookie)
                .map_err(|err| TestCsrfError::DerivationFailed(err.to_string())),
            TestCsrfMode::Custom(func) => func(cookie),
        }
    }
}

impl svrkit_core::config::ValidateConfig for TestCsrfConfig {
    fn validate(&self, issues: &mut svrkit_core::config::ConfigIssues) {
        if let Some(name) = &self.session_cookie_name
            && name.trim().is_empty()
        {
            issues.push(
                "test_csrf.session_cookie_name",
                "session_cookie_name must not be empty when set",
            );
        }
    }
}
