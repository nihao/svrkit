//! Configurable CSRF test strategies for [`crate::TestRequestBuilder::with_csrf`].

use std::fmt;
use std::sync::Arc;

use axum::http::HeaderName;
use svrkit_axum::security::DEFAULT_CSRF_HEADER;
#[cfg(feature = "auth")]
use svrkit_axum::security::{CsrfPolicy, derive_csrf_token};

type CustomDeriver = Arc<dyn Fn(&str) -> Result<String, String> + Send + Sync>;

#[derive(Clone)]
enum CsrfDeriveMode {
    /// Sends the passed token/cookie directly in the configured CSRF header.
    ExplicitHeader,
    /// Derives the CSRF header value from a session cookie via `svrkit-axum`'s `auth` policy.
    #[cfg(feature = "auth")]
    Policy(CsrfPolicy),
    /// Custom pure derivation callback usable even without the optional `auth` feature.
    Custom(CustomDeriver),
}

/// Test-harness CSRF strategy attached to a [`crate::TestClient`] or [`crate::TestContext`].
///
/// Controls how [`crate::TestRequestBuilder::with_csrf`] populates the CSRF request header
/// (and optionally the bound session cookie and `Origin` header).
#[derive(Clone)]
pub struct TestCsrfConfig {
    header_name: HeaderName,
    session_cookie_name: Option<String>,
    default_origin: Option<String>,
    mode: CsrfDeriveMode,
}

impl fmt::Debug for TestCsrfConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mode_label = match &self.mode {
            CsrfDeriveMode::ExplicitHeader => "explicit_header",
            #[cfg(feature = "auth")]
            CsrfDeriveMode::Policy(_) => "auth_policy",
            CsrfDeriveMode::Custom(_) => "custom_deriver",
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
            mode: CsrfDeriveMode::ExplicitHeader,
        }
    }

    /// Strategy using `svrkit-axum`'s optional `auth` [`CsrfPolicy`] to derive the
    /// Double-Submit CSRF header from the session cookie value passed to `with_csrf(cookie)`.
    #[cfg(feature = "auth")]
    #[must_use]
    pub fn from_policy(policy: CsrfPolicy) -> Self {
        Self {
            header_name: HeaderName::from_static(DEFAULT_CSRF_HEADER),
            session_cookie_name: None,
            default_origin: None,
            mode: CsrfDeriveMode::Policy(policy),
        }
    }

    /// Strategy using a caller-supplied derivation closure (usable without the `auth` feature).
    #[must_use]
    pub fn custom<F>(derive: F) -> Self
    where
        F: Fn(&str) -> Result<String, String> + Send + Sync + 'static,
    {
        Self {
            header_name: HeaderName::from_static(DEFAULT_CSRF_HEADER),
            session_cookie_name: None,
            default_origin: None,
            mode: CsrfDeriveMode::Custom(Arc::new(derive)),
        }
    }

    /// Overrides the CSRF request header name (defaults to `x-csrf-token`).
    #[must_use]
    pub fn with_header_name(mut self, name: HeaderName) -> Self {
        self.header_name = name;
        self
    }

    /// Automatically attaches `<cookie_name>=<cookie>` alongside the derived CSRF header when
    /// [`crate::TestRequestBuilder::with_csrf`] is called.
    #[must_use]
    pub fn with_session_cookie(mut self, cookie_name: impl Into<String>) -> Self {
        self.session_cookie_name = Some(cookie_name.into());
        self
    }

    /// Automatically attaches `Origin: <origin>` when [`crate::TestRequestBuilder::with_csrf`] is
    /// called and the request does not already carry an explicit `Origin` header.
    #[must_use]
    pub fn with_origin(mut self, origin: impl Into<String>) -> Self {
        self.default_origin = Some(origin.into());
        self
    }

    /// Returns the configured CSRF header name.
    #[must_use]
    pub const fn header_name(&self) -> &HeaderName {
        &self.header_name
    }

    /// Returns the optional auto-attached session cookie name.
    #[must_use]
    pub fn session_cookie_name(&self) -> Option<&str> {
        self.session_cookie_name.as_deref()
    }

    /// Returns the optional default `Origin` header value.
    #[must_use]
    pub fn default_origin(&self) -> Option<&str> {
        self.default_origin.as_deref()
    }

    /// Derives the CSRF header value from `cookie` according to this strategy.
    pub fn derive_header_value(&self, cookie: &str) -> Result<String, String> {
        match &self.mode {
            CsrfDeriveMode::ExplicitHeader => Ok(cookie.to_owned()),
            #[cfg(feature = "auth")]
            CsrfDeriveMode::Policy(policy) => {
                derive_csrf_token(policy, cookie).map_err(|err| err.to_string())
            }
            CsrfDeriveMode::Custom(func) => func(cookie),
        }
    }
}
