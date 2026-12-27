//! Pure MCP error response policy and body-limit defaults (`SK-AR-02`).

use std::borrow::Cow;

/// Default maximum request body size enforced by the MCP Streamable HTTP gateway (`256 KiB`).
pub const DEFAULT_MAX_BODY_BYTES: usize = 256 * 1024;

/// Default static machine-readable code used for redacted internal, `ServiceNotReady`, and
/// `DataIntegrityError` payloads when structured `data` output is opted into via [`McpErrorPolicy`].
pub const DEFAULT_INTERNAL_ERROR_CODE: &str = "INTERNAL_ERROR";

/// Default static public title used for redacted internal, `ServiceNotReady`, and
/// `DataIntegrityError` payloads when structured `data` output is opted into via [`McpErrorPolicy`].
pub const DEFAULT_INTERNAL_ERROR_TITLE: &str = "Internal Server Error";

/// Pure-data specification customizing RFC 9457 `401` Cookie rejection fields in [`McpErrorPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CookieRejectionSpec {
    code: Cow<'static, str>,
    title: Cow<'static, str>,
    problem_type: Option<Cow<'static, str>>,
}

impl CookieRejectionSpec {
    /// Creates a [`CookieRejectionSpec`] with RFC 9457 machine `code` and human-readable `title`.
    #[must_use]
    pub fn new(code: impl Into<Cow<'static, str>>, title: impl Into<Cow<'static, str>>) -> Self {
        Self {
            code: code.into(),
            title: title.into(),
            problem_type: None,
        }
    }

    /// Attaches an optional RFC 9457 `type` URI (ignoring blank strings).
    #[must_use]
    pub fn with_problem_type(mut self, problem_type: impl Into<Cow<'static, str>>) -> Self {
        let pt = problem_type.into();
        if !pt.trim().is_empty() {
            self.problem_type = Some(pt);
        }
        self
    }

    /// Returns the configured machine-readable error code.
    #[must_use]
    pub fn code(&self) -> &str {
        &self.code
    }

    /// Returns the configured human-readable error title.
    #[must_use]
    pub fn title(&self) -> &str {
        &self.title
    }

    /// Returns the optional RFC 9457 `type` URI.
    #[must_use]
    pub fn problem_type(&self) -> Option<&str> {
        self.problem_type.as_deref()
    }
}

/// Small, pure-data policy configuring JSON-RPC 2.0 error detail projection and RFC 9457 Cookie
/// rejection labels.
///
/// Strictly enforces standard JSON-RPC 2.0 error codes (`-32700..-32000`) for application/tool
/// errors and HTTP/RFC 9457 transport rejections for HTTP-layer `401`/`403`/`413`/`415`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpErrorPolicy {
    public_message: Option<Cow<'static, str>>,
    include_title_in_data: bool,
    internal_error_code: Cow<'static, str>,
    internal_error_title: Cow<'static, str>,
    cookie_rejection: Option<CookieRejectionSpec>,
}

impl Default for McpErrorPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl McpErrorPolicy {
    /// Creates a policy with standard JSON-RPC 2.0 (`-32700..-32000`) and RFC 9457 defaults.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            public_message: None,
            include_title_in_data: false,
            internal_error_code: Cow::Borrowed(DEFAULT_INTERNAL_ERROR_CODE),
            internal_error_title: Cow::Borrowed(DEFAULT_INTERNAL_ERROR_TITLE),
            cookie_rejection: None,
        }
    }

    /// Sets a uniform static public JSON-RPC `message` applied to mapped errors (ignoring blank
    /// strings so messages are never empty).
    #[must_use]
    pub fn with_public_message(mut self, message: impl Into<Cow<'static, str>>) -> Self {
        let msg = message.into();
        if !msg.trim().is_empty() {
            self.public_message = Some(msg);
        }
        self
    }

    /// Enables including `"title"` in `ErrorData.data` for public errors and emitting only safe
    /// static `{ "code", "title" }` in `ErrorData.data` for redacted internal, `ServiceNotReady`,
    /// and `DataIntegrityError` errors (instead of `data: None`).
    #[must_use]
    pub const fn with_title_in_data(mut self, include: bool) -> Self {
        self.include_title_in_data = include;
        self
    }

    /// Configures the static public `code` and `title` emitted in `ErrorData.data` for redacted
    /// internal, `ServiceNotReady`, and `DataIntegrityError` errors when
    /// [`Self::with_title_in_data`] is enabled.
    ///
    /// Blank values fall back to [`DEFAULT_INTERNAL_ERROR_CODE`] /
    /// [`DEFAULT_INTERNAL_ERROR_TITLE`]. Never exposes internal diagnostics or source chains.
    #[must_use]
    pub fn with_internal_error_data(
        mut self,
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
    ) -> Self {
        let code = code.into();
        if !code.trim().is_empty() {
            self.internal_error_code = code;
        }
        let title = title.into();
        if !title.trim().is_empty() {
            self.internal_error_title = title;
        }
        self
    }

    /// Opts into custom RFC 9457 Problem Details fields on `401` Cookie rejections while keeping
    /// `401 Unauthorized`, `Cache-Control: no-store`, and `WWW-Authenticate` mandatory.
    #[must_use]
    pub fn with_cookie_rejection(
        mut self,
        code: impl Into<Cow<'static, str>>,
        title: impl Into<Cow<'static, str>>,
        problem_type: Option<impl Into<Cow<'static, str>>>,
    ) -> Self {
        let mut spec = CookieRejectionSpec::new(code, title);
        if let Some(pt) = problem_type {
            spec = spec.with_problem_type(pt);
        }
        self.cookie_rejection = Some(spec);
        self
    }

    #[must_use]
    pub fn public_message(&self) -> Option<&str> {
        self.public_message.as_deref()
    }

    #[must_use]
    pub const fn includes_title_in_data(&self) -> bool {
        self.include_title_in_data
    }

    #[must_use]
    pub fn internal_error_code(&self) -> &str {
        &self.internal_error_code
    }

    #[must_use]
    pub fn internal_error_title(&self) -> &str {
        &self.internal_error_title
    }

    #[must_use]
    pub const fn cookie_rejection(&self) -> Option<&CookieRejectionSpec> {
        self.cookie_rejection.as_ref()
    }
}
