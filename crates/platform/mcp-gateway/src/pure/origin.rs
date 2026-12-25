//! Pure `Origin` header policy and evaluation for Streamable HTTP MCP requests (`SK-AR-02`).

use svrkit_http::origin::{
    OriginCheckError, OriginTlsPolicy, OriginValidationError, WebOrigin, evaluate_origin_allowlist,
    parse_allowed_origins,
};

/// Explicit policy controlling `Origin` header validation and missing-`Origin` behavior on MCP
/// requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OriginPolicy {
    /// Fail-closed default: every request MUST include a single valid `Origin` header matching
    /// one of the configured [`WebOrigin`] entries. Missing, duplicate, malformed, or unlisted
    /// origins are rejected with `403 Forbidden`.
    RequireAllowed(Vec<WebOrigin>),
    /// Permits non-browser MCP clients that omit the `Origin` header, while still strictly
    /// validating any present `Origin` header against the allowlist (rejecting duplicates,
    /// `"null"`, malformed, or unlisted origins with `403 Forbidden`). An empty allowlist rejects
    /// all requests carrying an `Origin` header.
    AllowMissingValidatePresent(Vec<WebOrigin>),
}

impl OriginPolicy {
    /// Builds an [`OriginPolicy::RequireAllowed`] from a non-empty list of origins validated under
    /// `tls_policy`.
    pub fn require_allowed<S: AsRef<str>>(
        origins: &[S],
        tls_policy: OriginTlsPolicy,
    ) -> Result<Self, OriginValidationError> {
        Ok(Self::RequireAllowed(parse_allowed_origins(
            origins, tls_policy,
        )?))
    }

    /// Builds an [`OriginPolicy::AllowMissingValidatePresent`] validating every provided origin
    /// under `tls_policy`. An empty slice permits only requests without an `Origin` header.
    pub fn allow_missing_validate_present<S: AsRef<str>>(
        origins: &[S],
        tls_policy: OriginTlsPolicy,
    ) -> Result<Self, OriginValidationError> {
        let mut parsed = Vec::with_capacity(origins.len());
        for origin in origins {
            parsed.push(WebOrigin::parse(origin.as_ref(), tls_policy)?);
        }
        Ok(Self::AllowMissingValidatePresent(parsed))
    }

    /// Returns the configured allowed origins slice.
    #[must_use]
    pub fn allowed_origins(&self) -> &[WebOrigin] {
        match self {
            Self::RequireAllowed(origins) | Self::AllowMissingValidatePresent(origins) => origins,
        }
    }

    /// Returns `true` when requests without an `Origin` header are rejected.
    #[must_use]
    pub const fn requires_origin(&self) -> bool {
        matches!(self, Self::RequireAllowed(_))
    }
}

/// Evaluates an incoming `Origin` header value against [`OriginPolicy`].
pub fn evaluate_mcp_origin(
    origin_header: Option<&str>,
    policy: &OriginPolicy,
) -> Result<(), OriginCheckError> {
    match policy {
        OriginPolicy::RequireAllowed(allowed) => {
            evaluate_origin_allowlist(origin_header, allowed, true)
        }
        OriginPolicy::AllowMissingValidatePresent(allowed) => {
            evaluate_origin_allowlist(origin_header, allowed, false)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_policy_makes_missing_origin_behavior_explicit() {
        let strict = OriginPolicy::require_allowed(
            &["https://app.example.com"],
            OriginTlsPolicy::RequireHttps,
        )
        .expect("strict policy");
        assert_eq!(
            evaluate_mcp_origin(Some("https://app.example.com"), &strict),
            Ok(())
        );
        assert_eq!(
            evaluate_mcp_origin(None, &strict),
            Err(OriginCheckError::MissingOrigin)
        );
        assert_eq!(
            evaluate_mcp_origin(Some("null"), &strict),
            Err(OriginCheckError::MalformedOrigin)
        );
        assert_eq!(
            evaluate_mcp_origin(Some("https://evil.example.com"), &strict),
            Err(OriginCheckError::OriginNotAllowed)
        );

        let non_browser = OriginPolicy::allow_missing_validate_present(
            &["https://app.example.com"],
            OriginTlsPolicy::RequireHttps,
        )
        .expect("non-browser policy");
        assert_eq!(evaluate_mcp_origin(None, &non_browser), Ok(()));
        assert_eq!(
            evaluate_mcp_origin(Some("https://app.example.com"), &non_browser),
            Ok(())
        );
        assert_eq!(
            evaluate_mcp_origin(Some("https://evil.example.com"), &non_browser),
            Err(OriginCheckError::OriginNotAllowed)
        );

        // Empty allowlist with AllowMissingValidatePresent rejects all browser origins.
        let non_browser_only = OriginPolicy::allow_missing_validate_present::<&str>(
            &[],
            OriginTlsPolicy::RequireHttps,
        )
        .expect("empty allowlist");
        assert_eq!(evaluate_mcp_origin(None, &non_browser_only), Ok(()));
        assert_eq!(
            evaluate_mcp_origin(Some("https://app.example.com"), &non_browser_only),
            Err(OriginCheckError::OriginNotAllowed)
        );
    }
}
