//! Neutral error-chain diagnostic formatting with pluggable secret/PII redaction.

use std::error::Error;
use std::fmt;

/// Function pointer that inspects a cause in an error chain and optionally returns a
/// redacted replacement string.
pub type DiagnosticFormatter = fn(&(dyn Error + 'static)) -> Option<String>;

/// Pluggable diagnostic redactor invoked while formatting an [`ErrorChain`].
#[derive(Clone, Copy)]
pub struct DiagnosticRedactor(pub DiagnosticFormatter);

impl DiagnosticRedactor {
    /// Constructs a new [`DiagnosticRedactor`] from a formatter function pointer.
    #[must_use]
    pub const fn new(formatter: DiagnosticFormatter) -> Self {
        Self(formatter)
    }

    /// Runs the redactor on `cause`.
    #[must_use]
    pub fn redact(self, cause: &(dyn Error + 'static)) -> Option<String> {
        (self.0)(cause)
    }
}

impl fmt::Debug for DiagnosticRedactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DiagnosticRedactor(<fn>)")
    }
}

/// Formats an error and its `.source()` chain for structured logs, short-circuiting with a
/// redacted message whenever an optional [`DiagnosticRedactor`] matches any cause in the chain.
pub struct ErrorChain<'a> {
    error: &'a (dyn Error + 'static),
    redactor: Option<DiagnosticRedactor>,
}

impl<'a> ErrorChain<'a> {
    /// Creates an [`ErrorChain`] formatter with an optional [`DiagnosticRedactor`].
    #[must_use]
    pub const fn new(
        error: &'a (dyn Error + 'static),
        redactor: Option<DiagnosticRedactor>,
    ) -> Self {
        Self { error, redactor }
    }
}

impl fmt::Display for ErrorChain<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(redactor) = self.redactor {
            let mut cur = Some(self.error);
            while let Some(cause) = cur {
                if let Some(redacted) = redactor.redact(cause) {
                    return f.write_str(&redacted);
                }
                cur = cause.source();
            }
        }
        let (mut cur, mut first) = (Some(self.error), true);
        while let Some(cause) = cur {
            if !first {
                f.write_str("; caused by: ")?;
            }
            write!(f, "{cause}")?;
            first = false;
            cur = cause.source();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, thiserror::Error)]
    #[error("db password=secret-pass")]
    struct SensitiveCause;

    #[derive(Debug, thiserror::Error)]
    #[error("outer operation failed")]
    struct OuterError {
        #[source]
        source: SensitiveCause,
    }

    fn redact_sensitive(cause: &(dyn Error + 'static)) -> Option<String> {
        cause
            .downcast_ref::<SensitiveCause>()
            .map(|_| "REDACTED_DATABASE_ERROR".to_owned())
    }

    #[test]
    fn error_chain_formats_full_chain_and_short_circuits_on_redactor() {
        let outer = OuterError {
            source: SensitiveCause,
        };

        let plain = ErrorChain::new(&outer, None).to_string();
        assert_eq!(
            plain,
            "outer operation failed; caused by: db password=secret-pass"
        );

        let redactor = DiagnosticRedactor::new(redact_sensitive);
        assert_eq!(format!("{redactor:?}"), "DiagnosticRedactor(<fn>)");

        let redacted = ErrorChain::new(&outer, Some(redactor)).to_string();
        assert_eq!(redacted, "REDACTED_DATABASE_ERROR");
        assert!(!redacted.contains("secret-pass"));
    }
}
