//! Pure identity-binding and session-lifecycle evaluation.
//!
//! # Contract and Trust Boundary
//!
//! - [`IdentityBinding::verify_against`] enforces exact `(issuer, application, environment)`
//!   deployment context matching fail-closed.
//! - [`evaluate_identity`] composes binding verification with
//!   [`super::session::evaluate_access_session`], monotonically merging any subject-wide
//!   `revocation_watermark` (`max(session.min_issued_at_ms, revocation_watermark)`).
//! - This module performs no JWT/OIDC signature validation, JWKS retrieval, cookie parsing, clock
//!   reads, or database queries. Callers must load [`AccessSessionRecord`], binding metadata,
//!   provenance, and revocation watermarks exclusively from authoritative server-side stores or
//!   upstream-verified credentials before constructing [`IdentityFact`].

use svrkit_core::EpochMs;
use thiserror::Error;

use super::session::{AccessSessionRecord, SessionRejectReason};

use crate::is_valid_token;
use crate::principal::{Principal, PrincipalId, PrincipalKind, PrincipalSource};

/// Deployment context binding an identity/credential fact to `(issuer, application, environment)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IdentityBinding<'a> {
    pub issuer: &'a str,
    pub application: &'a str,
    pub environment: &'a str,
}

impl<'a> IdentityBinding<'a> {
    /// Constructs an [`IdentityBinding`].
    #[must_use]
    pub const fn new(issuer: &'a str, application: &'a str, environment: &'a str) -> Self {
        Self {
            issuer,
            application,
            environment,
        }
    }

    /// Returns `true` when all three binding components are valid non-blank tokens.
    #[must_use]
    pub fn is_valid(self) -> bool {
        is_valid_token(self.issuer)
            && is_valid_token(self.application)
            && is_valid_token(self.environment)
    }

    /// Verifies that `self` (presented binding) matches `expected` deployment binding fail-closed.
    ///
    /// Invalid `expected` or presented bindings return [`IdentityRejectReason::InvalidBinding`]
    /// before checking `issuer`, `application`, and `environment` equality in that order.
    pub fn verify_against(self, expected: IdentityBinding<'_>) -> Result<(), IdentityRejectReason> {
        if !expected.is_valid() || !self.is_valid() {
            return Err(IdentityRejectReason::InvalidBinding);
        }
        if self.issuer != expected.issuer {
            return Err(IdentityRejectReason::IssuerMismatch);
        }
        if self.application != expected.application {
            return Err(IdentityRejectReason::ApplicationMismatch);
        }
        if self.environment != expected.environment {
            return Err(IdentityRejectReason::EnvironmentMismatch);
        }
        Ok(())
    }
}

/// Upstream-verified credential and session snapshot evaluated by [`evaluate_identity`].
///
/// All fields must be populated from trusted server-side lookups or verified upstream credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct IdentityFact<'a> {
    pub session: Option<&'a AccessSessionRecord>,
    pub binding: IdentityBinding<'a>,
    pub principal_kind: PrincipalKind,
    pub source: PrincipalSource,
    /// Optional subject-wide revocation watermark merged monotonically (`max`) with
    /// `session.min_issued_at()`.
    pub revocation_watermark: Option<EpochMs>,
}

impl<'a> IdentityFact<'a> {
    /// Constructs an [`IdentityFact`] from upstream-verified facts.
    #[must_use]
    pub const fn new(
        session: Option<&'a AccessSessionRecord>,
        binding: IdentityBinding<'a>,
        principal_kind: PrincipalKind,
        source: PrincipalSource,
    ) -> Self {
        Self {
            session,
            binding,
            principal_kind,
            source,
            revocation_watermark: None,
        }
    }

    /// Attaches an optional subject-wide revocation watermark merged monotonically with the
    /// session's `min_issued_at`.
    #[must_use]
    pub const fn with_revocation_watermark(
        mut self,
        revocation_watermark: Option<EpochMs>,
    ) -> Self {
        self.revocation_watermark = revocation_watermark;
        self
    }
}

/// Fail-closed rejection reason returned by [`IdentityBinding::verify_against`] and
/// [`evaluate_identity`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error)]
pub enum IdentityRejectReason {
    #[error("identity binding contains empty or invalid fields")]
    InvalidBinding,
    #[error("identity issuer does not match expected issuer")]
    IssuerMismatch,
    #[error("identity application does not match expected application")]
    ApplicationMismatch,
    #[error("identity environment does not match expected environment")]
    EnvironmentMismatch,
    #[error("session lifecycle rejected: {0}")]
    Session(#[from] SessionRejectReason),
    #[error("authenticated subject identifier is not a valid principal ID")]
    InvalidPrincipalId,
}

impl IdentityRejectReason {
    /// Returns a stable, machine-readable `UPPER_SNAKE_CASE` code for this rejection reason.
    #[must_use]
    pub const fn reason_code(self) -> &'static str {
        match self {
            Self::InvalidBinding => "IDENTITY_BINDING_INVALID",
            Self::IssuerMismatch => "IDENTITY_ISSUER_MISMATCH",
            Self::ApplicationMismatch => "IDENTITY_APPLICATION_MISMATCH",
            Self::EnvironmentMismatch => "IDENTITY_ENVIRONMENT_MISMATCH",
            Self::Session(SessionRejectReason::Unrecognized) => "SESSION_UNRECOGNIZED",
            Self::Session(SessionRejectReason::Revoked) => "SESSION_REVOKED",
            Self::Session(SessionRejectReason::SubjectDisabled) => "ACCOUNT_DISABLED",
            Self::Session(SessionRejectReason::Expired) => "SESSION_EXPIRED",
            Self::Session(SessionRejectReason::ReplayDetected) => "SESSION_REPLAY_DETECTED",
            Self::Session(SessionRejectReason::InvalidSessionState) => "SESSION_INVALID_STATE",
            Self::InvalidPrincipalId => "INVALID_PRINCIPAL_ID",
        }
    }
}

/// Authenticated identity verified against expected binding and session lifecycle rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedIdentity {
    principal: Principal,
    session_id: String,
    effective_expires_at: EpochMs,
    issuer: String,
    application: String,
    environment: String,
}

impl VerifiedIdentity {
    /// Borrows the verified [`Principal`].
    #[must_use]
    pub const fn principal(&self) -> &Principal {
        &self.principal
    }

    /// Returns the verified session identifier.
    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Returns the effective expiration timestamp computed by session evaluation.
    #[must_use]
    pub const fn effective_expires_at(&self) -> EpochMs {
        self.effective_expires_at
    }

    /// Returns the verified `(issuer, application, environment)` binding.
    #[must_use]
    pub fn binding(&self) -> IdentityBinding<'_> {
        IdentityBinding::new(&self.issuer, &self.application, &self.environment)
    }
}

/// Evaluates an upstream-verified [`IdentityFact`] against `expected` binding at explicit `now`.
///
/// Evaluation order (fail-closed):
/// 1. `fact.binding.verify_against(expected)` (expected binding validity takes precedence over
///    presented mismatches and missing/invalid session state).
/// 2. [`super::session::evaluate_access_session`] with effective
///    `min_issued_at_ms = max(record.min_issued_at_ms, fact.revocation_watermark)`.
/// 3. Strict [`PrincipalId::parse`] validation of the active session's `subject_id`.
pub fn evaluate_identity(
    fact: &IdentityFact<'_>,
    expected: IdentityBinding<'_>,
    now: EpochMs,
) -> Result<VerifiedIdentity, IdentityRejectReason> {
    fact.binding.verify_against(expected)?;
    let active = match (fact.session, fact.revocation_watermark) {
        (Some(record), Some(watermark))
            if record.min_issued_at().is_none_or(|min| watermark > min) =>
        {
            let adjusted = record.clone().with_min_issued_at(Some(watermark));
            super::session::evaluate_access_session(Some(&adjusted), now)?
        }
        (session, _) => super::session::evaluate_access_session(session, now)?,
    };

    let principal_id = PrincipalId::parse(active.subject_id())
        .map_err(|_| IdentityRejectReason::InvalidPrincipalId)?;

    Ok(VerifiedIdentity {
        principal: Principal::new(principal_id, fact.principal_kind, fact.source),
        session_id: active.session_id().to_owned(),
        effective_expires_at: active.effective_expires_at(),
        issuer: fact.binding.issuer.to_owned(),
        application: fact.binding.application.to_owned(),
        environment: fact.binding.environment.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binding_and_session_lifecycle_boundaries() {
        let expected = IdentityBinding::new("https://id.example", "core-api", "prod");
        let invalid_expected = IdentityBinding::new(" ", "core-api", "prod");
        assert!(expected.verify_against(expected).is_ok());

        for (presented, target, err) in [
            (
                IdentityBinding::new("https://other", "core-api", "prod"),
                expected,
                IdentityRejectReason::IssuerMismatch,
            ),
            (
                IdentityBinding::new("https://id.example", "other", "prod"),
                expected,
                IdentityRejectReason::ApplicationMismatch,
            ),
            (
                IdentityBinding::new("https://id.example", "core-api", "dev"),
                expected,
                IdentityRejectReason::EnvironmentMismatch,
            ),
            (
                IdentityBinding::new("https://id.example", " ", "prod"),
                expected,
                IdentityRejectReason::InvalidBinding,
            ),
            (
                IdentityBinding::new("https://other", "other", "dev"),
                invalid_expected,
                IdentityRejectReason::InvalidBinding,
            ),
        ] {
            assert_eq!(presented.verify_against(target), Err(err));
        }

        let record = AccessSessionRecord::try_new(
            "sess-1",
            "acct-42",
            EpochMs::from_millis(10_000),
            EpochMs::from_millis(50_000),
        )
        .expect("valid session")
        .with_min_issued_at(Some(EpochMs::from_millis(9_000)))
        .with_absolute_expires_at(Some(EpochMs::from_millis(40_000)))
        .expect("valid absolute expiry");
        let record_without_min = record.clone().with_min_issued_at(None);
        let record_bad_subject = AccessSessionRecord::try_new(
            "sess-1",
            " acct-42 ",
            EpochMs::from_millis(10_000),
            EpochMs::from_millis(50_000),
        )
        .expect("non-empty subject passes session check");
        let base = IdentityFact::new(
            Some(&record),
            expected,
            PrincipalKind::User,
            PrincipalSource::OpaqueSession,
        )
        .with_revocation_watermark(Some(EpochMs::from_millis(10_000)));

        let verified =
            evaluate_identity(&base, expected, EpochMs::from_millis(39_999)).expect("valid");
        assert_eq!(verified.principal().id.as_str(), "acct-42");
        assert_eq!(verified.session_id(), "sess-1");
        assert_eq!(
            verified.effective_expires_at(),
            EpochMs::from_millis(40_000)
        );
        assert_eq!(verified.binding(), expected);

        let mut fact = base;
        fact.revocation_watermark = Some(EpochMs::from_millis(8_000));
        assert!(evaluate_identity(&fact, expected, EpochMs::from_millis(20_000)).is_ok());

        let mut fact = base;
        fact.session = None;
        assert_eq!(
            evaluate_identity(&fact, invalid_expected, EpochMs::from_millis(20_000)),
            Err(IdentityRejectReason::InvalidBinding)
        );
        assert_eq!(
            evaluate_identity(&fact, expected, EpochMs::from_millis(20_000)),
            Err(IdentityRejectReason::Session(
                SessionRejectReason::Unrecognized
            ))
        );

        fact.binding = IdentityBinding::new("https://other", "core-api", "prod");
        assert_eq!(
            evaluate_identity(&fact, expected, EpochMs::from_millis(20_000)),
            Err(IdentityRejectReason::IssuerMismatch)
        );

        let mut fact = base;
        fact.revocation_watermark = Some(EpochMs::from_millis(10_001));
        assert_eq!(
            evaluate_identity(&fact, expected, EpochMs::from_millis(20_000)),
            Err(IdentityRejectReason::Session(SessionRejectReason::Revoked))
        );

        fact.session = Some(&record_without_min);
        assert_eq!(
            evaluate_identity(&fact, expected, EpochMs::from_millis(20_000)),
            Err(IdentityRejectReason::Session(SessionRejectReason::Revoked))
        );

        assert_eq!(
            evaluate_identity(&base, expected, EpochMs::from_millis(40_000)),
            Err(IdentityRejectReason::Session(SessionRejectReason::Expired))
        );

        let mut fact = base;
        fact.session = Some(&record_bad_subject);
        assert_eq!(
            evaluate_identity(&fact, expected, EpochMs::from_millis(20_000)),
            Err(IdentityRejectReason::InvalidPrincipalId)
        );
    }

    #[test]
    fn identity_reject_reason_codes_are_stable_and_unique() {
        let cases = [
            (
                IdentityRejectReason::InvalidBinding,
                "IDENTITY_BINDING_INVALID",
            ),
            (
                IdentityRejectReason::IssuerMismatch,
                "IDENTITY_ISSUER_MISMATCH",
            ),
            (
                IdentityRejectReason::ApplicationMismatch,
                "IDENTITY_APPLICATION_MISMATCH",
            ),
            (
                IdentityRejectReason::EnvironmentMismatch,
                "IDENTITY_ENVIRONMENT_MISMATCH",
            ),
            (
                IdentityRejectReason::Session(SessionRejectReason::Unrecognized),
                "SESSION_UNRECOGNIZED",
            ),
            (
                IdentityRejectReason::Session(SessionRejectReason::Revoked),
                "SESSION_REVOKED",
            ),
            (
                IdentityRejectReason::Session(SessionRejectReason::SubjectDisabled),
                "ACCOUNT_DISABLED",
            ),
            (
                IdentityRejectReason::Session(SessionRejectReason::Expired),
                "SESSION_EXPIRED",
            ),
            (
                IdentityRejectReason::Session(SessionRejectReason::ReplayDetected),
                "SESSION_REPLAY_DETECTED",
            ),
            (
                IdentityRejectReason::Session(SessionRejectReason::InvalidSessionState),
                "SESSION_INVALID_STATE",
            ),
            (
                IdentityRejectReason::InvalidPrincipalId,
                "INVALID_PRINCIPAL_ID",
            ),
        ];
        let mut seen = std::collections::BTreeSet::new();
        for (reason, expected) in cases {
            let code = reason.reason_code();
            assert_eq!(code, expected);
            assert!(seen.insert(code), "duplicate reason_code: {code}");
        }
    }
}
