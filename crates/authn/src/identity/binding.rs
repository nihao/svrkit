//! Pure RFC 7519 / RFC 8707 `(issuer, audience)` identity-binding and session-lifecycle evaluation.
//!
//! # Contract and Trust Boundary
//!
//! - [`IdentityBinding::verify_against`] enforces exact `(issuer, audience)` matching fail-closed.
//! - [`evaluate_identity`] composes binding verification with
//!   [`super::session::evaluate_access_session`], monotonically merging any subject-wide
//!   `revocation_watermark` (`max(session.min_issued_at(), revocation_watermark)`).
//! - [`evaluate_identity_with_claims`] additionally runs a caller-supplied custom-claims predicate
//!   `FnOnce(&Claims) -> Result<(), IdentityRejectReason>` only after binding, session, and
//!   principal checks pass.
//! - This module performs no JWT/OIDC signature validation, JWKS retrieval, cookie parsing, clock
//!   reads, or database queries.

use svrkit_core::EpochMs;
use thiserror::Error;

use super::session::{AccessSessionRecord, SessionRejectReason};
use crate::is_valid_token;
use crate::principal::{Principal, PrincipalId, PrincipalKind, PrincipalSource};

/// Borrowed RFC 7519 / RFC 8707 `(issuer, audience)` identity context binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IdentityBinding<'a> {
    issuer: &'a str,
    audience: &'a str,
}

impl<'a> IdentityBinding<'a> {
    /// Constructs an [`IdentityBinding`] for `(issuer, audience)`.
    #[must_use]
    pub const fn new(issuer: &'a str, audience: &'a str) -> Self {
        Self { issuer, audience }
    }

    /// Returns the token/session issuer (`iss`).
    #[must_use]
    pub const fn issuer(self) -> &'a str {
        self.issuer
    }

    /// Returns the intended audience / resource indicator (`aud`).
    #[must_use]
    pub const fn audience(self) -> &'a str {
        self.audience
    }

    /// Returns `true` when both `issuer` and `audience` are valid non-blank visible tokens.
    #[must_use]
    pub fn is_valid(self) -> bool {
        is_valid_token(self.issuer) && is_valid_token(self.audience)
    }

    /// Verifies that `self` (presented binding) matches `expected` `(issuer, audience)` fail-closed.
    ///
    /// Invalid `expected` or presented bindings return [`IdentityRejectReason::InvalidBinding`]
    /// before checking `issuer` and `audience` equality in that order.
    pub fn verify_against(self, expected: IdentityBinding<'_>) -> Result<(), IdentityRejectReason> {
        if !expected.is_valid() || !self.is_valid() {
            return Err(IdentityRejectReason::InvalidBinding);
        }
        if self.issuer != expected.issuer {
            return Err(IdentityRejectReason::IssuerMismatch);
        }
        if self.audience != expected.audience {
            return Err(IdentityRejectReason::AudienceMismatch);
        }
        Ok(())
    }
}

/// Owned RFC 7519 / RFC 8707 `(issuer, audience)` binding for middleware configuration and
/// persisted session metadata.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OwnedIdentityBinding {
    issuer: String,
    audience: String,
}

impl OwnedIdentityBinding {
    /// Constructs an [`OwnedIdentityBinding`].
    #[must_use]
    pub fn new(issuer: impl Into<String>, audience: impl Into<String>) -> Self {
        Self {
            issuer: issuer.into(),
            audience: audience.into(),
        }
    }

    /// Validates and constructs an [`OwnedIdentityBinding`].
    pub fn try_new(
        issuer: impl Into<String>,
        audience: impl Into<String>,
    ) -> Result<Self, IdentityRejectReason> {
        let candidate = Self::new(issuer, audience);
        if !candidate.as_binding().is_valid() {
            return Err(IdentityRejectReason::InvalidBinding);
        }
        Ok(candidate)
    }

    /// Returns the issuer (`iss`).
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// Returns the audience (`aud`).
    #[must_use]
    pub fn audience(&self) -> &str {
        &self.audience
    }

    /// Borrows this owned binding as a zero-copy [`IdentityBinding`].
    #[must_use]
    pub fn as_binding(&self) -> IdentityBinding<'_> {
        IdentityBinding::new(&self.issuer, &self.audience)
    }
}

/// Upstream-verified credential and session snapshot evaluated by [`evaluate_identity`].
///
/// All fields must be populated from trusted server-side lookups or verified upstream credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdentityFact<'a> {
    session: Option<&'a AccessSessionRecord>,
    binding: IdentityBinding<'a>,
    principal_kind: PrincipalKind,
    source: PrincipalSource,
    revocation_watermark: Option<EpochMs>,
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

    /// Returns the optional access session snapshot.
    #[must_use]
    pub const fn session(&self) -> Option<&'a AccessSessionRecord> {
        self.session
    }

    /// Returns the presented `(issuer, audience)` binding.
    #[must_use]
    pub const fn binding(&self) -> IdentityBinding<'a> {
        self.binding
    }

    /// Returns the authenticated [`PrincipalKind`].
    #[must_use]
    pub const fn principal_kind(&self) -> PrincipalKind {
        self.principal_kind
    }

    /// Returns the authentication provenance [`PrincipalSource`].
    #[must_use]
    pub const fn source(&self) -> PrincipalSource {
        self.source
    }

    /// Returns the optional subject-wide revocation watermark.
    #[must_use]
    pub const fn revocation_watermark(&self) -> Option<EpochMs> {
        self.revocation_watermark
    }
}

/// Fail-closed rejection reason returned by [`IdentityBinding::verify_against`],
/// [`evaluate_identity`], and [`evaluate_identity_with_claims`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error)]
pub enum IdentityRejectReason {
    #[error("identity binding contains empty or invalid fields")]
    InvalidBinding,
    #[error("identity issuer does not match expected issuer")]
    IssuerMismatch,
    #[error("identity audience does not match expected audience")]
    AudienceMismatch,
    #[error("custom identity claims predicate rejected the credential")]
    CustomClaimRejected,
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
            Self::AudienceMismatch => "IDENTITY_AUDIENCE_MISMATCH",
            Self::CustomClaimRejected => "IDENTITY_CUSTOM_CLAIM_REJECTED",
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

/// Authenticated identity verified against expected `(issuer, audience)` binding and session
/// lifecycle rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedIdentity {
    principal: Principal,
    session_id: String,
    effective_expires_at: EpochMs,
    issuer: String,
    audience: String,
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

    /// Returns the verified issuer (`iss`).
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// Returns the verified audience (`aud`).
    #[must_use]
    pub fn audience(&self) -> &str {
        &self.audience
    }

    /// Returns the verified `(issuer, audience)` binding.
    #[must_use]
    pub fn binding(&self) -> IdentityBinding<'_> {
        IdentityBinding::new(&self.issuer, &self.audience)
    }
}

/// Evaluates an upstream-verified [`IdentityFact`] against `expected` `(issuer, audience)` binding
/// at explicit `now`.
pub fn evaluate_identity(
    fact: &IdentityFact<'_>,
    expected: IdentityBinding<'_>,
    now: EpochMs,
) -> Result<VerifiedIdentity, IdentityRejectReason> {
    evaluate_identity_with_claims(fact, expected, now, &(), |_| Ok(()))
}

/// Evaluates an upstream-verified [`IdentityFact`] against `expected` `(issuer, audience)` binding
/// at explicit `now`, then invokes `claims_predicate(claims)` for caller-defined claim validation
/// (for example `acr`, `amr`, tenant, or deployment-tier claims).
///
/// Evaluation order (fail-closed):
/// 1. `fact.binding().verify_against(expected)`
/// 2. [`super::session::evaluate_access_session`] with effective
///    `min_issued_at = max(record.min_issued_at(), fact.revocation_watermark())`
/// 3. Strict [`PrincipalId::parse`] validation of the active session's `subject_id`
/// 4. Caller-supplied `claims_predicate(claims)`
pub fn evaluate_identity_with_claims<C, F>(
    fact: &IdentityFact<'_>,
    expected: IdentityBinding<'_>,
    now: EpochMs,
    claims: &C,
    claims_predicate: F,
) -> Result<VerifiedIdentity, IdentityRejectReason>
where
    F: FnOnce(&C) -> Result<(), IdentityRejectReason>,
{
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

    claims_predicate(claims)?;

    Ok(VerifiedIdentity {
        principal: Principal::new(principal_id, fact.principal_kind, fact.source),
        session_id: active.session_id().to_owned(),
        effective_expires_at: active.effective_expires_at(),
        issuer: fact.binding.issuer.to_owned(),
        audience: fact.binding.audience.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binding_custom_claims_and_session_lifecycle_boundaries()
    -> Result<(), Box<dyn std::error::Error>> {
        let expected = IdentityBinding::new("https://id.example", "https://api.example/orders");
        let invalid_expected = IdentityBinding::new(" ", "https://api.example/orders");
        assert!(expected.verify_against(expected).is_ok());

        for (presented, target, err) in [
            (
                IdentityBinding::new("https://other", "https://api.example/orders"),
                expected,
                IdentityRejectReason::IssuerMismatch,
            ),
            (
                IdentityBinding::new("https://id.example", "https://api.example/other"),
                expected,
                IdentityRejectReason::AudienceMismatch,
            ),
            (
                IdentityBinding::new("https://id.example", " "),
                expected,
                IdentityRejectReason::InvalidBinding,
            ),
            (
                IdentityBinding::new("https://other", "other"),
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
        )?
        .with_min_issued_at(Some(EpochMs::from_millis(9_000)))
        .with_absolute_expires_at(Some(EpochMs::from_millis(40_000)))?;
        let base = IdentityFact::new(
            Some(&record),
            expected,
            PrincipalKind::User,
            PrincipalSource::OpaqueSession,
        )
        .with_revocation_watermark(Some(EpochMs::from_millis(10_000)));

        let verified = evaluate_identity(&base, expected, EpochMs::from_millis(39_999))?;
        assert_eq!(verified.principal().id().as_str(), "acct-42");
        assert_eq!(verified.session_id(), "sess-1");
        assert_eq!(verified.issuer(), "https://id.example");
        assert_eq!(verified.audience(), "https://api.example/orders");
        assert_eq!(verified.binding(), expected);

        // Custom claims predicate runs after binding & session checks.
        let custom_claims = ("tier-pro", true);
        assert!(
            evaluate_identity_with_claims(
                &base,
                expected,
                EpochMs::from_millis(20_000),
                &custom_claims,
                |c| if c.1 {
                    Ok(())
                } else {
                    Err(IdentityRejectReason::CustomClaimRejected)
                }
            )
            .is_ok()
        );
        assert_eq!(
            evaluate_identity_with_claims(
                &base,
                expected,
                EpochMs::from_millis(20_000),
                &("tier-free", false),
                |c| if c.1 {
                    Ok(())
                } else {
                    Err(IdentityRejectReason::CustomClaimRejected)
                }
            ),
            Err(IdentityRejectReason::CustomClaimRejected)
        );

        // Revocation watermark monotonically overrides session min_issued_at.
        let revoked_fact = base.with_revocation_watermark(Some(EpochMs::from_millis(10_001)));
        assert_eq!(
            evaluate_identity(&revoked_fact, expected, EpochMs::from_millis(20_000)),
            Err(IdentityRejectReason::Session(SessionRejectReason::Revoked))
        );

        assert_eq!(
            evaluate_identity(&base, expected, EpochMs::from_millis(40_000)),
            Err(IdentityRejectReason::Session(SessionRejectReason::Expired))
        );

        // Stable & unique reason codes.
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
                IdentityRejectReason::AudienceMismatch,
                "IDENTITY_AUDIENCE_MISMATCH",
            ),
            (
                IdentityRejectReason::CustomClaimRejected,
                "IDENTITY_CUSTOM_CLAIM_REJECTED",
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
        for (reason, expected_code) in cases {
            assert_eq!(reason.reason_code(), expected_code);
            assert!(seen.insert(expected_code));
        }
        Ok(())
    }
}
