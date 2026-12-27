//! Owned, persistence-friendly grant and principal snapshot types that project zero-copy into
//! borrowed [`Grant`] / [`PrincipalSnapshot`] slices for pure authorization evaluation.

use crate::access::{Grant, GrantError, GrantSource, PrincipalSnapshot, Scope, ValidityWindow};
use crate::principal::PrincipalId;

/// Owned counterpart of [`Scope`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum OwnedScope {
    Global,
    Resource { kind: String, id: String },
}

impl OwnedScope {
    /// Constructs an owned resource scope.
    #[must_use]
    pub fn resource(kind: impl Into<String>, id: impl Into<String>) -> Self {
        Self::Resource {
            kind: kind.into(),
            id: id.into(),
        }
    }

    /// Borrows this scope as a [`Scope`].
    #[must_use]
    pub fn as_scope(&self) -> Scope<'_> {
        match self {
            Self::Global => Scope::Global,
            Self::Resource { kind, id } => Scope::Resource {
                kind: kind.as_str(),
                id: id.as_str(),
            },
        }
    }
}

/// Owned counterpart of [`GrantSource`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum OwnedGrantSource {
    Role(String),
    Relation(String),
}

impl OwnedGrantSource {
    /// Borrows this source as a [`GrantSource`].
    #[must_use]
    pub fn as_source(&self) -> GrantSource<'_> {
        match self {
            Self::Role(name) => GrantSource::Role(name.as_str()),
            Self::Relation(name) => GrantSource::Relation(name.as_str()),
        }
    }
}

/// Owned counterpart of [`Grant`] validated on construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedGrant {
    source: OwnedGrantSource,
    scope: OwnedScope,
    actions: Vec<String>,
    revoked: bool,
    validity: ValidityWindow,
}

impl OwnedGrant {
    /// Validates `(source, scope)` invariants and constructs a non-revoked [`OwnedGrant`].
    pub fn try_new(
        source: OwnedGrantSource,
        scope: OwnedScope,
        actions: Vec<String>,
    ) -> Result<Self, GrantError> {
        // Reuse pure Grant::try_new validation.
        let _ = Grant::try_new(source.as_source(), scope.as_scope(), &[])?;
        Ok(Self {
            source,
            scope,
            actions,
            revoked: false,
            validity: ValidityWindow::always(),
        })
    }

    /// Marks whether this grant is revoked.
    #[must_use]
    pub const fn with_revoked(mut self, revoked: bool) -> Self {
        self.revoked = revoked;
        self
    }

    /// Configures the [`ValidityWindow`] for this grant.
    #[must_use]
    pub const fn with_validity(mut self, validity: ValidityWindow) -> Self {
        self.validity = validity;
        self
    }

    /// Borrows the [`OwnedGrantSource`].
    #[must_use]
    pub const fn source(&self) -> &OwnedGrantSource {
        &self.source
    }

    /// Borrows the [`OwnedScope`].
    #[must_use]
    pub const fn scope(&self) -> &OwnedScope {
        &self.scope
    }

    /// Borrows the granted action names.
    #[must_use]
    pub fn actions(&self) -> &[String] {
        &self.actions
    }

    /// Returns whether this grant is revoked.
    #[must_use]
    pub const fn is_revoked(&self) -> bool {
        self.revoked
    }

    /// Returns the grant's [`ValidityWindow`].
    #[must_use]
    pub const fn validity(&self) -> ValidityWindow {
        self.validity
    }
}

/// Owned counterpart of [`PrincipalSnapshot`] suitable for persistence and in-memory caching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedPrincipalSnapshot {
    principal: PrincipalId,
    active: bool,
    revoked: bool,
    grants: Vec<OwnedGrant>,
}

impl OwnedPrincipalSnapshot {
    /// Constructs an active, non-revoked [`OwnedPrincipalSnapshot`].
    #[must_use]
    pub const fn new(principal: PrincipalId, grants: Vec<OwnedGrant>) -> Self {
        Self {
            principal,
            active: true,
            revoked: false,
            grants,
        }
    }

    /// Sets whether the principal account is active.
    #[must_use]
    pub const fn with_active(mut self, active: bool) -> Self {
        self.active = active;
        self
    }

    /// Sets whether the principal's authorization is revoked.
    #[must_use]
    pub const fn with_revoked(mut self, revoked: bool) -> Self {
        self.revoked = revoked;
        self
    }

    /// Borrows the bound [`PrincipalId`].
    #[must_use]
    pub const fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    /// Returns whether the principal is active.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active
    }

    /// Returns whether the principal's authorization is revoked.
    #[must_use]
    pub const fn is_revoked(&self) -> bool {
        self.revoked
    }

    /// Borrows the owned grant list.
    #[must_use]
    pub fn grants(&self) -> &[OwnedGrant] {
        &self.grants
    }

    /// Projects this owned snapshot into a borrowed [`PrincipalSnapshot`] for pure evaluation.
    pub fn with_borrowed<R>(&self, f: impl FnOnce(PrincipalSnapshot<'_>) -> R) -> R {
        let action_slices: Vec<Vec<&str>> = self
            .grants
            .iter()
            .map(|g| g.actions.iter().map(String::as_str).collect())
            .collect();
        let grants: Vec<Grant<'_>> = self
            .grants
            .iter()
            .zip(action_slices.iter())
            .filter_map(|(owned, actions)| {
                Grant::try_new(owned.source.as_source(), owned.scope.as_scope(), actions)
                    .ok()
                    .map(|g| g.with_revoked(owned.revoked).with_validity(owned.validity))
            })
            .collect();
        let snapshot = PrincipalSnapshot::new(&self.principal, &grants)
            .with_active(self.active)
            .with_revoked(self.revoked);
        f(snapshot)
    }
}
