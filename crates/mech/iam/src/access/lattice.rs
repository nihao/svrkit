//! Startup-compiled static [`PermissionLattice`] (role & action implication DAG) and
//! [`SodConflictMatrix`] (Separation-of-Duties conflict detection at grant time or runtime).
//!
//! Both structures are compiled once at startup into immutable, cycle-free lookup tables so
//! per-request authorization evaluates zero-copy without cloning grant trees.

use std::collections::{BTreeMap, BTreeSet};

use svrkit_core::{ApplicationError, EpochMs};
use thiserror::Error;

use crate::access::{Grant, GrantSource};
use crate::is_valid_token;

/// Error returned when compiling a [`PermissionLattice`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LatticeError {
    #[error("permission lattice contains an empty or invalid token")]
    InvalidToken,
    #[error("permission lattice contains a cycle involving `{node}`")]
    CycleDetected { node: String },
}

impl From<LatticeError> for ApplicationError {
    fn from(err: LatticeError) -> Self {
        Self::internal_with_source(err)
    }
}

/// Builder compiling an immutable [`PermissionLattice`] at startup.
#[derive(Debug, Clone, Default)]
pub struct PermissionLatticeBuilder {
    action_edges: BTreeMap<String, BTreeSet<String>>,
    role_edges: BTreeMap<String, BTreeSet<String>>,
    role_actions: BTreeMap<String, BTreeSet<String>>,
}

impl PermissionLatticeBuilder {
    /// Creates an empty [`PermissionLatticeBuilder`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Declares that holding `parent_action` implies holding `implied_action`
    /// (for example `"doc.admin"` implies `"doc.write"`, `"doc.write"` implies `"doc.read"`).
    pub fn imply_action(
        mut self,
        parent_action: impl Into<String>,
        implied_action: impl Into<String>,
    ) -> Result<Self, LatticeError> {
        let parent = validate_lattice_token(parent_action.into())?;
        let implied = validate_lattice_token(implied_action.into())?;
        if parent == implied {
            return Err(LatticeError::CycleDetected { node: parent });
        }
        self.action_edges.entry(parent).or_default().insert(implied);
        Ok(self)
    }

    /// Declares that holding `parent_role` implies holding `implied_role`
    /// (for example `"org_owner"` implies `"org_admin"`).
    pub fn imply_role(
        mut self,
        parent_role: impl Into<String>,
        implied_role: impl Into<String>,
    ) -> Result<Self, LatticeError> {
        let parent = validate_lattice_token(parent_role.into())?;
        let implied = validate_lattice_token(implied_role.into())?;
        if parent == implied {
            return Err(LatticeError::CycleDetected { node: parent });
        }
        self.role_edges.entry(parent).or_default().insert(implied);
        Ok(self)
    }

    /// Binds static default actions to a `role` (expanded transitively through role and action
    /// implication graphs during [`Self::build`]).
    pub fn grant_role_actions<A, I>(
        mut self,
        role: impl Into<String>,
        actions: I,
    ) -> Result<Self, LatticeError>
    where
        A: Into<String>,
        I: IntoIterator<Item = A>,
    {
        let role = validate_lattice_token(role.into())?;
        let entry = self.role_actions.entry(role).or_default();
        for action in actions {
            entry.insert(validate_lattice_token(action.into())?);
        }
        Ok(self)
    }

    /// Validates acyclicity and precomputes full transitive closures into an immutable
    /// [`PermissionLattice`].
    pub fn build(self) -> Result<PermissionLattice, LatticeError> {
        let implied_actions = compile_transitive_closure(&self.action_edges)?;
        let implied_roles = compile_transitive_closure(&self.role_edges)?;

        let mut all_roles: BTreeSet<String> = BTreeSet::new();
        for role in self.role_edges.keys() {
            all_roles.insert(role.clone());
        }
        for targets in self.role_edges.values() {
            for role in targets {
                all_roles.insert(role.clone());
            }
        }
        for role in self.role_actions.keys() {
            all_roles.insert(role.clone());
        }

        let mut role_effective_actions: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for role in all_roles {
            let mut effective = BTreeSet::new();
            let mut roles_to_collect = BTreeSet::new();
            roles_to_collect.insert(role.clone());
            if let Some(sub_roles) = implied_roles.get(&role) {
                for r in sub_roles {
                    roles_to_collect.insert(r.clone());
                }
            }
            for r in roles_to_collect {
                if let Some(direct_actions) = self.role_actions.get(&r) {
                    for action in direct_actions {
                        effective.insert(action.clone());
                        if let Some(sub_actions) = implied_actions.get(action) {
                            for sub in sub_actions {
                                effective.insert(sub.clone());
                            }
                        }
                    }
                }
            }
            if !effective.is_empty() {
                role_effective_actions.insert(role, effective);
            }
        }

        Ok(PermissionLattice {
            implied_actions,
            implied_roles,
            role_effective_actions,
        })
    }
}

/// Startup-compiled immutable action & role implication lattice.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PermissionLattice {
    implied_actions: BTreeMap<String, BTreeSet<String>>,
    implied_roles: BTreeMap<String, BTreeSet<String>>,
    role_effective_actions: BTreeMap<String, BTreeSet<String>>,
}

impl PermissionLattice {
    /// Returns a new [`PermissionLatticeBuilder`].
    #[must_use]
    pub fn builder() -> PermissionLatticeBuilder {
        PermissionLatticeBuilder::new()
    }

    /// Returns `true` when `held_action` equals or transitively implies `required_action`.
    #[must_use]
    pub fn action_implies(&self, held_action: &str, required_action: &str) -> bool {
        if held_action == required_action {
            return true;
        }
        self.implied_actions
            .get(held_action)
            .is_some_and(|set| set.contains(required_action))
    }

    /// Returns `true` when `held_role` equals or transitively implies `required_role`.
    #[must_use]
    pub fn role_implies(&self, held_role: &str, required_role: &str) -> bool {
        if held_role == required_role {
            return true;
        }
        self.implied_roles
            .get(held_role)
            .is_some_and(|set| set.contains(required_role))
    }

    /// Returns `true` when `role` statically permits `required_action` (directly, via role
    /// inheritance, or via action implication).
    #[must_use]
    pub fn role_permits_action(&self, role: &str, required_action: &str) -> bool {
        self.role_effective_actions
            .get(role)
            .is_some_and(|set| set.contains(required_action))
    }

    /// Returns `true` when `grant` permits `required_action` under this lattice.
    #[must_use]
    pub fn grant_permits_action(&self, grant: &Grant<'_>, required_action: &str) -> bool {
        if grant
            .actions()
            .iter()
            .any(|held| self.action_implies(held, required_action))
        {
            return true;
        }
        if let GrantSource::Role(role) = grant.source() {
            return self.role_permits_action(role, required_action);
        }
        false
    }

    fn expand_role<'a>(&'a self, role: &'a str, out: &mut BTreeSet<&'a str>) {
        out.insert(role);
        if let Some(sub) = self.implied_roles.get(role) {
            for r in sub {
                out.insert(r.as_str());
            }
        }
    }

    fn expand_action<'a>(&'a self, action: &'a str, out: &mut BTreeSet<&'a str>) {
        out.insert(action);
        if let Some(sub) = self.implied_actions.get(action) {
            for a in sub {
                out.insert(a.as_str());
            }
        }
    }

    fn expand_role_actions<'a>(&'a self, role: &'a str, out: &mut BTreeSet<&'a str>) {
        if let Some(actions) = self.role_effective_actions.get(role) {
            for a in actions {
                out.insert(a.as_str());
            }
        }
    }
}

fn validate_lattice_token(raw: String) -> Result<String, LatticeError> {
    if !is_valid_token(&raw) {
        return Err(LatticeError::InvalidToken);
    }
    Ok(raw)
}

fn compile_transitive_closure(
    edges: &BTreeMap<String, BTreeSet<String>>,
) -> Result<BTreeMap<String, BTreeSet<String>>, LatticeError> {
    let mut visited: BTreeMap<&str, u8> = BTreeMap::new();
    for node in edges.keys() {
        if visited.get(node.as_str()).copied().unwrap_or(0) == 0 {
            detect_cycle(node.as_str(), edges, &mut visited)?;
        }
    }

    let mut closures: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for start in edges.keys() {
        let mut reachable = BTreeSet::new();
        let mut stack: Vec<&str> = edges
            .get(start)
            .into_iter()
            .flatten()
            .map(String::as_str)
            .collect();
        while let Some(curr) = stack.pop() {
            if reachable.insert(curr.to_owned())
                && let Some(nexts) = edges.get(curr)
            {
                for n in nexts {
                    stack.push(n.as_str());
                }
            }
        }
        closures.insert(start.clone(), reachable);
    }
    Ok(closures)
}

fn detect_cycle<'a>(
    node: &'a str,
    edges: &'a BTreeMap<String, BTreeSet<String>>,
    state: &mut BTreeMap<&'a str, u8>,
) -> Result<(), LatticeError> {
    state.insert(node, 1);
    if let Some(nexts) = edges.get(node) {
        for next in nexts {
            match state.get(next.as_str()).copied().unwrap_or(0) {
                1 => {
                    return Err(LatticeError::CycleDetected { node: next.clone() });
                }
                0 => detect_cycle(next.as_str(), edges, state)?,
                _ => {}
            }
        }
    }
    state.insert(node, 2);
    Ok(())
}

/// Subject constrained by a Separation-of-Duties (SoD) conflict rule.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SodSubject {
    Role(String),
    Action(String),
}

impl SodSubject {
    /// Creates a role SoD subject.
    #[must_use]
    pub fn role(name: impl Into<String>) -> Self {
        Self::Role(name.into())
    }

    /// Creates an action/permission SoD subject.
    #[must_use]
    pub fn action(name: impl Into<String>) -> Self {
        Self::Action(name.into())
    }

    fn is_valid(&self) -> bool {
        match self {
            Self::Role(s) | Self::Action(s) => is_valid_token(s),
        }
    }
}

/// Configuration error returned when compiling a [`SodConflictMatrix`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error)]
pub enum SodError {
    #[error("SoD conflict rule contains an empty or invalid token")]
    InvalidToken,
    #[error("SoD conflict rule cannot pair a subject with itself")]
    SelfConflict,
}

impl From<SodError> for ApplicationError {
    fn from(err: SodError) -> Self {
        Self::internal_with_source(err)
    }
}

/// Separation-of-Duties conflict detected either at grant assignment time or runtime evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("separation-of-duties conflict between {left:?} and {right:?}")]
pub struct SodViolation {
    left: SodSubject,
    right: SodSubject,
}

impl SodViolation {
    /// Returns the first conflicting [`SodSubject`].
    #[must_use]
    pub const fn left(&self) -> &SodSubject {
        &self.left
    }

    /// Returns the second conflicting [`SodSubject`].
    #[must_use]
    pub const fn right(&self) -> &SodSubject {
        &self.right
    }
}

impl From<SodViolation> for ApplicationError {
    fn from(err: SodViolation) -> Self {
        Self::forbidden("SOD_CONFLICT", "Separation-of-duties conflict")
            .with_detail(err.to_string())
    }
}

/// Builder compiling an immutable [`SodConflictMatrix`] at startup.
#[derive(Debug, Clone, Default)]
pub struct SodConflictMatrixBuilder {
    pairs: BTreeSet<(SodSubject, SodSubject)>,
}

impl SodConflictMatrixBuilder {
    /// Creates an empty [`SodConflictMatrixBuilder`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Forbids holding both `role_a` and `role_b` simultaneously.
    pub fn forbid_role_pair(
        self,
        role_a: impl Into<String>,
        role_b: impl Into<String>,
    ) -> Result<Self, SodError> {
        self.forbid_pair(SodSubject::role(role_a), SodSubject::role(role_b))
    }

    /// Forbids holding both `action_a` and `action_b` simultaneously.
    pub fn forbid_action_pair(
        self,
        action_a: impl Into<String>,
        action_b: impl Into<String>,
    ) -> Result<Self, SodError> {
        self.forbid_pair(SodSubject::action(action_a), SodSubject::action(action_b))
    }

    /// Forbids holding both `left` and `right` simultaneously (symmetric canonical ordering).
    pub fn forbid_pair(mut self, left: SodSubject, right: SodSubject) -> Result<Self, SodError> {
        if !left.is_valid() || !right.is_valid() {
            return Err(SodError::InvalidToken);
        }
        if left == right {
            return Err(SodError::SelfConflict);
        }
        let ordered = if left <= right {
            (left, right)
        } else {
            (right, left)
        };
        self.pairs.insert(ordered);
        Ok(self)
    }

    /// Compiles an immutable [`SodConflictMatrix`].
    #[must_use]
    pub fn build(self) -> SodConflictMatrix {
        SodConflictMatrix { pairs: self.pairs }
    }
}

/// Startup-compiled Separation-of-Duties (SoD) conflict matrix rejecting mutually exclusive
/// roles or permissions at grant persistence time or runtime authorization evaluation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SodConflictMatrix {
    pairs: BTreeSet<(SodSubject, SodSubject)>,
}

impl SodConflictMatrix {
    /// Returns a new [`SodConflictMatrixBuilder`].
    #[must_use]
    pub fn builder() -> SodConflictMatrixBuilder {
        SodConflictMatrixBuilder::new()
    }

    /// Returns `true` when no conflict rules are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pairs.is_empty()
    }

    /// Returns the number of mutually exclusive conflict pairs.
    #[must_use]
    pub fn len(&self) -> usize {
        self.pairs.len()
    }

    /// Validates that a principal's active (non-revoked, currently valid at `now`) grants do not
    /// violate any Separation-of-Duties conflict rule, expanding implied roles/actions through
    /// `lattice` when provided.
    pub fn check_grants(
        &self,
        grants: &[Grant<'_>],
        lattice: Option<&PermissionLattice>,
        now: EpochMs,
    ) -> Result<(), SodViolation> {
        if self.pairs.is_empty() {
            return Ok(());
        }
        let mut held_roles: BTreeSet<&str> = BTreeSet::new();
        let mut held_actions: BTreeSet<&str> = BTreeSet::new();

        for grant in grants {
            if !grant.is_active_at(now) {
                continue;
            }
            if let GrantSource::Role(role) = grant.source() {
                if let Some(lat) = lattice {
                    lat.expand_role(role, &mut held_roles);
                    lat.expand_role_actions(role, &mut held_actions);
                } else {
                    held_roles.insert(role);
                }
            }
            for &action in grant.actions() {
                if let Some(lat) = lattice {
                    lat.expand_action(action, &mut held_actions);
                } else {
                    held_actions.insert(action);
                }
            }
        }

        self.check_sets(&held_roles, &held_actions)
    }

    /// Validates a set of role names against all role SoD rules (expanding via `lattice` if given).
    pub fn check_roles<'a>(
        &self,
        roles: impl IntoIterator<Item = &'a str>,
        lattice: Option<&'a PermissionLattice>,
    ) -> Result<(), SodViolation> {
        if self.pairs.is_empty() {
            return Ok(());
        }
        let mut held_roles: BTreeSet<&str> = BTreeSet::new();
        let mut held_actions: BTreeSet<&str> = BTreeSet::new();
        for role in roles {
            if let Some(lat) = lattice {
                lat.expand_role(role, &mut held_roles);
                lat.expand_role_actions(role, &mut held_actions);
            } else {
                held_roles.insert(role);
            }
        }
        self.check_sets(&held_roles, &held_actions)
    }

    /// Validates a set of action names against all action SoD rules (expanding via `lattice` if given).
    pub fn check_actions<'a>(
        &self,
        actions: impl IntoIterator<Item = &'a str>,
        lattice: Option<&'a PermissionLattice>,
    ) -> Result<(), SodViolation> {
        if self.pairs.is_empty() {
            return Ok(());
        }
        let held_roles: BTreeSet<&str> = BTreeSet::new();
        let mut held_actions: BTreeSet<&str> = BTreeSet::new();
        for action in actions {
            if let Some(lat) = lattice {
                lat.expand_action(action, &mut held_actions);
            } else {
                held_actions.insert(action);
            }
        }
        self.check_sets(&held_roles, &held_actions)
    }

    fn check_sets(
        &self,
        held_roles: &BTreeSet<&str>,
        held_actions: &BTreeSet<&str>,
    ) -> Result<(), SodViolation> {
        for (left, right) in &self.pairs {
            if subject_held(left, held_roles, held_actions)
                && subject_held(right, held_roles, held_actions)
            {
                return Err(SodViolation {
                    left: left.clone(),
                    right: right.clone(),
                });
            }
        }
        Ok(())
    }
}

fn subject_held(
    subject: &SodSubject,
    held_roles: &BTreeSet<&str>,
    held_actions: &BTreeSet<&str>,
) -> bool {
    match subject {
        SodSubject::Role(r) => held_roles.contains(r.as_str()),
        SodSubject::Action(a) => held_actions.contains(a.as_str()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::ScopeRef;

    #[test]
    fn lattice_transitive_closure_and_cycle_rejection() -> Result<(), Box<dyn std::error::Error>> {
        let lattice = PermissionLattice::builder()
            .imply_action("doc.admin", "doc.write")?
            .imply_action("doc.write", "doc.read")?
            .imply_role("org_owner", "org_admin")?
            .imply_role("org_admin", "org_member")?
            .grant_role_actions("org_member", ["doc.read"])?
            .grant_role_actions("org_admin", ["doc.write"])?
            .build()?;

        assert!(lattice.action_implies("doc.admin", "doc.read"));
        assert!(!lattice.action_implies("doc.read", "doc.admin"));
        assert!(lattice.role_implies("org_owner", "org_member"));
        assert!(lattice.role_permits_action("org_owner", "doc.write"));
        assert!(lattice.role_permits_action("org_owner", "doc.read"));
        assert!(!lattice.role_permits_action("org_member", "doc.write"));

        let cycle = PermissionLattice::builder()
            .imply_action("a", "b")?
            .imply_action("b", "c")?
            .imply_action("c", "a")?
            .build();
        assert!(matches!(cycle, Err(LatticeError::CycleDetected { .. })));
        Ok(())
    }

    #[test]
    fn sod_matrix_rejects_direct_and_lattice_implied_conflicts()
    -> Result<(), Box<dyn std::error::Error>> {
        let lattice = PermissionLattice::builder()
            .imply_role("super_finance", "payment_creator")?
            .imply_role("super_finance", "payment_approver")?
            .grant_role_actions("payment_creator", ["payment.create"])?
            .grant_role_actions("payment_approver", ["payment.approve"])?
            .build()?;

        let sod = SodConflictMatrix::builder()
            .forbid_role_pair("payment_creator", "payment_approver")?
            .forbid_action_pair("payment.create", "payment.approve")?
            .build();

        let now = EpochMs::from_millis(1_000);
        let org = ScopeRef::resource("org", "acme");
        let creator_only = [Grant::try_new(
            GrantSource::Role("payment_creator"),
            org,
            &["payment.create"],
        )?];
        assert!(sod.check_grants(&creator_only, Some(&lattice), now).is_ok());

        let toxic_super = [Grant::try_new(
            GrantSource::Role("super_finance"),
            org,
            &[],
        )?];
        assert!(sod.check_grants(&toxic_super, Some(&lattice), now).is_err());

        // Revoked conflicting grant does NOT trigger SoD conflict.
        let revoked_approver = [
            Grant::try_new(
                GrantSource::Role("payment_creator"),
                org,
                &["payment.create"],
            )?,
            Grant::try_new(
                GrantSource::Role("payment_approver"),
                org,
                &["payment.approve"],
            )?
            .with_revoked(true),
        ];
        assert!(
            sod.check_grants(&revoked_approver, Some(&lattice), now)
                .is_ok()
        );
        Ok(())
    }
}
