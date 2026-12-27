//! Secret-free, serializable authorization audit records and typed UUIDv7 audit event IDs.

use serde::{Deserialize, Serialize};
use svrkit_core::{EpochMs, Id, IdGenerator};

#[cfg(feature = "access")]
use crate::access::{AccessEvidence, AccessRequest, DenyReason, ScopeRef};
#[cfg(feature = "access")]
use crate::execution::{
    ExecutionMode, TaskDenyReason, TaskExecutionEvidence, TaskExecutionRequest,
};
#[cfg(feature = "access")]
use crate::principal::PrincipalSource;

/// Phantom marker tag for strongly typed authorization audit event IDs ([`AuthzAuditEventId`]).
pub struct AuthzAuditEventTag;

/// Strongly typed 16-byte UUIDv7 identifier for persisted authorization audit events.
pub type AuthzAuditEventId = Id<AuthzAuditEventTag>;

/// Outcome recorded on an [`AuthzAuditRecord`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthzOutcome {
    /// Request was authorized.
    Allowed,
    /// Request was denied with a stable machine-readable reason code.
    Denied { reason_code: String },
}

impl AuthzOutcome {
    /// Returns `true` when the outcome is [`AuthzOutcome::Allowed`].
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed)
    }

    /// Returns the denial reason code when [`AuthzOutcome::Denied`], else `None`.
    #[must_use]
    pub fn deny_reason_code(&self) -> Option<&str> {
        match self {
            Self::Allowed => None,
            Self::Denied { reason_code } => Some(reason_code.as_str()),
        }
    }
}

/// Secret-free, owned, serializable authorization decision record suitable for structured logging
/// or audit persistence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthzAuditRecord {
    actor_id: String,
    actor_source: String,
    target_scope_kind: String,
    target_scope_id: Option<String>,
    action: String,
    outcome: AuthzOutcome,
    delegation_id: Option<String>,
    delegator_id: Option<String>,
    execution_id: Option<String>,
    task_name: Option<String>,
    correlation_id: Option<String>,
    oauth_constrained: bool,
    occurred_at: EpochMs,
}

impl AuthzAuditRecord {
    /// Constructs an [`AuthzAuditRecord`] from explicit validated fields (e.g. when decoding from
    /// persistent audit storage).
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "authoritative audit record reconstruction from persisted columns"
    )]
    pub fn from_parts(
        actor_id: String,
        actor_source: String,
        target_scope_kind: String,
        target_scope_id: Option<String>,
        action: String,
        outcome: AuthzOutcome,
        delegation_id: Option<String>,
        delegator_id: Option<String>,
        execution_id: Option<String>,
        task_name: Option<String>,
        correlation_id: Option<String>,
        oauth_constrained: bool,
        occurred_at: EpochMs,
    ) -> Self {
        Self {
            actor_id,
            actor_source,
            target_scope_kind,
            target_scope_id,
            action,
            outcome,
            delegation_id,
            delegator_id,
            execution_id,
            task_name,
            correlation_id,
            oauth_constrained,
            occurred_at,
        }
    }

    /// Constructs an audit record for an authorized access decision.
    #[cfg(feature = "access")]
    #[must_use]
    pub fn from_access_allow(
        evidence: &AccessEvidence<'_>,
        occurred_at: EpochMs,
        correlation_id: Option<&str>,
    ) -> Self {
        let (target_scope_kind, target_scope_id) = scope_parts(evidence.target());
        Self {
            actor_id: evidence.actor().as_str().to_owned(),
            actor_source: evidence.actor_source().as_str().to_owned(),
            target_scope_kind,
            target_scope_id,
            action: evidence.action().to_owned(),
            outcome: AuthzOutcome::Allowed,
            delegation_id: evidence
                .delegation()
                .map(|del| del.delegation_id().to_owned()),
            delegator_id: evidence
                .delegation()
                .map(|del| del.delegator().as_str().to_owned()),
            execution_id: None,
            task_name: None,
            correlation_id: correlation_id.map(str::to_owned),
            oauth_constrained: evidence.is_oauth_constrained(),
            occurred_at,
        }
    }

    /// Constructs an audit record for a denied access decision.
    #[cfg(feature = "access")]
    #[must_use]
    pub fn from_access_deny(
        request: &AccessRequest<'_>,
        reason: DenyReason,
        occurred_at: EpochMs,
        correlation_id: Option<&str>,
    ) -> Self {
        let (target_scope_kind, target_scope_id) = scope_parts(request.target());
        Self {
            actor_id: request.actor().id().as_str().to_owned(),
            actor_source: request.actor().source().as_str().to_owned(),
            target_scope_kind,
            target_scope_id,
            action: request.action().to_owned(),
            outcome: AuthzOutcome::Denied {
                reason_code: reason.reason_code().to_owned(),
            },
            delegation_id: request
                .delegation()
                .map(|del| del.delegation_id().to_owned()),
            delegator_id: request
                .delegation()
                .map(|del| del.delegator().as_str().to_owned()),
            execution_id: None,
            task_name: None,
            correlation_id: correlation_id.map(str::to_owned),
            oauth_constrained: request.actor().source() == PrincipalSource::OAuthToken
                || request.oauth_allowed_actions().is_some(),
            occurred_at,
        }
    }

    /// Constructs an audit record for an authorized task execution decision.
    #[cfg(feature = "access")]
    #[must_use]
    pub fn from_task_allow(
        evidence: &TaskExecutionEvidence<'_>,
        occurred_at: EpochMs,
        correlation_id: Option<&str>,
    ) -> Self {
        let mut record = Self::from_access_allow(evidence.access(), occurred_at, correlation_id);
        record.execution_id = Some(evidence.execution_id().to_owned());
        record.task_name = Some(evidence.task_name().to_owned());
        record
    }

    /// Constructs an audit record for a denied task execution decision.
    #[cfg(feature = "access")]
    #[must_use]
    pub fn from_task_deny(
        request: &TaskExecutionRequest<'_>,
        reason: TaskDenyReason,
        occurred_at: EpochMs,
        correlation_id: Option<&str>,
    ) -> Self {
        let (target_scope_kind, target_scope_id) = scope_parts(request.target());
        let (delegation_id, delegator_id) = match request.lease().mode() {
            ExecutionMode::Direct => (None, None),
            ExecutionMode::ActingOnBehalfOf(del) => (
                Some(del.delegation_id().to_owned()),
                Some(del.delegator().as_str().to_owned()),
            ),
        };
        Self {
            actor_id: request.lease().executor().id().as_str().to_owned(),
            actor_source: request.lease().executor().source().as_str().to_owned(),
            target_scope_kind,
            target_scope_id,
            action: request.action().to_owned(),
            outcome: AuthzOutcome::Denied {
                reason_code: reason.reason_code().to_owned(),
            },
            delegation_id,
            delegator_id,
            execution_id: Some(request.lease().execution_id().to_owned()),
            task_name: Some(request.lease().task_name().to_owned()),
            correlation_id: correlation_id.map(str::to_owned),
            oauth_constrained: request.lease().executor().source() == PrincipalSource::OAuthToken
                || request.oauth_allowed_actions().is_some(),
            occurred_at,
        }
    }

    /// Returns the authenticated actor principal identifier.
    #[must_use]
    pub fn actor_id(&self) -> &str {
        &self.actor_id
    }

    /// Returns the actor authentication source (`snake_case`).
    #[must_use]
    pub fn actor_source(&self) -> &str {
        &self.actor_source
    }

    /// Returns the target scope kind (`"global"` or concrete resource kind).
    #[must_use]
    pub fn target_scope_kind(&self) -> &str {
        &self.target_scope_kind
    }

    /// Returns the optional target resource identifier.
    #[must_use]
    pub fn target_scope_id(&self) -> Option<&str> {
        self.target_scope_id.as_deref()
    }

    /// Returns the evaluated action name.
    #[must_use]
    pub fn action(&self) -> &str {
        &self.action
    }

    /// Returns the authorization outcome.
    #[must_use]
    pub const fn outcome(&self) -> &AuthzOutcome {
        &self.outcome
    }

    /// Returns the optional delegation identifier.
    #[must_use]
    pub fn delegation_id(&self) -> Option<&str> {
        self.delegation_id.as_deref()
    }

    /// Returns the optional delegator principal identifier.
    #[must_use]
    pub fn delegator_id(&self) -> Option<&str> {
        self.delegator_id.as_deref()
    }

    /// Returns the optional task execution identifier.
    #[must_use]
    pub fn execution_id(&self) -> Option<&str> {
        self.execution_id.as_deref()
    }

    /// Returns the optional task name.
    #[must_use]
    pub fn task_name(&self) -> Option<&str> {
        self.task_name.as_deref()
    }

    /// Returns the optional request correlation identifier.
    #[must_use]
    pub fn correlation_id(&self) -> Option<&str> {
        self.correlation_id.as_deref()
    }

    /// Returns whether an OAuth action ceiling constrained this decision.
    #[must_use]
    pub const fn is_oauth_constrained(&self) -> bool {
        self.oauth_constrained
    }

    /// Returns the wall-clock timestamp when the authorization decision occurred.
    #[must_use]
    pub const fn occurred_at(&self) -> EpochMs {
        self.occurred_at
    }
}

/// Persisted or emitted authorization audit event pairing a collision-free UUIDv7
/// [`AuthzAuditEventId`] with an [`AuthzAuditRecord`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthzAuditEvent {
    event_id: AuthzAuditEventId,
    record: AuthzAuditRecord,
}

impl AuthzAuditEvent {
    /// Generates a new [`AuthzAuditEvent`] with an RFC 9562 UUIDv7 identifier from `id_gen`
    /// timestamped at `record.occurred_at()`.
    #[must_use]
    pub fn generate(id_gen: &dyn IdGenerator, record: AuthzAuditRecord) -> Self {
        let event_id = AuthzAuditEventId::from_uuid(id_gen.next_uuid_v7(record.occurred_at()));
        Self { event_id, record }
    }

    /// Reconstructs an [`AuthzAuditEvent`] from an explicit [`AuthzAuditEventId`] and
    /// [`AuthzAuditRecord`].
    #[must_use]
    pub const fn new(event_id: AuthzAuditEventId, record: AuthzAuditRecord) -> Self {
        Self { event_id, record }
    }

    /// Returns the typed UUIDv7 event identifier.
    #[must_use]
    pub const fn event_id(&self) -> AuthzAuditEventId {
        self.event_id
    }

    /// Borrows the inner [`AuthzAuditRecord`].
    #[must_use]
    pub const fn record(&self) -> &AuthzAuditRecord {
        &self.record
    }

    /// Consumes this event and returns its inner [`AuthzAuditRecord`].
    #[must_use]
    pub fn into_record(self) -> AuthzAuditRecord {
        self.record
    }
}

#[cfg(feature = "access")]
fn scope_parts(scope: ScopeRef<'_>) -> (String, Option<String>) {
    match scope {
        ScopeRef::Global => ("global".to_owned(), None),
        ScopeRef::Resource { kind, id } => (kind.to_owned(), Some(id.to_owned())),
    }
}

#[cfg(test)]
mod tests {
    use svrkit_core::DeterministicIdGenerator;

    use super::*;

    #[test]
    fn audit_event_generates_deterministic_uuid_v7_and_roundtrips_json()
    -> Result<(), Box<dyn std::error::Error>> {
        let id_gen = DeterministicIdGenerator::new(77);
        let now = EpochMs::from_millis(1_760_000_000_000);
        let record = AuthzAuditRecord::from_parts(
            "u-1".to_owned(),
            "opaque_session".to_owned(),
            "doc".to_owned(),
            Some("d-1".to_owned()),
            "doc.read".to_owned(),
            AuthzOutcome::Allowed,
            None,
            None,
            None,
            None,
            Some("corr-1".to_owned()),
            false,
            now,
        );
        let event1 = AuthzAuditEvent::generate(&id_gen, record.clone());
        let event2 = AuthzAuditEvent::generate(&id_gen, record);
        assert_eq!(event1.event_id().as_uuid().get_version_num(), 7);
        assert_ne!(event1.event_id(), event2.event_id());
        assert_eq!(event1.record().actor_id(), "u-1");
        assert!(event1.record().outcome().is_allowed());

        let json = serde_json::to_string(&event1)?;
        let decoded: AuthzAuditEvent = serde_json::from_str(&json)?;
        assert_eq!(decoded, event1);
        Ok(())
    }
}
