//! Secret-free, serializable authorization audit records for direct access and task execution.

use serde::{Deserialize, Serialize};
use svrkit_core::EpochMs;

use crate::access::{AccessEvidence, AccessRequest, DenyReason, Scope};
use crate::execution::{
    ExecutionMode, TaskDenyReason, TaskExecutionEvidence, TaskExecutionRequest,
};
use crate::principal::PrincipalSource;

/// Outcome recorded on an [`AuthzAuditRecord`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthzOutcome {
    /// Request was authorized.
    Allowed,
    /// Request was denied with a stable machine-readable reason code.
    Denied { reason_code: String },
}

/// Secret-free, owned, serializable authorization decision record suitable for structured logging
/// or audit persistence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthzAuditRecord {
    pub actor_id: String,
    pub actor_source: String,
    pub target_scope_kind: String,
    pub target_scope_id: Option<String>,
    pub action: String,
    pub outcome: AuthzOutcome,
    pub delegation_id: Option<String>,
    pub delegator_id: Option<String>,
    pub execution_id: Option<String>,
    pub task_name: Option<String>,
    pub correlation_id: Option<String>,
    pub oauth_constrained: bool,
    pub occurred_at: EpochMs,
}

impl AuthzAuditRecord {
    /// Constructs an audit record for an authorized [`crate::access::evaluate_access`] decision.
    #[must_use]
    pub fn from_access_allow(
        evidence: &AccessEvidence<'_>,
        occurred_at: EpochMs,
        correlation_id: Option<&str>,
    ) -> Self {
        let (target_scope_kind, target_scope_id) = scope_parts(evidence.target);
        Self {
            actor_id: evidence.actor.as_str().to_owned(),
            actor_source: evidence.actor_source.as_str().to_owned(),
            target_scope_kind,
            target_scope_id,
            action: evidence.action.to_owned(),
            outcome: AuthzOutcome::Allowed,
            delegation_id: evidence.delegation.map(|del| del.delegation_id.to_owned()),
            delegator_id: evidence
                .delegation
                .map(|del| del.delegator.as_str().to_owned()),
            execution_id: None,
            task_name: None,
            correlation_id: correlation_id.map(str::to_owned),
            oauth_constrained: evidence.oauth_constrained,
            occurred_at,
        }
    }

    /// Constructs an audit record for a denied [`crate::access::evaluate_access`] decision.
    #[must_use]
    pub fn from_access_deny(
        request: &AccessRequest<'_>,
        reason: DenyReason,
        occurred_at: EpochMs,
        correlation_id: Option<&str>,
    ) -> Self {
        let (target_scope_kind, target_scope_id) = scope_parts(request.target);
        Self {
            actor_id: request.actor.id.as_str().to_owned(),
            actor_source: request.actor.source.as_str().to_owned(),
            target_scope_kind,
            target_scope_id,
            action: request.action.to_owned(),
            outcome: AuthzOutcome::Denied {
                reason_code: reason.reason_code().to_owned(),
            },
            delegation_id: request.delegation.map(|del| del.delegation_id.to_owned()),
            delegator_id: request
                .delegation
                .map(|del| del.delegator.as_str().to_owned()),
            execution_id: None,
            task_name: None,
            correlation_id: correlation_id.map(str::to_owned),
            oauth_constrained: request.actor.source == PrincipalSource::OAuthToken
                || request.oauth_allowed_actions.is_some(),
            occurred_at,
        }
    }

    /// Constructs an audit record for an authorized
    /// [`crate::execution::evaluate_task_execution`] decision.
    #[must_use]
    pub fn from_task_allow(
        evidence: &TaskExecutionEvidence<'_>,
        occurred_at: EpochMs,
        correlation_id: Option<&str>,
    ) -> Self {
        let mut record = Self::from_access_allow(&evidence.access, occurred_at, correlation_id);
        record.execution_id = Some(evidence.execution_id.to_owned());
        record.task_name = Some(evidence.task_name.to_owned());
        record
    }

    /// Constructs an audit record for a denied
    /// [`crate::execution::evaluate_task_execution`] decision.
    #[must_use]
    pub fn from_task_deny(
        request: &TaskExecutionRequest<'_>,
        reason: TaskDenyReason,
        occurred_at: EpochMs,
        correlation_id: Option<&str>,
    ) -> Self {
        let (target_scope_kind, target_scope_id) = scope_parts(request.target);
        let (delegation_id, delegator_id) = match request.lease.mode {
            ExecutionMode::Direct => (None, None),
            ExecutionMode::ActingOnBehalfOf(del) => (
                Some(del.delegation_id.to_owned()),
                Some(del.delegator.as_str().to_owned()),
            ),
        };
        Self {
            actor_id: request.lease.executor.id.as_str().to_owned(),
            actor_source: request.lease.executor.source.as_str().to_owned(),
            target_scope_kind,
            target_scope_id,
            action: request.action.to_owned(),
            outcome: AuthzOutcome::Denied {
                reason_code: reason.reason_code().to_owned(),
            },
            delegation_id,
            delegator_id,
            execution_id: Some(request.lease.execution_id.to_owned()),
            task_name: Some(request.lease.task_name.to_owned()),
            correlation_id: correlation_id.map(str::to_owned),
            oauth_constrained: request.lease.executor.source == PrincipalSource::OAuthToken
                || request.oauth_allowed_actions.is_some(),
            occurred_at,
        }
    }
}

fn scope_parts(scope: Scope<'_>) -> (String, Option<String>) {
    match scope {
        Scope::Global => ("global".to_owned(), None),
        Scope::Resource { kind, id } => (kind.to_owned(), Some(id.to_owned())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::{
        DelegationFact, Grant, GrantSource, PrincipalSnapshot, ValidityWindow, evaluate_access,
    };
    use crate::execution::{ExecutionLease, evaluate_task_execution};
    use crate::principal::{Principal, PrincipalId, PrincipalKind};

    fn principal(id: &str, kind: PrincipalKind, source: PrincipalSource) -> Principal {
        Principal::new(PrincipalId::parse(id).expect("valid id"), kind, source)
    }

    #[test]
    fn access_allow_and_deny_audit_records_and_serde_roundtrip() {
        let now = EpochMs::from_millis(12_345);
        let actor = principal("u-1", PrincipalKind::User, PrincipalSource::OpaqueSession);
        let global_grants = [Grant {
            source: GrantSource::Role("admin"),
            scope: Scope::Global,
            actions: &["tenant.read"],
            revoked: false,
            validity: ValidityWindow::always(),
        }];
        let req = AccessRequest {
            actor: &actor,
            actor_snapshot: PrincipalSnapshot {
                principal: &actor.id,
                active: true,
                revoked: false,
                grants: &global_grants,
            },
            target: Scope::Global,
            action: "tenant.read",
            oauth_allowed_actions: None,
            delegation: None,
        };

        let evidence = evaluate_access(&req, now).expect("allowed");
        let allow_record = AuthzAuditRecord::from_access_allow(&evidence, now, Some("req-abc"));
        assert_eq!(allow_record.actor_id, "u-1");
        assert_eq!(allow_record.actor_source, "opaque_session");
        assert_eq!(allow_record.target_scope_kind, "global");
        assert_eq!(allow_record.target_scope_id, None);
        assert_eq!(allow_record.action, "tenant.read");
        assert_eq!(allow_record.outcome, AuthzOutcome::Allowed);
        assert_eq!(allow_record.delegation_id, None);
        assert_eq!(allow_record.delegator_id, None);
        assert_eq!(allow_record.execution_id, None);
        assert_eq!(allow_record.task_name, None);
        assert_eq!(allow_record.correlation_id.as_deref(), Some("req-abc"));
        assert!(!allow_record.oauth_constrained);
        assert_eq!(allow_record.occurred_at, now);

        let json = serde_json::to_string(&allow_record).expect("serialize allow");
        let decoded: AuthzAuditRecord = serde_json::from_str(&json).expect("deserialize allow");
        assert_eq!(decoded, allow_record);

        // OAuth deny with `None` ceiling records `oauth_constrained = true` and `OAUTH_SCOPE_DENIED`.
        let oauth_actor = principal("u-oauth", PrincipalKind::User, PrincipalSource::OAuthToken);
        let deny_req = AccessRequest {
            actor: &oauth_actor,
            actor_snapshot: PrincipalSnapshot {
                principal: &oauth_actor.id,
                active: true,
                revoked: false,
                grants: &global_grants,
            },
            target: Scope::Global,
            action: "tenant.read",
            oauth_allowed_actions: None,
            delegation: None,
        };
        let reason = evaluate_access(&deny_req, now).expect_err("denied");
        let deny_record = AuthzAuditRecord::from_access_deny(&deny_req, reason, now, None);
        assert_eq!(
            deny_record.outcome,
            AuthzOutcome::Denied {
                reason_code: "OAUTH_SCOPE_DENIED".to_owned()
            }
        );
        assert_eq!(deny_record.actor_source, "oauth_token");
        assert!(deny_record.oauth_constrained);
        assert_eq!(deny_record.correlation_id, None);

        let json = serde_json::to_string(&deny_record).expect("serialize deny");
        let decoded: AuthzAuditRecord = serde_json::from_str(&json).expect("deserialize deny");
        assert_eq!(decoded, deny_record);
    }

    #[test]
    fn task_allow_and_deny_audit_records_capture_execution_and_delegation() {
        let now = EpochMs::from_millis(5_000);
        let scope = Scope::resource("doc", "doc-7");
        let owner = principal("u-owner", PrincipalKind::User, PrincipalSource::SignedToken);
        let svc = principal(
            "svc-sync",
            PrincipalKind::Service,
            PrincipalSource::ServiceAssertion,
        );
        let owner_grants = [Grant {
            source: GrantSource::Relation("owner"),
            scope,
            actions: &["doc.sync"],
            revoked: false,
            validity: ValidityWindow::always(),
        }];
        let svc_grants = [Grant {
            source: GrantSource::Role("syncer"),
            scope,
            actions: &["doc.sync"],
            revoked: false,
            validity: ValidityWindow::always(),
        }];
        let delegation = DelegationFact {
            delegation_id: "del-77",
            delegator: &owner.id,
            delegatee: &svc.id,
            revoked: false,
            not_before: None,
            expires_at: EpochMs::from_millis(10_000),
            scope,
            allowed_actions: &["doc.sync"],
            delegator_snapshot: PrincipalSnapshot {
                principal: &owner.id,
                active: true,
                revoked: false,
                grants: &owner_grants,
            },
        };
        let mut req = TaskExecutionRequest {
            lease: ExecutionLease {
                execution_id: "exec-77",
                task_name: "sync-doc",
                executor: &svc,
                issued_at: EpochMs::from_millis(1_000),
                not_before: None,
                expires_at: EpochMs::from_millis(9_000),
                max_lease_duration_ms: Some(10_000),
                revoked: false,
                allowed_scope: scope,
                allowed_actions: &["doc.sync"],
                mode: ExecutionMode::ActingOnBehalfOf(delegation),
            },
            executor_snapshot: PrincipalSnapshot {
                principal: &svc.id,
                active: true,
                revoked: false,
                grants: &svc_grants,
            },
            target: scope,
            action: "doc.sync",
            oauth_allowed_actions: Some(&["doc.sync"]),
        };

        let evidence = evaluate_task_execution(&req, now).expect("task allowed");
        let allow_record = AuthzAuditRecord::from_task_allow(&evidence, now, Some("corr-1"));
        assert_eq!(allow_record.actor_id, "svc-sync");
        assert_eq!(allow_record.actor_source, "service_assertion");
        assert_eq!(allow_record.target_scope_kind, "doc");
        assert_eq!(allow_record.target_scope_id.as_deref(), Some("doc-7"));
        assert_eq!(allow_record.delegation_id.as_deref(), Some("del-77"));
        assert_eq!(allow_record.delegator_id.as_deref(), Some("u-owner"));
        assert_eq!(allow_record.execution_id.as_deref(), Some("exec-77"));
        assert_eq!(allow_record.task_name.as_deref(), Some("sync-doc"));
        assert_eq!(allow_record.correlation_id.as_deref(), Some("corr-1"));
        assert!(allow_record.oauth_constrained);
        assert_eq!(allow_record.outcome, AuthzOutcome::Allowed);

        req.lease.revoked = true;
        let reason = evaluate_task_execution(&req, now).expect_err("task revoked");
        let deny_record = AuthzAuditRecord::from_task_deny(&req, reason, now, Some("corr-2"));
        assert_eq!(
            deny_record.outcome,
            AuthzOutcome::Denied {
                reason_code: "TASK_LEASE_REVOKED".to_owned()
            }
        );
        assert_eq!(deny_record.execution_id.as_deref(), Some("exec-77"));
        assert_eq!(deny_record.task_name.as_deref(), Some("sync-doc"));
        assert_eq!(deny_record.delegation_id.as_deref(), Some("del-77"));
        assert_eq!(deny_record.delegator_id.as_deref(), Some("u-owner"));
        assert_eq!(deny_record.correlation_id.as_deref(), Some("corr-2"));

        let json = serde_json::to_string(&deny_record).expect("serialize task deny");
        let decoded: AuthzAuditRecord = serde_json::from_str(&json).expect("deserialize task deny");
        assert_eq!(decoded, deny_record);
    }
}
