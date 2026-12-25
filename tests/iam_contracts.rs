//! Contract tests for the optional `svrkit::iam` facade across feature combinations.

#[cfg(feature = "iam-access")]
mod access_contracts {
    use svrkit::core::EpochMs;
    use svrkit::iam::access::{
        AccessRequest, DelegationFact, DenyReason, Grant, GrantRejectCause, GrantSource,
        PrincipalSnapshot, Scope, ValidityWindow, evaluate_access,
    };
    use svrkit::iam::{Principal, PrincipalId, PrincipalKind, PrincipalSource};

    pub(crate) fn user_principal(id: &str, source: PrincipalSource) -> Principal {
        Principal::new(
            PrincipalId::parse(id).expect("valid principal id"),
            PrincipalKind::User,
            source,
        )
    }

    pub(crate) fn active_snapshot<'a>(
        principal: &'a PrincipalId,
        grants: &'a [Grant<'a>],
    ) -> PrincipalSnapshot<'a> {
        PrincipalSnapshot {
            principal,
            active: true,
            revoked: false,
            grants,
        }
    }

    pub(crate) fn active_grant<'a>(
        source: GrantSource<'a>,
        scope: Scope<'a>,
        actions: &'a [&'a str],
    ) -> Grant<'a> {
        Grant {
            source,
            scope,
            actions,
            revoked: false,
            validity: ValidityWindow::always(),
        }
    }

    #[test]
    fn scoped_role_global_isolation_oauth_and_delegation_workflow() {
        let now = EpochMs(500);
        let project = Scope::resource("project", "alpha");
        let lead = user_principal("u-lead", PrincipalSource::OpaqueSession);
        let session_editor = user_principal("u-editor", PrincipalSource::OpaqueSession);
        let oauth_editor = user_principal("u-editor", PrincipalSource::OAuthToken);

        let lead_grants = [active_grant(
            GrantSource::Role("maintainer"),
            project,
            &["read", "deploy", "rotate_key"],
        )];
        let editor_grants = [active_grant(
            GrantSource::Role("editor"),
            project,
            &["read", "deploy"],
        )];
        let global_grants = [active_grant(
            GrantSource::Role("admin"),
            Scope::Global,
            &["deploy"],
        )];
        let delegation = DelegationFact {
            delegation_id: "del-scoped-role",
            delegator: &lead.id,
            delegatee: &session_editor.id,
            revoked: false,
            not_before: Some(EpochMs(100)),
            expires_at: EpochMs(1_000),
            scope: project,
            allowed_actions: &["deploy", "rotate_key"],
            delegator_snapshot: active_snapshot(&lead.id, &lead_grants),
        };

        // Scoped role without OAuth + delegation succeeds; global role does not match resource.
        let base = AccessRequest {
            actor: &session_editor,
            actor_snapshot: active_snapshot(&session_editor.id, &editor_grants),
            target: project,
            action: "deploy",
            oauth_allowed_actions: None,
            delegation: Some(delegation),
        };
        let evidence = evaluate_access(&base, now).expect("scoped role without oauth");
        assert!(!evidence.oauth_constrained);
        assert_eq!(evidence.actor_grant.source, GrantSource::Role("editor"));
        assert_eq!(evidence.delegation.expect("del").delegator, &lead.id);

        let mut global_req = base;
        global_req.actor_snapshot.grants = &global_grants;
        global_req.delegation = None;
        assert_eq!(
            evaluate_access(&global_req, now),
            Err(DenyReason::ActorGrant(GrantRejectCause::NotGranted))
        );

        // Restricted OAuth + delegation succeeds inside intersection and blocks outside/amplified.
        let mut oauth_req = base;
        oauth_req.actor = &oauth_editor;
        assert_eq!(
            evaluate_access(&oauth_req, now),
            Err(DenyReason::OAuthScopeDenied)
        );

        oauth_req.oauth_allowed_actions = Some(&["deploy"]);
        assert!(
            evaluate_access(&oauth_req, now)
                .expect("restricted oauth")
                .oauth_constrained
        );

        oauth_req.oauth_allowed_actions = Some(&["read"]);
        assert_eq!(
            evaluate_access(&oauth_req, now),
            Err(DenyReason::OAuthScopeDenied)
        );

        oauth_req.action = "rotate_key";
        oauth_req.oauth_allowed_actions = Some(&["rotate_key"]);
        assert_eq!(
            evaluate_access(&oauth_req, now),
            Err(DenyReason::ActorGrant(GrantRejectCause::NotGranted))
        );
    }
}

#[cfg(feature = "iam-identity")]
mod identity_contracts {
    use svrkit::core::EpochMs;
    use svrkit::iam::identity::{
        AccessSessionRecord, IdentityBinding, IdentityFact, IdentityRejectReason, evaluate_identity,
    };
    use svrkit::iam::{PrincipalKind, PrincipalSource};

    pub(crate) fn active_session_record(
        subject_id: &str,
        issued_at_ms: i64,
        access_expires_at_ms: i64,
    ) -> AccessSessionRecord {
        AccessSessionRecord {
            session_id: "sess-1".to_owned(),
            subject_id: subject_id.to_owned(),
            subject_active: true,
            revoked: false,
            issued_at_ms,
            min_issued_at_ms: Some(issued_at_ms - 10),
            access_expires_at_ms,
            absolute_expires_at_ms: Some(access_expires_at_ms - 20),
        }
    }

    #[test]
    fn identity_binding_and_session_evaluation_contract() {
        let expected = IdentityBinding::new("https://idp.example", "core-api", "prod");
        let record = active_session_record("u-member-1", 100, 200);
        let fact = IdentityFact {
            session: Some(&record),
            binding: expected,
            principal_kind: PrincipalKind::User,
            source: PrincipalSource::OpaqueSession,
            revocation_watermark: Some(EpochMs(100)),
        };

        let verified = evaluate_identity(&fact, expected, EpochMs(150)).expect("valid identity");
        assert_eq!(verified.principal().id.as_str(), "u-member-1");
        assert_eq!(verified.effective_expires_at(), EpochMs(180));
        assert_eq!(
            IdentityBinding::new("https://other.example", "core-api", "prod")
                .verify_against(expected),
            Err(IdentityRejectReason::IssuerMismatch)
        );
    }
}

#[cfg(all(feature = "iam-access", feature = "iam-identity"))]
mod combined_iam_contracts {
    use svrkit::core::EpochMs;
    use svrkit::iam::access::{
        AccessRequest, DelegationFact, DenyReason, Grant, GrantRejectCause, GrantSource, Scope,
        ValidityWindow, evaluate_access,
    };
    use svrkit::iam::identity::{
        IdentityBinding, IdentityFact, IdentityRejectReason, SessionRejectReason, evaluate_identity,
    };
    use svrkit::iam::{PrincipalKind, PrincipalSource};

    use super::access_contracts::{active_grant, active_snapshot, user_principal};
    use super::identity_contracts::active_session_record;

    #[test]
    fn post_login_oauth_delegation_scope_and_immediate_revocation() {
        let expected = IdentityBinding::new("https://idp.example", "core-api", "prod");
        let now = EpochMs(20);
        let workspace = Scope::resource("workspace", "ws-42");
        let lead = user_principal("u-lead", PrincipalSource::OpaqueSession);
        let session_record = active_session_record("u-operator-7", 10, 80);

        let mut identity_fact = IdentityFact {
            session: Some(&session_record),
            binding: expected,
            principal_kind: PrincipalKind::User,
            source: PrincipalSource::OAuthToken,
            revocation_watermark: Some(EpochMs(10)),
        };
        let verified =
            evaluate_identity(&identity_fact, expected, now).expect("verified oauth login");

        let lead_grants = [active_grant(
            GrantSource::Relation("owner"),
            workspace,
            &["deploy"],
        )];
        let actor_grants = [Grant {
            validity: ValidityWindow::between(EpochMs(10), EpochMs(50)),
            ..active_grant(GrantSource::Role("operator"), workspace, &["deploy"])
        }];
        let revoked_grants = [Grant {
            revoked: true,
            ..actor_grants[0]
        }];
        let base = AccessRequest {
            actor: verified.principal(),
            actor_snapshot: active_snapshot(&verified.principal().id, &actor_grants),
            target: workspace,
            action: "deploy",
            oauth_allowed_actions: Some(&["deploy"]),
            delegation: Some(DelegationFact {
                delegation_id: "del-oauth-1",
                delegator: &lead.id,
                delegatee: &verified.principal().id,
                revoked: false,
                not_before: Some(EpochMs(15)),
                expires_at: EpochMs(40),
                scope: workspace,
                allowed_actions: &["deploy"],
                delegator_snapshot: active_snapshot(&lead.id, &lead_grants),
            }),
        };

        assert!(
            evaluate_access(&base, now)
                .expect("oauth + delegation")
                .oauth_constrained
        );

        // Scope boundary and delegation validity window.
        let mut req = base;
        req.target = Scope::resource("workspace", "ws-99");
        assert_eq!(
            evaluate_access(&req, now),
            Err(DenyReason::DelegationScopeExceeded)
        );
        assert_eq!(
            evaluate_access(&base, EpochMs(14)),
            Err(DenyReason::DelegationNotYetValid)
        );
        assert_eq!(
            evaluate_access(&base, EpochMs(40)),
            Err(DenyReason::DelegationExpired)
        );

        // Immediate revocation across identity watermark, delegation, and grant layers.
        identity_fact.revocation_watermark = Some(EpochMs(11));
        assert_eq!(
            evaluate_identity(&identity_fact, expected, now),
            Err(IdentityRejectReason::Session(SessionRejectReason::Revoked))
        );

        let mut req = base;
        req.delegation.as_mut().expect("del").revoked = true;
        assert_eq!(
            evaluate_access(&req, now),
            Err(DenyReason::DelegationRevoked)
        );

        let mut req = base;
        req.actor_snapshot.grants = &revoked_grants;
        assert_eq!(
            evaluate_access(&req, now),
            Err(DenyReason::ActorGrant(GrantRejectCause::Revoked))
        );
    }
}

#[cfg(feature = "iam-password")]
mod password_contracts {
    use svrkit::iam::password::{
        Params, PasswordError, SecretString, VerifyBounds, hash_password, salt_from_bytes,
        verify_password,
    };

    #[test]
    fn argon2id_explicit_salt_bounds_and_redacted_debug() {
        let params = Params::new(64, 1, 1, Some(32)).expect("valid test params");
        let test_bounds = VerifyBounds {
            min_memory_kib: 64,
            min_iterations: 1,
            ..VerifyBounds::default()
        };
        let salt = salt_from_bytes(&[0xA5u8; 16]).expect("valid 16-byte salt");
        let secret = SecretString::from("s3cr3t-p@ssphrase");
        let phc = hash_password(&secret, &salt, &params).expect("argon2id hash");

        assert!(verify_password(&secret, &phc, &test_bounds).expect("matching password"));
        assert!(
            !verify_password(&SecretString::from("wrong"), &phc, &test_bounds)
                .expect("mismatched password")
        );
        assert_eq!(
            verify_password(&secret, &phc, &VerifyBounds::default()),
            Err(PasswordError::ParamsOutOfBounds)
        );
        assert!(!format!("{secret:?}").contains("s3cr3t"));
        assert!(!format!("{phc:?}").contains("$argon2id$"));
    }
}
