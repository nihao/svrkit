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
        PrincipalSnapshot::new(principal, grants)
    }

    pub(crate) fn active_grant<'a>(
        source: GrantSource<'a>,
        scope: Scope<'a>,
        actions: &'a [&'a str],
    ) -> Grant<'a> {
        Grant::try_new(source, scope, actions)
            .expect("valid grant")
            .with_validity(ValidityWindow::always())
    }

    #[test]
    fn scoped_role_global_isolation_oauth_and_delegation_workflow() {
        let now = EpochMs::from_millis(500);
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
        let delegation = DelegationFact::new(
            "del-scoped-role",
            &lead.id,
            &session_editor.id,
            EpochMs::from_millis(1_000),
            project,
            &["deploy", "rotate_key"],
            active_snapshot(&lead.id, &lead_grants),
        )
        .with_not_before(Some(EpochMs::from_millis(100)));

        // Scoped role without OAuth + delegation succeeds; global role does not match resource.
        let base = AccessRequest::new(
            &session_editor,
            active_snapshot(&session_editor.id, &editor_grants),
            project,
            "deploy",
        )
        .with_delegation(Some(delegation));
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
        AccessSessionRecord::try_new(
            "sess-1",
            subject_id,
            EpochMs::from_millis(issued_at_ms),
            EpochMs::from_millis(access_expires_at_ms),
        )
        .expect("valid session")
        .with_min_issued_at(Some(EpochMs::from_millis(issued_at_ms - 10)))
        .with_absolute_expires_at(Some(EpochMs::from_millis(access_expires_at_ms - 20)))
        .expect("valid abs")
    }

    #[test]
    fn identity_binding_and_session_evaluation_contract() {
        let expected = IdentityBinding::new("https://idp.example", "core-api", "prod");
        let record = active_session_record("u-member-1", 100, 200);
        let fact = IdentityFact::new(
            Some(&record),
            expected,
            PrincipalKind::User,
            PrincipalSource::OpaqueSession,
        )
        .with_revocation_watermark(Some(EpochMs::from_millis(100)));

        let verified =
            evaluate_identity(&fact, expected, EpochMs::from_millis(150)).expect("valid identity");
        assert_eq!(verified.principal().id.as_str(), "u-member-1");
        assert_eq!(verified.effective_expires_at(), EpochMs::from_millis(180));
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
        AccessRequest, DelegationFact, DenyReason, GrantRejectCause, GrantSource, Scope,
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
        let now = EpochMs::from_millis(20);
        let workspace = Scope::resource("workspace", "ws-42");
        let lead = user_principal("u-lead", PrincipalSource::OpaqueSession);
        let session_record = active_session_record("u-operator-7", 10, 80);

        let mut identity_fact = IdentityFact::new(
            Some(&session_record),
            expected,
            PrincipalKind::User,
            PrincipalSource::OAuthToken,
        )
        .with_revocation_watermark(Some(EpochMs::from_millis(10)));
        let verified =
            evaluate_identity(&identity_fact, expected, now).expect("verified oauth login");

        let lead_grants = [active_grant(
            GrantSource::Relation("owner"),
            workspace,
            &["deploy"],
        )];
        let actor_grants = [
            active_grant(GrantSource::Role("operator"), workspace, &["deploy"]).with_validity(
                ValidityWindow::between(EpochMs::from_millis(10), EpochMs::from_millis(50)),
            ),
        ];
        let revoked_grants = [actor_grants[0].with_revoked(true)];
        let base = AccessRequest::new(
            verified.principal(),
            active_snapshot(&verified.principal().id, &actor_grants),
            workspace,
            "deploy",
        )
        .with_oauth_allowed_actions(Some(&["deploy"]))
        .with_delegation(Some(
            DelegationFact::new(
                "del-oauth-1",
                &lead.id,
                &verified.principal().id,
                EpochMs::from_millis(40),
                workspace,
                &["deploy"],
                active_snapshot(&lead.id, &lead_grants),
            )
            .with_not_before(Some(EpochMs::from_millis(15))),
        ));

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
            evaluate_access(&base, EpochMs::from_millis(14)),
            Err(DenyReason::DelegationNotYetValid)
        );
        assert_eq!(
            evaluate_access(&base, EpochMs::from_millis(40)),
            Err(DenyReason::DelegationExpired)
        );

        // Immediate revocation across identity watermark, delegation, and grant layers.
        identity_fact.revocation_watermark = Some(EpochMs::from_millis(11));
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

#[cfg(all(feature = "iam-access", feature = "iam-identity"))]
mod account_and_execution_contracts {
    use svrkit::core::EpochMs;
    use svrkit::iam::access::{DelegationFact, GrantSource, PrincipalSnapshot, Scope};
    use svrkit::iam::account::{AccountError, AccountRecord, AccountStatus, ExternalIdentityLink};
    use svrkit::iam::audit::{AuthzAuditRecord, AuthzOutcome};
    use svrkit::iam::execution::{
        ExecutionLease, ExecutionMode, TaskDenyReason, TaskExecutionRequest,
        evaluate_task_execution,
    };
    use svrkit::iam::{Principal, PrincipalId, PrincipalKind, PrincipalSource};

    use super::access_contracts::{active_grant, active_snapshot, user_principal};

    #[test]
    fn account_lifecycle_task_lease_and_audit_record_contract() {
        let user_id = PrincipalId::parse("acct-100").expect("valid id");
        let created = AccountRecord::create(
            user_id.clone(),
            PrincipalKind::User,
            EpochMs::from_millis(1_000),
        );
        assert_eq!(created.account.version, 1);
        assert_eq!(created.account.auth_version, 1);
        assert!(!created.invalidate_sessions);

        // External link validation + CAS status transition.
        let link = ExternalIdentityLink::new("oidc", "core-app", "sub-999").expect("valid link");
        assert_eq!(link.provider(), "oidc");
        assert_eq!(
            created
                .account
                .set_status(99, AccountStatus::Disabled, EpochMs::from_millis(2_000)),
            Err(AccountError::VersionConflict {
                expected: 99,
                actual: 1
            })
        );
        let disabled = created
            .account
            .set_status(1, AccountStatus::Disabled, EpochMs::from_millis(2_000))
            .expect("disable account");
        assert!(disabled.invalidate_sessions);
        assert_eq!(disabled.account.auth_version, 2);
        assert_eq!(
            disabled.account.revocation_watermark,
            Some(EpochMs::from_millis(2_000))
        );

        // Task execution lease acting on behalf of an owner, with audit record output.
        let owner = user_principal("u-owner", PrincipalSource::OpaqueSession);
        let worker = Principal::new(
            PrincipalId::parse("svc-worker").expect("valid worker id"),
            PrincipalKind::Service,
            PrincipalSource::ServiceAssertion,
        );
        let scope = Scope::resource("job_space", "js-1");
        let owner_grants = [active_grant(
            GrantSource::Relation("owner"),
            scope,
            &["job.run", "job.delete"],
        )];
        let worker_grants = [active_grant(
            GrantSource::Role("runner"),
            scope,
            &["job.run"],
        )];
        let req = TaskExecutionRequest {
            lease: ExecutionLease {
                execution_id: "exec-001",
                task_name: "routine:reconcile",
                executor: &worker,
                issued_at: EpochMs::from_millis(1_000),
                not_before: Some(EpochMs::from_millis(1_000)),
                expires_at: EpochMs::from_millis(121_000),
                max_lease_duration_ms: Some(120_000),
                revoked: false,
                allowed_scope: scope,
                allowed_actions: &["job.run"],
                mode: ExecutionMode::ActingOnBehalfOf(
                    DelegationFact::new(
                        "del-task-1",
                        &owner.id,
                        &worker.id,
                        EpochMs::from_millis(121_000),
                        scope,
                        &["job.run"],
                        PrincipalSnapshot::new(&owner.id, &owner_grants),
                    )
                    .with_not_before(Some(EpochMs::from_millis(1_000))),
                ),
            },
            executor_snapshot: active_snapshot(&worker.id, &worker_grants),
            target: scope,
            action: "job.run",
            oauth_allowed_actions: None,
        };

        let evidence =
            evaluate_task_execution(&req, EpochMs::from_millis(5_000)).expect("task lease allowed");
        let allow_audit = AuthzAuditRecord::from_task_allow(
            &evidence,
            EpochMs::from_millis(5_000),
            Some("corr-1"),
        );
        assert_eq!(allow_audit.outcome, AuthzOutcome::Allowed);
        assert_eq!(allow_audit.execution_id.as_deref(), Some("exec-001"));
        assert_eq!(allow_audit.delegator_id.as_deref(), Some("u-owner"));

        let deny = evaluate_task_execution(&req, EpochMs::from_millis(121_000))
            .expect_err("lease expired at boundary");
        assert_eq!(deny, TaskDenyReason::LeaseExpired);
        let deny_audit = AuthzAuditRecord::from_task_deny(
            &req,
            deny,
            EpochMs::from_millis(121_000),
            Some("corr-2"),
        );
        assert_eq!(
            deny_audit.outcome,
            AuthzOutcome::Denied {
                reason_code: TaskDenyReason::LeaseExpired.reason_code().to_owned()
            }
        );
    }
}

#[cfg(all(feature = "iam-access", feature = "iam-identity", feature = "axum"))]
mod iam_axum_contracts {
    use std::sync::Arc;

    use axum::Router;
    use axum::body::Body;
    use axum::http::{HeaderMap, Request, StatusCode, header};
    use axum::routing::get;
    use svrkit::core::EpochMs;
    use svrkit::iam::access::DenyReason;
    use svrkit::iam::axum::{
        AuthLookupOutcome, AuthenticatedIdentity, AuthenticatedPrincipal, IamErrorPolicy,
        IdentityAuthConfig, IdentityAuthenticator, OwnedIdentityBinding, OwnedIdentityFact,
        deny_reason_to_error, with_identity_auth,
    };
    use svrkit::iam::{PrincipalKind, PrincipalSource};
    use svrkit::runtime::EpochClock;
    use tower::ServiceExt as _;

    use super::identity_contracts::active_session_record;

    struct StaticAuth;

    impl IdentityAuthenticator for StaticAuth {
        async fn authenticate(&self, headers: &HeaderMap) -> AuthLookupOutcome {
            match headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
            {
                Some("Bearer good") => AuthLookupOutcome::Verified(OwnedIdentityFact {
                    session: Some(active_session_record("u-axum-1", 100, 1_000)),
                    binding: OwnedIdentityBinding::new("https://idp.example", "core-api", "prod"),
                    principal_kind: PrincipalKind::User,
                    source: PrincipalSource::OpaqueSession,
                    revocation_watermark: Some(EpochMs::from_millis(100)),
                }),
                Some("Bearer down") => AuthLookupOutcome::ServiceUnavailable,
                _ => AuthLookupOutcome::Unauthenticated,
            }
        }
    }

    #[tokio::test]
    async fn axum_identity_auth_and_error_projection_contract() {
        let binding = OwnedIdentityBinding::new("https://idp.example", "core-api", "prod");
        let clock = EpochClock::fixed_millis(250);
        let config = IdentityAuthConfig::new(binding).with_clock(clock);

        let app = with_identity_auth(
            Router::new().route(
                "/me",
                get(
                    |AuthenticatedIdentity(id): AuthenticatedIdentity,
                     AuthenticatedPrincipal(p): AuthenticatedPrincipal| async move {
                        format!("{}:{}", id.session_id(), p.id.as_str())
                    },
                ),
            ),
            Arc::new(StaticAuth),
            config,
        );

        let ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/me")
                    .header(header::AUTHORIZATION, "Bearer good")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(ok.status(), StatusCode::OK);

        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/me")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            unauth
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );

        let unavailable = app
            .oneshot(
                Request::builder()
                    .uri("/me")
                    .header(header::AUTHORIZATION, "Bearer down")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);

        // Concealed policy collapses detailed 403 reason codes.
        let concealed = deny_reason_to_error(
            DenyReason::DelegationScopeExceeded,
            IamErrorPolicy::concealed(),
        );
        assert_eq!(concealed.code(), "FORBIDDEN");
        let detailed = deny_reason_to_error(
            DenyReason::DelegationScopeExceeded,
            IamErrorPolicy::detailed(),
        );
        assert_eq!(detailed.code(), "DELEGATION_SCOPE_EXCEEDED");
    }
}

#[cfg(all(feature = "iam-identity", feature = "sqlite"))]
mod iam_sqlite_contracts {
    use svrkit::core::EpochMs;
    use svrkit::db::Db;
    use svrkit::iam::account::{AccountStatus, ExternalIdentityLink};
    use svrkit::iam::identity::{IdentityBinding, RefreshRotationPolicy};
    use svrkit::iam::sql::{NewSqlSession, SqlIamStore, SqlRefreshOutcome};
    use svrkit::iam::{PrincipalId, PrincipalKind, PrincipalSource};

    #[tokio::test]
    async fn sqlite_iam_account_session_and_rfc9700_rotation_contract() {
        let db = Db::open_in_memory().await.expect("in-memory db");
        let store = SqlIamStore::new();
        db.migrate(&[store.identity_migration(1)])
            .await
            .expect("migrate iam");

        let uid = PrincipalId::parse("u-sqlite-1").expect("valid id");
        let link = ExternalIdentityLink::new("wechat", "mini-app", "wx-sub-1").expect("valid link");
        let binding = IdentityBinding::new("https://idp.example", "core-api", "prod");

        {
            let mut tx = db.begin().await.expect("begin tx 1");
            let created = store
                .create_account(
                    &mut tx,
                    uid.clone(),
                    PrincipalKind::User,
                    EpochMs::from_millis(1_000),
                )
                .await
                .expect("create account");
            store
                .bind_external_identity(&mut tx, &link, &uid, EpochMs::from_millis(1_000))
                .await
                .expect("bind external");
            store
                .insert_session(
                    &mut tx,
                    &NewSqlSession {
                        session_id: "sess-sq-1",
                        principal_id: &uid,
                        binding,
                        auth_version: created.account.auth_version,
                        access_token_hash: "acc_hash_1",
                        refresh_token_hash: Some("ref_hash_1"),
                        issued_at: EpochMs::from_millis(1_000),
                        access_expires_at: EpochMs::from_millis(10_000),
                        refresh_expires_at: Some(EpochMs::from_millis(50_000)),
                        absolute_expires_at: Some(EpochMs::from_millis(100_000)),
                    },
                )
                .await
                .expect("insert session");
            tx.commit().await.expect("tx 1 commit");
        }

        let resolved = {
            let mut tx = db.begin_read().await.expect("read tx");
            store
                .resolve_external_identity(&mut tx, &link)
                .await
                .expect("read")
        };
        assert_eq!(resolved, Some(uid.clone()));

        let verified = {
            let mut tx = db.begin_read().await.expect("read tx");
            store
                .verify_access_token_hash(
                    &mut tx,
                    "acc_hash_1",
                    binding,
                    PrincipalSource::OpaqueSession,
                    EpochMs::from_millis(2_000),
                )
                .await
                .expect("read")
        };
        assert_eq!(verified.principal().id, uid);

        let policy = RefreshRotationPolicy::new(10_000, 50_000).expect("valid policy");
        let outcome = {
            let mut tx = db.begin().await.expect("tx rotate");
            let out = store
                .rotate_refresh_token_hash(
                    &mut tx,
                    "ref_hash_1",
                    "acc_hash_2",
                    "ref_hash_2",
                    binding,
                    policy,
                    EpochMs::from_millis(3_000),
                )
                .await
                .expect("rotate");
            tx.commit().await.expect("commit rotate");
            out
        };
        assert!(matches!(outcome, SqlRefreshOutcome::Rotated { .. }));

        // Replay of ref_hash_1 triggers RFC 9700 family revocation and persists across commit.
        let replay = {
            let mut tx = db.begin().await.expect("tx replay");
            let out = store
                .rotate_refresh_token_hash(
                    &mut tx,
                    "ref_hash_1",
                    "acc_hash_3",
                    "ref_hash_3",
                    binding,
                    policy,
                    EpochMs::from_millis(4_000),
                )
                .await
                .expect("replay");
            tx.commit().await.expect("commit replay");
            out
        };
        assert!(matches!(replay, SqlRefreshOutcome::FamilyRevoked { .. }));

        let post_replay = {
            let mut tx = db.begin_read().await.expect("read tx");
            store
                .verify_access_token_hash(
                    &mut tx,
                    "acc_hash_2",
                    binding,
                    PrincipalSource::OpaqueSession,
                    EpochMs::from_millis(4_001),
                )
                .await
        };
        assert!(post_replay.is_err());

        // Disabling account increments version & auth_version.
        let disabled = {
            let mut tx = db.begin().await.expect("tx disable");
            let out = store
                .update_account_status(
                    &mut tx,
                    &uid,
                    1,
                    AccountStatus::Disabled,
                    EpochMs::from_millis(5_000),
                )
                .await
                .expect("disable");
            tx.commit().await.expect("commit disable");
            out
        };
        assert_eq!(disabled.account.auth_version, 2);
        db.close().await;
    }
}

#[cfg(all(feature = "iam-access", feature = "sqlite"))]
mod iam_sqlite_access_contracts {
    use svrkit::core::EpochMs;
    use svrkit::db::Db;
    use svrkit::iam::audit::{AuthzAuditRecord, AuthzOutcome};
    use svrkit::iam::sql::SqlIamStore;

    #[tokio::test]
    async fn sqlite_iam_access_authz_audit_contract() {
        let store = SqlIamStore::new();
        let db = Db::open_in_memory().await.expect("in-memory db");
        db.migrate(&[store.authz_audit_migration(1)])
            .await
            .expect("migrate audit table");

        let allow = AuthzAuditRecord {
            actor_id: "u-access-1".to_owned(),
            actor_source: "opaque_session".to_owned(),
            target_scope_kind: "global".to_owned(),
            target_scope_id: None,
            action: "policy.read".to_owned(),
            outcome: AuthzOutcome::Allowed,
            delegation_id: None,
            delegator_id: None,
            execution_id: None,
            task_name: None,
            correlation_id: Some("corr-access-1".to_owned()),
            oauth_constrained: false,
            occurred_at: EpochMs::from_millis(10_000),
        };
        let deny = AuthzAuditRecord {
            outcome: AuthzOutcome::Denied {
                reason_code: "NO_MATCHING_GRANT".to_owned(),
            },
            occurred_at: EpochMs::from_millis(12_000),
            ..allow.clone()
        };

        {
            let mut tx = db.begin().await.expect("begin tx");
            store
                .insert_authz_audit_event(&mut tx, "evt-1", &allow)
                .await
                .expect("insert allow");
            store
                .insert_authz_audit_event(&mut tx, "evt-2", &deny)
                .await
                .expect("insert deny");
            tx.commit().await.expect("commit audit events");
        }

        let events = {
            let mut tx = db.begin_read().await.expect("read tx");
            store
                .list_authz_audit_events_for_actor(&mut tx, "u-access-1", 10)
                .await
                .expect("list audit events")
        };
        assert_eq!(
            events,
            vec![("evt-2".to_owned(), deny), ("evt-1".to_owned(), allow)]
        );
        db.close().await;
    }
}
