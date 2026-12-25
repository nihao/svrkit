#[cfg(any(feature = "iam-access", feature = "iam-identity"))]
mod shared_policy_tests {
    use svrkit_axum::iam::IamErrorPolicy;

    #[test]
    fn iam_error_policy_defaults_to_concealed_and_supports_builders() {
        assert_eq!(IamErrorPolicy::default(), IamErrorPolicy::concealed());
        assert!(IamErrorPolicy::default().conceal_auth_details);
        assert!(!IamErrorPolicy::detailed().conceal_auth_details);
        assert!(
            IamErrorPolicy::detailed()
                .with_conceal_auth_details(true)
                .conceal_auth_details
        );
        assert!(
            !IamErrorPolicy::concealed()
                .with_conceal_auth_details(false)
                .conceal_auth_details
        );
    }
}

#[cfg(feature = "iam-access")]
mod access_error_mapping_tests {
    use axum::body::to_bytes;
    use axum::http::{HeaderValue, StatusCode, header};
    use axum::response::IntoResponse as _;
    use svrkit_axum::headers::PROBLEM_JSON_CONTENT_TYPE;
    use svrkit_axum::iam::{
        IamErrorPolicy, deny_reason_to_api_error, deny_reason_to_error,
        task_deny_reason_to_api_error, task_deny_reason_to_error,
    };
    use svrkit_core::ErrorKind;
    use svrkit_iam::access::{DenyReason, GrantRejectCause};
    use svrkit_iam::execution::TaskDenyReason;

    async fn render_json(resp: axum::response::Response) -> serde_json::Value {
        let bytes = to_bytes(resp.into_body(), 64 * 1024)
            .await
            .expect("read problem body");
        serde_json::from_slice(&bytes).expect("valid problem JSON")
    }

    fn assert_no_store_problem(resp: &axum::response::Response, expected: StatusCode) {
        assert_eq!(resp.status(), expected);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE),
            Some(&HeaderValue::from_static(PROBLEM_JSON_CONTENT_TYPE))
        );
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );
    }

    #[tokio::test]
    async fn deny_reason_mapping_covers_concealed_detailed_and_fail_closed_500() {
        // 400 InvalidRequest
        for policy in [IamErrorPolicy::concealed(), IamErrorPolicy::detailed()] {
            let err = deny_reason_to_error(DenyReason::InvalidRequest, policy);
            assert_eq!(err.kind(), ErrorKind::BadRequest);
            assert_eq!(err.code(), "INVALID_REQUEST");
            let resp = deny_reason_to_api_error(DenyReason::InvalidRequest, policy).into_response();
            assert_no_store_problem(&resp, StatusCode::BAD_REQUEST);
            let json = render_json(resp).await;
            assert_eq!(json["code"], "INVALID_REQUEST");
        }

        // 500 SnapshotPrincipalMismatch fails closed under both policies without leaking detail.
        for policy in [IamErrorPolicy::concealed(), IamErrorPolicy::detailed()] {
            let err = deny_reason_to_error(DenyReason::SnapshotPrincipalMismatch, policy);
            assert_eq!(err.kind(), ErrorKind::Internal);
            assert_eq!(err.code(), "INTERNAL_ERROR");
            let resp = deny_reason_to_api_error(DenyReason::SnapshotPrincipalMismatch, policy)
                .into_response();
            assert_no_store_problem(&resp, StatusCode::INTERNAL_SERVER_ERROR);
            let json = render_json(resp).await;
            assert_eq!(json["status"], 500);
            assert_eq!(json["code"], "INTERNAL_ERROR");
            assert!(json.get("detail").is_none());
            assert!(!json.to_string().contains("SNAPSHOT_PRINCIPAL_MISMATCH"));
            assert!(!json.to_string().contains("snapshot"));
        }

        // 401 ActorDisabled / ActorRevoked
        for reason in [DenyReason::ActorDisabled, DenyReason::ActorRevoked] {
            let concealed = deny_reason_to_error(reason, IamErrorPolicy::concealed());
            assert_eq!(concealed.kind(), ErrorKind::Unauthenticated);
            assert_eq!(concealed.code(), "UNAUTHENTICATED");

            let resp =
                deny_reason_to_api_error(reason, IamErrorPolicy::concealed()).into_response();
            assert_no_store_problem(&resp, StatusCode::UNAUTHORIZED);
            let json = render_json(resp).await;
            assert_eq!(json["code"], "UNAUTHENTICATED");

            let detailed = deny_reason_to_error(reason, IamErrorPolicy::detailed());
            assert_eq!(detailed.kind(), ErrorKind::Unauthenticated);
            assert_eq!(detailed.code(), reason.reason_code());

            let resp = deny_reason_to_api_error(reason, IamErrorPolicy::detailed()).into_response();
            assert_no_store_problem(&resp, StatusCode::UNAUTHORIZED);
            let json = render_json(resp).await;
            assert_eq!(json["code"], reason.reason_code());
        }

        // All 403 DenyReason variants
        let forbidden_reasons = [
            DenyReason::ActorGrant(GrantRejectCause::NotGranted),
            DenyReason::ActorGrant(GrantRejectCause::Revoked),
            DenyReason::ActorGrant(GrantRejectCause::Expired),
            DenyReason::ActorGrant(GrantRejectCause::NotYetValid),
            DenyReason::OAuthScopeDenied,
            DenyReason::InvalidDelegation,
            DenyReason::DelegationPrincipalMismatch,
            DenyReason::DelegatorDisabled,
            DenyReason::DelegatorRevoked,
            DenyReason::DelegationRevoked,
            DenyReason::DelegationExpired,
            DenyReason::DelegationNotYetValid,
            DenyReason::DelegationScopeExceeded,
            DenyReason::DelegationActionNotAllowed,
            DenyReason::DelegatorGrant(GrantRejectCause::NotGranted),
            DenyReason::DelegatorGrant(GrantRejectCause::Revoked),
            DenyReason::DelegatorGrant(GrantRejectCause::Expired),
            DenyReason::DelegatorGrant(GrantRejectCause::NotYetValid),
        ];

        for reason in forbidden_reasons {
            let concealed = deny_reason_to_error(reason, IamErrorPolicy::concealed());
            assert_eq!(concealed.kind(), ErrorKind::Forbidden);
            assert_eq!(concealed.code(), "FORBIDDEN");

            let detailed = deny_reason_to_error(reason, IamErrorPolicy::detailed());
            assert_eq!(detailed.kind(), ErrorKind::Forbidden);
            assert_eq!(detailed.code(), reason.reason_code());

            let resp =
                deny_reason_to_api_error(reason, IamErrorPolicy::concealed()).into_response();
            assert_no_store_problem(&resp, StatusCode::FORBIDDEN);
            let json = render_json(resp).await;
            assert_eq!(json["code"], "FORBIDDEN");
        }
    }

    #[tokio::test]
    async fn task_deny_reason_mapping_covers_lease_delegation_and_concealment() {
        // 400 InvalidLease
        for policy in [IamErrorPolicy::concealed(), IamErrorPolicy::detailed()] {
            let err = task_deny_reason_to_error(TaskDenyReason::InvalidLease, policy);
            assert_eq!(err.kind(), ErrorKind::BadRequest);
            assert_eq!(err.code(), TaskDenyReason::InvalidLease.reason_code());
            let resp =
                task_deny_reason_to_api_error(TaskDenyReason::InvalidLease, policy).into_response();
            assert_no_store_problem(&resp, StatusCode::BAD_REQUEST);
        }

        // Access delegation preserves status & fail-closed 500
        let mismatch = task_deny_reason_to_error(
            TaskDenyReason::Access(DenyReason::SnapshotPrincipalMismatch),
            IamErrorPolicy::detailed(),
        );
        assert_eq!(mismatch.kind(), ErrorKind::Internal);
        assert_eq!(mismatch.code(), "INTERNAL_ERROR");

        let actor_disabled_concealed = task_deny_reason_to_error(
            TaskDenyReason::Access(DenyReason::ActorDisabled),
            IamErrorPolicy::concealed(),
        );
        assert_eq!(actor_disabled_concealed.kind(), ErrorKind::Unauthenticated);
        assert_eq!(actor_disabled_concealed.code(), "UNAUTHENTICATED");

        let actor_disabled_detailed = task_deny_reason_to_error(
            TaskDenyReason::Access(DenyReason::ActorDisabled),
            IamErrorPolicy::detailed(),
        );
        assert_eq!(actor_disabled_detailed.kind(), ErrorKind::Unauthenticated);
        assert_eq!(actor_disabled_detailed.code(), "ACTOR_DISABLED");

        // All 403 TaskDenyReason variants
        let forbidden_task_reasons = [
            TaskDenyReason::ExecutorNotService,
            TaskDenyReason::LeaseRevoked,
            TaskDenyReason::LeaseNotYetValid,
            TaskDenyReason::LeaseExpired,
            TaskDenyReason::LeaseDurationExceeded,
            TaskDenyReason::LeaseScopeExceeded,
            TaskDenyReason::LeaseActionNotAllowed,
        ];
        for reason in forbidden_task_reasons {
            let concealed = task_deny_reason_to_error(reason, IamErrorPolicy::concealed());
            assert_eq!(concealed.kind(), ErrorKind::Forbidden);
            assert_eq!(concealed.code(), "FORBIDDEN");

            let detailed = task_deny_reason_to_error(reason, IamErrorPolicy::detailed());
            assert_eq!(detailed.kind(), ErrorKind::Forbidden);
            assert_eq!(detailed.code(), reason.reason_code());

            let resp =
                task_deny_reason_to_api_error(reason, IamErrorPolicy::detailed()).into_response();
            assert_no_store_problem(&resp, StatusCode::FORBIDDEN);
            let json = render_json(resp).await;
            assert_eq!(json["code"], reason.reason_code());
        }
    }
}

#[cfg(feature = "iam-identity")]
mod identity_and_middleware_tests {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;

    use axum::Router;
    use axum::body::{Body, to_bytes};
    use axum::http::{HeaderMap, HeaderValue, Request, StatusCode, header};
    use axum::response::IntoResponse as _;
    use axum::routing::get;
    use svrkit_axum::headers::PROBLEM_JSON_CONTENT_TYPE;
    use svrkit_axum::iam::{
        AuthLookupOutcome, AuthenticatedIdentity, AuthenticatedPrincipal, IamErrorPolicy,
        IdentityAuthConfig, IdentityAuthLayer, IdentityAuthenticator, OwnedIdentityBinding,
        OwnedIdentityFact, account_error_to_api_error, account_error_to_error,
        identity_reject_to_api_error, identity_reject_to_error, with_identity_auth,
    };
    use svrkit_core::{EpochMs, ErrorKind};
    use svrkit_http::ProblemPolicy;
    use svrkit_iam::account::{AccountError, AccountStatus};
    use svrkit_iam::identity::{
        AccessSessionRecord, IdentityRejectReason, SessionRejectReason, VerifiedIdentity,
        evaluate_identity,
    };
    use svrkit_iam::principal::{Principal, PrincipalId, PrincipalKind, PrincipalSource};
    use svrkit_runtime::clock::EpochClock;
    use tower::ServiceExt as _;

    async fn render_json(resp: axum::response::Response) -> serde_json::Value {
        let bytes = to_bytes(resp.into_body(), 64 * 1024)
            .await
            .expect("read problem body");
        serde_json::from_slice(&bytes).expect("valid problem JSON")
    }

    fn assert_no_store_problem(resp: &axum::response::Response, expected: StatusCode) {
        assert_eq!(resp.status(), expected);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE),
            Some(&HeaderValue::from_static(PROBLEM_JSON_CONTENT_TYPE))
        );
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );
    }

    fn expected_binding() -> OwnedIdentityBinding {
        OwnedIdentityBinding::new("https://idp.example", "core-api", "prod")
    }

    fn valid_session() -> AccessSessionRecord {
        AccessSessionRecord {
            session_id: "sess-100".to_owned(),
            subject_id: "acct-42".to_owned(),
            subject_active: true,
            revoked: false,
            issued_at_ms: 10_000,
            min_issued_at_ms: Some(9_000),
            access_expires_at_ms: 50_000,
            absolute_expires_at_ms: Some(40_000),
        }
    }

    fn valid_fact() -> OwnedIdentityFact {
        OwnedIdentityFact {
            session: Some(valid_session()),
            binding: expected_binding(),
            principal_kind: PrincipalKind::User,
            source: PrincipalSource::OpaqueSession,
            revocation_watermark: Some(EpochMs(10_000)),
        }
    }

    struct HeaderDrivenAuthenticator;

    impl IdentityAuthenticator for HeaderDrivenAuthenticator {
        fn authenticate<'a>(
            &'a self,
            headers: &'a HeaderMap,
        ) -> Pin<Box<dyn Future<Output = AuthLookupOutcome> + Send + 'a>> {
            let mode = headers
                .get("x-test-auth")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            Box::pin(async move {
                match mode.as_deref() {
                    Some("valid") => AuthLookupOutcome::Verified(valid_fact()),
                    Some("bad-issuer") => {
                        let mut fact = valid_fact();
                        fact.binding.issuer = "https://other.example".to_owned();
                        AuthLookupOutcome::Verified(fact)
                    }
                    Some("bad-app") => {
                        let mut fact = valid_fact();
                        fact.binding.application = "other-api".to_owned();
                        AuthLookupOutcome::Verified(fact)
                    }
                    Some("bad-env") => {
                        let mut fact = valid_fact();
                        fact.binding.environment = "staging".to_owned();
                        AuthLookupOutcome::Verified(fact)
                    }
                    Some("revoked-watermark") => {
                        let mut fact = valid_fact();
                        fact.revocation_watermark = Some(EpochMs(10_001));
                        AuthLookupOutcome::Verified(fact)
                    }
                    Some("disabled-account") => {
                        let mut fact = valid_fact();
                        if let Some(session) = fact.session.as_mut() {
                            session.subject_active = false;
                        }
                        AuthLookupOutcome::Verified(fact)
                    }
                    Some("unavailable") => AuthLookupOutcome::ServiceUnavailable,
                    Some("internal") => AuthLookupOutcome::Internal,
                    _ => AuthLookupOutcome::Unauthenticated,
                }
            })
        }
    }

    #[tokio::test]
    async fn identity_reject_and_account_error_mapping_concealed_vs_detailed() {
        let reject_reasons = [
            IdentityRejectReason::InvalidBinding,
            IdentityRejectReason::IssuerMismatch,
            IdentityRejectReason::ApplicationMismatch,
            IdentityRejectReason::EnvironmentMismatch,
            IdentityRejectReason::Session(SessionRejectReason::Unrecognized),
            IdentityRejectReason::Session(SessionRejectReason::Revoked),
            IdentityRejectReason::Session(SessionRejectReason::SubjectDisabled),
            IdentityRejectReason::Session(SessionRejectReason::Expired),
            IdentityRejectReason::Session(SessionRejectReason::ReplayDetected),
            IdentityRejectReason::Session(SessionRejectReason::InvalidSessionState),
            IdentityRejectReason::InvalidPrincipalId,
        ];

        for reason in reject_reasons {
            let concealed = identity_reject_to_error(reason, IamErrorPolicy::concealed());
            assert_eq!(concealed.kind(), ErrorKind::Unauthenticated);
            assert_eq!(concealed.code(), "UNAUTHENTICATED");

            let detailed = identity_reject_to_error(reason, IamErrorPolicy::detailed());
            assert_eq!(detailed.kind(), ErrorKind::Unauthenticated);
            assert_eq!(detailed.code(), reason.reason_code());

            let resp =
                identity_reject_to_api_error(reason, IamErrorPolicy::concealed()).into_response();
            assert_no_store_problem(&resp, StatusCode::UNAUTHORIZED);
            let json = render_json(resp).await;
            assert_eq!(json["code"], "UNAUTHENTICATED");
        }

        // AccountError 400 variants
        let invalid_field = account_error_to_error(
            AccountError::InvalidField { field: "provider" },
            IamErrorPolicy::concealed(),
        );
        assert_eq!(invalid_field.kind(), ErrorKind::BadRequest);
        assert_eq!(invalid_field.code(), "ACCOUNT_INVALID_FIELD");

        let non_mono = account_error_to_error(
            AccountError::NonMonotonicWatermark {
                current: EpochMs(200),
                requested: EpochMs(100),
            },
            IamErrorPolicy::concealed(),
        );
        assert_eq!(non_mono.kind(), ErrorKind::BadRequest);
        assert_eq!(non_mono.code(), "ACCOUNT_NON_MONOTONIC_WATERMARK");

        // AccountError 409 conflict
        let conflict = account_error_to_error(
            AccountError::VersionConflict {
                expected: 1,
                actual: 2,
            },
            IamErrorPolicy::concealed(),
        );
        assert_eq!(conflict.kind(), ErrorKind::Conflict);
        assert_eq!(conflict.code(), "ACCOUNT_VERSION_CONFLICT");

        // AccountError 500 VersionOverflow fails closed
        let overflow_resp =
            account_error_to_api_error(AccountError::VersionOverflow, IamErrorPolicy::detailed())
                .into_response();
        assert_no_store_problem(&overflow_resp, StatusCode::INTERNAL_SERVER_ERROR);
        let overflow_json = render_json(overflow_resp).await;
        assert_eq!(overflow_json["code"], "INTERNAL_ERROR");
        assert!(overflow_json.get("detail").is_none());

        // AccountError 401 standing errors
        let auth_account_errors = [
            AccountError::AccountInactive {
                status: AccountStatus::Disabled,
            },
            AccountError::AuthVersionMismatch {
                expected: 3,
                presented: 1,
            },
            AccountError::RevokedByWatermark {
                watermark: EpochMs(5_000),
                issued_at: EpochMs(4_000),
            },
        ];

        for err in auth_account_errors {
            let concealed = account_error_to_error(err, IamErrorPolicy::concealed());
            assert_eq!(concealed.kind(), ErrorKind::Unauthenticated);
            assert_eq!(concealed.code(), "UNAUTHENTICATED");

            let detailed = account_error_to_error(err, IamErrorPolicy::detailed());
            assert_eq!(detailed.kind(), ErrorKind::Unauthenticated);
            assert_eq!(detailed.code(), err.reason_code());

            let resp = account_error_to_api_error(err, IamErrorPolicy::detailed()).into_response();
            assert_no_store_problem(&resp, StatusCode::UNAUTHORIZED);
            let json = render_json(resp).await;
            assert_eq!(json["code"], err.reason_code());
        }
    }

    #[tokio::test]
    async fn extractors_fail_closed_when_missing_and_support_principal_fallback() {
        let app = Router::new()
            .route(
                "/identity",
                get(
                    |AuthenticatedIdentity(id): AuthenticatedIdentity| async move {
                        format!("{}:{}", id.principal().id, id.session_id())
                    },
                ),
            )
            .route(
                "/principal",
                get(
                    |AuthenticatedPrincipal(p): AuthenticatedPrincipal| async move {
                        format!("{}:{}", p.id, p.kind.as_str())
                    },
                ),
            );

        // Missing extensions -> fail-closed 401 + no-store
        for path in ["/identity", "/principal"] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(path)
                        .body(Body::empty())
                        .expect("build req"),
                )
                .await
                .expect("oneshot");
            assert_no_store_problem(&resp, StatusCode::UNAUTHORIZED);
            let json = render_json(resp).await;
            assert_eq!(json["code"], "UNAUTHENTICATED");
        }

        // Direct Principal extension satisfies AuthenticatedPrincipal but NOT AuthenticatedIdentity
        let direct_principal = Principal::new(
            PrincipalId::parse("svc-7").expect("valid id"),
            PrincipalKind::Service,
            PrincipalSource::ServiceAssertion,
        );
        let mut req = Request::builder()
            .uri("/principal")
            .body(Body::empty())
            .expect("build req");
        req.extensions_mut().insert(direct_principal.clone());
        let resp = app.clone().oneshot(req).await.expect("oneshot");
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), 1024).await.expect("read body");
        assert_eq!(&body[..], b"svc-7:service");

        let mut req = Request::builder()
            .uri("/identity")
            .body(Body::empty())
            .expect("build req");
        req.extensions_mut().insert(direct_principal);
        let resp = app.clone().oneshot(req).await.expect("oneshot");
        assert_no_store_problem(&resp, StatusCode::UNAUTHORIZED);

        // VerifiedIdentity extension satisfies both AuthenticatedIdentity and AuthenticatedPrincipal
        let fact = valid_fact();
        let verified: VerifiedIdentity = evaluate_identity(
            &fact.as_fact(),
            expected_binding().as_binding(),
            EpochMs(20_000),
        )
        .expect("valid identity");

        let mut req = Request::builder()
            .uri("/principal")
            .body(Body::empty())
            .expect("build req");
        req.extensions_mut().insert(verified.clone());
        let resp = app.clone().oneshot(req).await.expect("oneshot");
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), 1024).await.expect("read body");
        assert_eq!(&body[..], b"acct-42:user");

        let wrapped_id = AuthenticatedIdentity(verified.clone());
        assert_eq!(wrapped_id.session_id(), "sess-100");
        assert_eq!(wrapped_id.into_inner(), verified);

        let wrapped_p = AuthenticatedPrincipal(
            evaluate_identity(
                &fact.as_fact(),
                expected_binding().as_binding(),
                EpochMs(20_000),
            )
            .expect("valid")
            .principal()
            .clone(),
        );
        assert_eq!(wrapped_p.id.as_str(), "acct-42");
        assert_eq!(wrapped_p.into_inner().kind, PrincipalKind::User);
    }

    #[tokio::test]
    async fn identity_auth_layer_enforces_binding_clock_revocation_and_fail_closed_statuses() {
        let clock = EpochClock::fixed_millis(20_000);
        let problem_policy = ProblemPolicy::new("urn:test:problem:");
        let concealed_config = IdentityAuthConfig::new(expected_binding())
            .with_clock(clock.clone())
            .with_problem_policy(problem_policy.clone());

        let base_routes = Router::new().route(
            "/me",
            get(
                |AuthenticatedIdentity(id): AuthenticatedIdentity,
                 AuthenticatedPrincipal(p): AuthenticatedPrincipal| async move {
                    format!("{}:{}:{}", id.session_id(), p.id, p.source.as_str())
                },
            ),
        );

        let app_concealed = with_identity_auth(
            base_routes.clone(),
            Arc::new(HeaderDrivenAuthenticator),
            concealed_config,
        );

        // 1. Valid session passes and reaches handler with both extractors.
        let resp = app_concealed
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/me")
                    .header("x-test-auth", "valid")
                    .body(Body::empty())
                    .expect("build req"),
            )
            .await
            .expect("oneshot");
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), 1024).await.expect("read body");
        assert_eq!(&body[..], b"sess-100:acct-42:opaque_session");

        // 2. Concealed failures collapse to 401 UNAUTHENTICATED + no-store + custom ProblemPolicy.
        for mode in [
            "missing",
            "bad-issuer",
            "bad-app",
            "bad-env",
            "revoked-watermark",
            "disabled-account",
        ] {
            let mut builder = Request::builder().uri("/me");
            if mode != "missing" {
                builder = builder.header("x-test-auth", mode);
            }
            let resp = app_concealed
                .clone()
                .oneshot(builder.body(Body::empty()).expect("build req"))
                .await
                .expect("oneshot");
            assert_no_store_problem(&resp, StatusCode::UNAUTHORIZED);
            let json = render_json(resp).await;
            assert_eq!(json["status"], 401);
            assert_eq!(json["code"], "UNAUTHENTICATED");
            assert_eq!(json["type"], "urn:test:problem:unauthenticated");
        }

        // 3. ServiceUnavailable -> 503 SERVICE_NOT_READY + no-store
        let resp_503 = app_concealed
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/me")
                    .header("x-test-auth", "unavailable")
                    .body(Body::empty())
                    .expect("build req"),
            )
            .await
            .expect("oneshot");
        assert_no_store_problem(&resp_503, StatusCode::SERVICE_UNAVAILABLE);
        let json_503 = render_json(resp_503).await;
        assert_eq!(json_503["status"], 503);
        assert_eq!(json_503["code"], "SERVICE_NOT_READY");
        assert!(json_503.get("detail").is_none());

        // 4. Internal -> 500 INTERNAL_ERROR + no-store (fail-closed)
        let resp_500 = app_concealed
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/me")
                    .header("x-test-auth", "internal")
                    .body(Body::empty())
                    .expect("build req"),
            )
            .await
            .expect("oneshot");
        assert_no_store_problem(&resp_500, StatusCode::INTERNAL_SERVER_ERROR);
        let json_500 = render_json(resp_500).await;
        assert_eq!(json_500["status"], 500);
        assert_eq!(json_500["code"], "INTERNAL_ERROR");
        assert!(json_500.get("detail").is_none());

        // 5. Detailed mode emits granular reason_code() for every failure and respects EpochClock.
        let detailed_config = IdentityAuthConfig::new(expected_binding())
            .with_clock(clock.clone())
            .with_error_policy(IamErrorPolicy::detailed());
        let app_detailed = base_routes.layer(IdentityAuthLayer::new(
            Arc::new(HeaderDrivenAuthenticator),
            detailed_config,
        ));

        for (mode, expected_code) in [
            ("bad-issuer", "IDENTITY_ISSUER_MISMATCH"),
            ("bad-app", "IDENTITY_APPLICATION_MISMATCH"),
            ("bad-env", "IDENTITY_ENVIRONMENT_MISMATCH"),
            ("revoked-watermark", "SESSION_REVOKED"),
            ("disabled-account", "ACCOUNT_DISABLED"),
        ] {
            let resp = app_detailed
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/me")
                        .header("x-test-auth", mode)
                        .body(Body::empty())
                        .expect("build req"),
                )
                .await
                .expect("oneshot");
            assert_no_store_problem(&resp, StatusCode::UNAUTHORIZED);
            let json = render_json(resp).await;
            assert_eq!(json["code"], expected_code);
        }

        // 6. Advance controllable clock to effective_expires_at (40_000 ms) -> SESSION_EXPIRED!
        assert!(clock.set_micros(40_000 * 1_000));

        let resp_exp_concealed = app_concealed
            .oneshot(
                Request::builder()
                    .uri("/me")
                    .header("x-test-auth", "valid")
                    .body(Body::empty())
                    .expect("build req"),
            )
            .await
            .expect("oneshot");
        assert_no_store_problem(&resp_exp_concealed, StatusCode::UNAUTHORIZED);
        let json_exp_concealed = render_json(resp_exp_concealed).await;
        assert_eq!(json_exp_concealed["code"], "UNAUTHENTICATED");

        let resp_exp_detailed = app_detailed
            .oneshot(
                Request::builder()
                    .uri("/me")
                    .header("x-test-auth", "valid")
                    .body(Body::empty())
                    .expect("build req"),
            )
            .await
            .expect("oneshot");
        assert_no_store_problem(&resp_exp_detailed, StatusCode::UNAUTHORIZED);
        let json_exp_detailed = render_json(resp_exp_detailed).await;
        assert_eq!(json_exp_detailed["code"], "SESSION_EXPIRED");
    }
}
