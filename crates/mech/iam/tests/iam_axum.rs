#![cfg(all(feature = "axum", any(feature = "access", feature = "identity")))]
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "test suite assertions and helpers"
)]
#[cfg(any(feature = "access", feature = "identity"))]
mod shared_policy_tests {
    use svrkit_iam::axum::IamErrorPolicy;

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

#[cfg(feature = "access")]
mod access_error_mapping_tests {
    use axum::body::to_bytes;
    use axum::http::{HeaderValue, StatusCode, header};
    use axum::response::IntoResponse as _;
    use svrkit_axum::headers::PROBLEM_JSON_CONTENT_TYPE;
    use svrkit_core::ErrorKind;
    use svrkit_iam::access::{DenyReason, GrantRejectCause};
    use svrkit_iam::axum::{
        IamErrorPolicy, deny_reason_to_api_error, deny_reason_to_error,
        task_deny_reason_to_api_error, task_deny_reason_to_error,
    };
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

#[cfg(feature = "identity")]
mod identity_and_middleware_tests {
    use std::sync::Arc;

    use axum::Router;
    use axum::body::{Body, to_bytes};
    use axum::http::{HeaderMap, HeaderValue, Request, StatusCode, header};
    use axum::response::IntoResponse as _;
    use axum::routing::get;
    use svrkit_axum::headers::PROBLEM_JSON_CONTENT_TYPE;
    use svrkit_core::{EpochMs, ErrorKind};
    use svrkit_http::ProblemPolicy;
    use svrkit_iam::account::{AccountError, AccountStatus};
    use svrkit_iam::axum::{
        AuthLookupOutcome, AuthenticatedIdentity, AuthenticatedPrincipal, IamErrorPolicy,
        IdentityAuthConfig, IdentityAuthLayer, IdentityAuthenticator, OwnedIdentityBinding,
        OwnedIdentityFact, account_error_to_api_error, account_error_to_error,
        identity_reject_to_api_error, identity_reject_to_error, with_identity_auth,
    };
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
        AccessSessionRecord::try_new(
            "sess-100",
            "acct-42",
            EpochMs::from_millis(10_000),
            EpochMs::from_millis(50_000),
        )
        .expect("valid session")
        .with_min_issued_at(Some(EpochMs::from_millis(9_000)))
        .with_absolute_expires_at(Some(EpochMs::from_millis(40_000)))
        .expect("valid abs")
    }

    fn valid_fact() -> OwnedIdentityFact {
        OwnedIdentityFact {
            session: Some(valid_session()),
            binding: expected_binding(),
            principal_kind: PrincipalKind::User,
            source: PrincipalSource::OpaqueSession,
            revocation_watermark: Some(EpochMs::from_millis(10_000)),
        }
    }

    struct HeaderDrivenAuthenticator;

    impl IdentityAuthenticator for HeaderDrivenAuthenticator {
        async fn authenticate(&self, headers: &HeaderMap) -> AuthLookupOutcome {
            match headers.get("x-test-auth").and_then(|v| v.to_str().ok()) {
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
                    fact.revocation_watermark = Some(EpochMs::from_millis(10_001));
                    AuthLookupOutcome::Verified(fact)
                }
                Some("disabled-account") => {
                    let mut fact = valid_fact();
                    fact.session = fact
                        .session
                        .map(|session| session.with_subject_active(false));
                    AuthLookupOutcome::Verified(fact)
                }
                Some("unavailable") => AuthLookupOutcome::ServiceUnavailable,
                Some("internal") => AuthLookupOutcome::Internal,
                _ => AuthLookupOutcome::Unauthenticated,
            }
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
                current: EpochMs::from_millis(200),
                requested: EpochMs::from_millis(100),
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
                watermark: EpochMs::from_millis(5_000),
                issued_at: EpochMs::from_millis(4_000),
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
            EpochMs::from_millis(20_000),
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
                EpochMs::from_millis(20_000),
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
        let clock = EpochClock::fixed(EpochMs::from_millis(20_000));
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
        assert!(clock.set(EpochMs::from_millis(40_000)));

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

#[cfg(all(feature = "identity", feature = "access", feature = "testing"))]
mod builtin_authenticators_and_require_access_tests {
    use std::sync::Arc;

    use axum::Router;
    use axum::body::{Body, to_bytes};
    use axum::extract::Extension;
    use axum::http::{HeaderValue, Request, StatusCode, header};
    use axum::routing::get;
    use svrkit_axum::headers::PROBLEM_JSON_CONTENT_TYPE;
    use svrkit_axum::observation::{ObservationConfig, RequestContext, with_observation};
    use svrkit_core::EpochMs;
    use svrkit_iam::access::{Scope, ValidityWindow};
    use svrkit_iam::axum::{
        AuthenticatedPrincipal, IamErrorPolicy, IdentityAuthConfig, IdentityAuthLayer,
        OpaqueSessionAuthenticator, OwnedIdentityBinding, SignedTokenAuthenticator,
        SignedTokenClaims, TokenExtractionStrategy, require_access_for_request,
    };
    use svrkit_iam::credential::{SignedTokenCodec, hash_opaque_token};
    use svrkit_iam::engine::AccessEngine;
    use svrkit_iam::port::{
        AccountStore as _, AuditSink as _, GrantStore as _, NewSession, OwnedGrant,
        OwnedGrantSource, OwnedPrincipalSnapshot, OwnedScope, SessionStore as _,
    };
    use svrkit_iam::principal::{PrincipalId, PrincipalKind};
    use svrkit_iam::testing::MemoryIamStore;
    use svrkit_runtime::clock::EpochClock;
    use tower::ServiceExt as _;

    #[tokio::test]
    async fn opaque_session_and_signed_token_authenticators_and_require_access_work_end_to_end() {
        let clock = EpochClock::fixed(EpochMs::from_millis(20_000));
        let binding = OwnedIdentityBinding::new("https://id.example", "orders-api", "prod");
        let store = Arc::new(MemoryIamStore::new());
        let pid = PrincipalId::parse("user-e2e-1").expect("pid");

        store
            .create_account(
                pid.clone(),
                PrincipalKind::User,
                EpochMs::from_millis(10_000),
            )
            .await
            .expect("create account");
        let raw_opaque = "opaque-secret-token-value-12345";
        store
            .insert_session(&NewSession {
                session_id: "sess-e2e-1".to_owned(),
                principal_id: pid.clone(),
                issuer: "https://id.example".to_owned(),
                application: "orders-api".to_owned(),
                environment: "prod".to_owned(),
                auth_version: 1,
                access_token_hash: hash_opaque_token(raw_opaque),
                refresh_token_hash: None,
                issued_at: EpochMs::from_millis(15_000),
                access_expires_at: EpochMs::from_millis(60_000),
                refresh_expires_at: None,
                absolute_expires_at: None,
            })
            .await
            .expect("insert session");

        store
            .replace_principal_grants(OwnedPrincipalSnapshot {
                principal: pid.clone(),
                active: true,
                revoked: false,
                grants: vec![OwnedGrant {
                    source: OwnedGrantSource::Role("orders_reader".to_owned()),
                    scope: OwnedScope::Resource {
                        kind: "tenant".to_owned(),
                        id: "acme".to_owned(),
                    },
                    actions: vec!["orders:read".to_owned()],
                    revoked: false,
                    validity: ValidityWindow::always(),
                }],
            })
            .await
            .expect("seed grants");

        let engine = Arc::new(AccessEngine::new(
            Arc::clone(&store),
            Arc::clone(&store),
            clock.clone(),
        ));

        let opaque_auth = OpaqueSessionAuthenticator::new(
            Arc::clone(&store),
            binding.clone(),
            clock.clone(),
            TokenExtractionStrategy::bearer_or_cookie("__Host-session"),
        );

        let engine_read = Arc::clone(&engine);
        let engine_write = Arc::clone(&engine);
        let app = with_observation(
            Router::new()
                .route(
                    "/orders/read",
                    get(
                        move |AuthenticatedPrincipal(actor): AuthenticatedPrincipal,
                              Extension(ctx): Extension<RequestContext>| {
                            let engine = Arc::clone(&engine_read);
                            async move {
                                require_access_for_request(
                                    engine.as_ref(),
                                    &actor,
                                    Scope::Resource {
                                        kind: "tenant",
                                        id: "acme",
                                    },
                                    "orders:read",
                                    None,
                                    Some(ctx.correlation_id()),
                                    IamErrorPolicy::concealed(),
                                )
                                .await?;
                                Ok::<_, svrkit_axum::ApiError>("ok-read")
                            }
                        },
                    ),
                )
                .route(
                    "/orders/write",
                    get(
                        move |AuthenticatedPrincipal(actor): AuthenticatedPrincipal,
                              Extension(ctx): Extension<RequestContext>| {
                            let engine = Arc::clone(&engine_write);
                            async move {
                                require_access_for_request(
                                    engine.as_ref(),
                                    &actor,
                                    Scope::Resource {
                                        kind: "tenant",
                                        id: "acme",
                                    },
                                    "orders:write",
                                    None,
                                    Some(ctx.correlation_id()),
                                    IamErrorPolicy::concealed(),
                                )
                                .await?;
                                Ok::<_, svrkit_axum::ApiError>("ok-write")
                            }
                        },
                    ),
                )
                .layer(IdentityAuthLayer::from_authenticator(
                    opaque_auth,
                    IdentityAuthConfig::new(binding.clone()).with_clock(clock.clone()),
                )),
            ObservationConfig::default(),
        );

        // 1. Bearer opaque session allowed on orders:read
        let ok_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/orders/read")
                    .header("x-correlation-id", "corr-read-1")
                    .header(header::AUTHORIZATION, format!("Bearer {raw_opaque}"))
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("oneshot");
        assert_eq!(ok_resp.status(), StatusCode::OK);

        // 2. Cookie opaque session denied on orders:write with 403 no-store & audited correlation_id
        let deny_resp = app
            .oneshot(
                Request::builder()
                    .uri("/orders/write")
                    .header("x-correlation-id", "corr-write-1")
                    .header(header::COOKIE, format!("__Host-session={raw_opaque}"))
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("oneshot");
        assert_eq!(deny_resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            deny_resp.headers().get(header::CONTENT_TYPE),
            Some(&HeaderValue::from_static(PROBLEM_JSON_CONTENT_TYPE))
        );
        assert_eq!(
            deny_resp.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );
        let events = store
            .list_authz_events_for_actor("user-e2e-1", 10)
            .await
            .expect("audit events");
        assert_eq!(events.len(), 2);
        assert!(
            events
                .iter()
                .any(|(_, e)| e.correlation_id.as_deref() == Some("corr-write-1"))
        );

        // 3. SignedTokenAuthenticator verifies stateless HMAC token via Bearer
        let codec = SignedTokenCodec::new("svk", b"super-secret-signing-key-32bytes!".to_vec())
            .expect("codec");
        let signed_token = codec
            .encode(&SignedTokenClaims {
                sub: "user-e2e-1".to_owned(),
                sid: "signed-sid-1".to_owned(),
                kind: PrincipalKind::User,
                iss: "https://id.example".to_owned(),
                app: "orders-api".to_owned(),
                env: "prod".to_owned(),
                iat_ms: 15_000,
                exp_secs: 60,
            })
            .expect("encode signed token");
        let signed_auth = SignedTokenAuthenticator::new(
            codec,
            clock.clone(),
            TokenExtractionStrategy::bearer_only(),
        );
        let signed_app = Router::new()
            .route(
                "/me",
                get(
                    |AuthenticatedPrincipal(actor): AuthenticatedPrincipal| async move {
                        actor.id.as_str().to_owned()
                    },
                ),
            )
            .layer(IdentityAuthLayer::from_authenticator(
                signed_auth,
                IdentityAuthConfig::new(binding).with_clock(clock),
            ));
        let me_resp = signed_app
            .oneshot(
                Request::builder()
                    .uri("/me")
                    .header(header::AUTHORIZATION, format!("Bearer {signed_token}"))
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("oneshot");
        assert_eq!(me_resp.status(), StatusCode::OK);
        let body = to_bytes(me_resp.into_body(), 1024).await.expect("body");
        assert_eq!(body.as_ref(), b"user-e2e-1");
    }
}
