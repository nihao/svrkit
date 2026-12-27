//! Integration tests for `svrkit-iam`'s unified `AuthenticateLayer`, Axum error mapping,
//! extractors, and deterministic UUIDv7 access evaluation.

#![cfg(feature = "axum")]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode, header};
use axum::response::IntoResponse as _;
use axum::routing::get;
use svrkit_axum::headers::PROBLEM_JSON_CONTENT_TYPE;
use svrkit_core::{DeterministicIdGenerator, EpochMs, EpochSecs, ErrorKind};
use svrkit_http::ProblemPolicy;
use svrkit_iam::access::{
    AccessRequest, DenyReason, Grant, GrantRejectCause, GrantSource, PermissionLattice,
    PrincipalSnapshot, ScopeRef, SodConflictMatrix,
};
use svrkit_iam::account::{AccountError, AccountStatus};
use svrkit_iam::axum::{
    AuthLookupError, AuthLookupOutcome, AuthenticatedIdentity, AuthenticatedPrincipal,
    IamErrorPolicy, IdentityAuthConfig, IdentityAuthenticator, OpaqueSessionAuthenticator,
    OpaqueSessionLoader, OwnedIdentityFact, SignedTokenAuthenticator, SignedTokenClaims,
    TokenExtractionStrategy, account_error_to_api_error, account_error_to_error,
    authenticate_layer, deny_reason_to_api_error, deny_reason_to_error,
    evaluate_access_for_request, identity_reject_to_api_error, identity_reject_to_error,
    task_deny_reason_to_api_error, task_deny_reason_to_error, with_erased_identity_auth,
    with_identity_auth,
};
use svrkit_iam::credential::{SignedTokenCodec, hash_opaque_token};
use svrkit_iam::execution::TaskDenyReason;
use svrkit_iam::identity::{
    AccessSessionRecord, IdentityRejectReason, OwnedIdentityBinding, SessionRejectReason,
};
use svrkit_iam::principal::{Principal, PrincipalId, PrincipalKind, PrincipalSource};
use svrkit_runtime::clock::EpochClock;
use tower::ServiceExt as _;

async fn render_json(
    resp: axum::response::Response,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let bytes = to_bytes(resp.into_body(), 64 * 1024).await?;
    Ok(serde_json::from_slice(&bytes)?)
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
async fn iam_error_policy_and_access_mappings_cover_sod_and_concealment()
-> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(IamErrorPolicy::default(), IamErrorPolicy::concealed());
    assert!(IamErrorPolicy::default().conceals_auth_details());
    assert!(!IamErrorPolicy::detailed().conceals_auth_details());

    // 500 SnapshotPrincipalMismatch fails closed under both policies.
    for policy in [IamErrorPolicy::concealed(), IamErrorPolicy::detailed()] {
        let resp =
            deny_reason_to_api_error(DenyReason::SnapshotPrincipalMismatch, policy).into_response();
        assert_no_store_problem(&resp, StatusCode::INTERNAL_SERVER_ERROR);
        let json = render_json(resp).await?;
        assert_eq!(json.get("code"), Some(&serde_json::json!("INTERNAL_ERROR")));
        assert!(json.get("detail").is_none());
    }

    // SoD conflict -> 403 FORBIDDEN when concealed, 403 SOD_CONFLICT when detailed.
    let sod_concealed = deny_reason_to_error(DenyReason::SodConflict, IamErrorPolicy::concealed());
    assert_eq!(sod_concealed.kind(), ErrorKind::Forbidden);
    assert_eq!(sod_concealed.code(), "FORBIDDEN");

    let sod_detailed = deny_reason_to_error(DenyReason::SodConflict, IamErrorPolicy::detailed());
    assert_eq!(sod_detailed.kind(), ErrorKind::Forbidden);
    assert_eq!(sod_detailed.code(), "SOD_CONFLICT");

    let resp =
        task_deny_reason_to_api_error(TaskDenyReason::LeaseExpired, IamErrorPolicy::detailed())
            .into_response();
    assert_no_store_problem(&resp, StatusCode::FORBIDDEN);
    let json = render_json(resp).await?;
    assert_eq!(
        json.get("code"),
        Some(&serde_json::json!("TASK_LEASE_EXPIRED"))
    );

    assert_eq!(
        task_deny_reason_to_error(
            TaskDenyReason::Access(DenyReason::ActorGrant(GrantRejectCause::Expired)),
            IamErrorPolicy::detailed(),
        )
        .code(),
        "ACTOR_GRANT_EXPIRED"
    );
    Ok(())
}

#[tokio::test]
async fn identity_and_account_error_mappings_cover_iss_aud_and_custom_claims()
-> Result<(), Box<dyn std::error::Error>> {
    let reasons = [
        IdentityRejectReason::InvalidBinding,
        IdentityRejectReason::IssuerMismatch,
        IdentityRejectReason::AudienceMismatch,
        IdentityRejectReason::CustomClaimRejected,
        IdentityRejectReason::Session(SessionRejectReason::Expired),
        IdentityRejectReason::Session(SessionRejectReason::Revoked),
        IdentityRejectReason::Session(SessionRejectReason::ReplayDetected),
        IdentityRejectReason::InvalidPrincipalId,
    ];
    for reason in reasons {
        assert_eq!(
            identity_reject_to_error(reason, IamErrorPolicy::concealed()).code(),
            "UNAUTHENTICATED"
        );
        assert_eq!(
            identity_reject_to_error(reason, IamErrorPolicy::detailed()).code(),
            reason.reason_code()
        );
        let resp = identity_reject_to_api_error(reason, IamErrorPolicy::detailed()).into_response();
        assert_no_store_problem(&resp, StatusCode::UNAUTHORIZED);
        let json = render_json(resp).await?;
        assert_eq!(
            json.get("code"),
            Some(&serde_json::json!(reason.reason_code()))
        );
    }

    assert_eq!(
        account_error_to_error(
            AccountError::VersionConflict {
                expected: 1,
                actual: 2
            },
            IamErrorPolicy::concealed()
        )
        .kind(),
        ErrorKind::Conflict
    );
    let resp = account_error_to_api_error(
        AccountError::AccountInactive {
            status: AccountStatus::Disabled,
        },
        IamErrorPolicy::detailed(),
    )
    .into_response();
    assert_no_store_problem(&resp, StatusCode::UNAUTHORIZED);
    let json = render_json(resp).await?;
    assert_eq!(
        json.get("code"),
        Some(&serde_json::json!("ACCOUNT_INACTIVE"))
    );
    Ok(())
}

#[derive(Clone)]
struct HeaderAuth {
    calls: Arc<AtomicUsize>,
}

impl IdentityAuthenticator for HeaderAuth {
    async fn authenticate(&self, headers: &HeaderMap) -> AuthLookupOutcome {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let Ok(base_session) = AccessSessionRecord::try_new(
            "sess-100",
            "acct-42",
            EpochMs::from_millis(10_000),
            EpochMs::from_millis(40_000),
        ) else {
            return AuthLookupOutcome::Internal;
        };
        let valid = OwnedIdentityFact::new(
            Some(base_session.clone()),
            OwnedIdentityBinding::new("https://idp.example", "https://api.example"),
            PrincipalKind::User,
            PrincipalSource::OpaqueSession,
        );
        match headers.get("x-test-auth").and_then(|v| v.to_str().ok()) {
            Some("valid") => AuthLookupOutcome::Verified(valid),
            Some("bad-issuer") => AuthLookupOutcome::Verified(OwnedIdentityFact::new(
                Some(base_session),
                OwnedIdentityBinding::new("https://other.example", "https://api.example"),
                PrincipalKind::User,
                PrincipalSource::OpaqueSession,
            )),
            Some("bad-aud") => AuthLookupOutcome::Verified(OwnedIdentityFact::new(
                Some(base_session),
                OwnedIdentityBinding::new("https://idp.example", "https://wrong.example"),
                PrincipalKind::User,
                PrincipalSource::OpaqueSession,
            )),
            Some("revoked") => AuthLookupOutcome::Verified(
                valid.with_revocation_watermark(Some(EpochMs::from_millis(10_001))),
            ),
            Some("unavailable") => AuthLookupOutcome::ServiceUnavailable,
            Some("internal") => AuthLookupOutcome::Internal,
            _ => AuthLookupOutcome::Unauthenticated,
        }
    }
}

#[tokio::test]
async fn unified_authenticate_layer_runs_once_and_preserves_detailed_reasons()
-> Result<(), Box<dyn std::error::Error>> {
    let clock = EpochClock::fixed(EpochMs::from_millis(20_000));
    let binding = OwnedIdentityBinding::new("https://idp.example", "https://api.example");
    let calls = Arc::new(AtomicUsize::new(0));
    let auth = HeaderAuth {
        calls: Arc::clone(&calls),
    };

    let base_routes = Router::new().route(
        "/me",
        get(
            |AuthenticatedIdentity(id): AuthenticatedIdentity,
             AuthenticatedPrincipal(p): AuthenticatedPrincipal| async move {
                format!("{}:{}:{}", id.session_id(), p.id(), p.source().as_str())
            },
        ),
    );

    let detailed_app = with_identity_auth(
        base_routes.clone(),
        auth.clone(),
        IdentityAuthConfig::new(binding.clone())
            .with_clock(clock.clone())
            .with_error_policy(IamErrorPolicy::detailed())
            .with_problem_policy(ProblemPolicy::new("urn:test:problem:")),
    );

    let resp = detailed_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/me")
                .header("x-test-auth", "valid")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(calls.load(Ordering::Relaxed), 1);

    for (mode, expected_code) in [
        ("bad-issuer", "IDENTITY_ISSUER_MISMATCH"),
        ("bad-aud", "IDENTITY_AUDIENCE_MISMATCH"),
        ("revoked", "SESSION_REVOKED"),
    ] {
        let resp = detailed_app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/me")
                    .header("x-test-auth", mode)
                    .body(Body::empty())?,
            )
            .await?;
        assert_no_store_problem(&resp, StatusCode::UNAUTHORIZED);
        let json = render_json(resp).await?;
        assert_eq!(json.get("code"), Some(&serde_json::json!(expected_code)));
        assert_eq!(
            json.get("type"),
            Some(&serde_json::json!(format!(
                "urn:test:problem:{}",
                expected_code.to_ascii_lowercase()
            )))
        );
    }

    // Erased authenticator reuses the exact same AuthenticateLayer.
    let erased_app = with_erased_identity_auth(
        base_routes,
        Arc::new(auth),
        IdentityAuthConfig::new(binding).with_clock(clock),
    );
    let resp = erased_app
        .oneshot(
            Request::builder()
                .uri("/me")
                .header("x-test-auth", "bad-aud")
                .body(Body::empty())?,
        )
        .await?;
    assert_no_store_problem(&resp, StatusCode::UNAUTHORIZED);
    let json = render_json(resp).await?;
    assert_eq!(
        json.get("code"),
        Some(&serde_json::json!("UNAUTHENTICATED"))
    );
    Ok(())
}

#[derive(Clone)]
struct MapSessionLoader {
    sessions: Arc<BTreeMap<String, OwnedIdentityFact>>,
}

impl OpaqueSessionLoader for MapSessionLoader {
    async fn load_access_session(
        &self,
        access_token_hash: &str,
    ) -> Result<Option<OwnedIdentityFact>, AuthLookupError> {
        Ok(self.sessions.get(access_token_hash).cloned())
    }
}

#[tokio::test]
async fn opaque_loader_signed_token_and_uuidv7_access_eval_work_end_to_end()
-> Result<(), Box<dyn std::error::Error>> {
    let clock = EpochClock::fixed(EpochMs::from_millis(20_000));
    let binding = OwnedIdentityBinding::new("https://id.example", "https://orders.example");

    // 1. OpaqueSessionAuthenticator + detailed policy preserves SESSION_EXPIRED on clock advance.
    let raw_opaque = "opaque-secret-token-e2e";
    let mut map = BTreeMap::new();
    map.insert(
        hash_opaque_token(raw_opaque),
        OwnedIdentityFact::new(
            Some(AccessSessionRecord::try_new(
                "sess-op-1",
                "user-1",
                EpochMs::from_millis(10_000),
                EpochMs::from_millis(25_000),
            )?),
            binding.clone(),
            PrincipalKind::User,
            PrincipalSource::OpaqueSession,
        ),
    );
    let opaque_auth = OpaqueSessionAuthenticator::new(
        MapSessionLoader {
            sessions: Arc::new(map),
        },
        TokenExtractionStrategy::bearer_or_cookie("__Host-session"),
    );

    let app = Router::new()
        .route(
            "/ping",
            get(
                |AuthenticatedPrincipal(p): AuthenticatedPrincipal| async move {
                    p.id().as_str().to_owned()
                },
            ),
        )
        .layer(authenticate_layer(
            opaque_auth,
            IdentityAuthConfig::new(binding.clone())
                .with_clock(clock.clone())
                .with_error_policy(IamErrorPolicy::detailed()),
        ));

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/ping")
                .header(header::AUTHORIZATION, format!("Bearer {raw_opaque}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);

    assert!(clock.set(EpochMs::from_millis(25_000)));
    let resp_expired = app
        .oneshot(
            Request::builder()
                .uri("/ping")
                .header(header::AUTHORIZATION, format!("Bearer {raw_opaque}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_no_store_problem(&resp_expired, StatusCode::UNAUTHORIZED);
    let json = render_json(resp_expired).await?;
    assert_eq!(
        json.get("code"),
        Some(&serde_json::json!("SESSION_EXPIRED"))
    );

    // 2. SignedTokenAuthenticator with kid keyring & nbf/exp.
    let clock_sig = EpochClock::fixed(EpochMs::from_millis(100_000));
    let codec = SignedTokenCodec::with_active_key(
        "TOK1",
        "key-2026-01",
        b"signing-secret-32-bytes-long!!!!".to_vec(),
    )?
    .rotate_active_key("key-2026-02", b"rotated-secret-32-bytes-long!!!!".to_vec())?;
    let claims = SignedTokenClaims::new(
        "user-signed",
        "sid-signed",
        PrincipalKind::User,
        "https://id.example",
        "https://orders.example",
        EpochMs::from_millis(90_000),
        EpochSecs::from_secs(120),
    )
    .with_not_before(Some(EpochSecs::from_secs(95)));
    let signed_token = codec.encode(&claims)?;
    let sig_auth = SignedTokenAuthenticator::new(
        codec,
        clock_sig.clone(),
        TokenExtractionStrategy::bearer_only(),
    );
    let sig_app = with_identity_auth(
        Router::new().route(
            "/whoami",
            get(
                |AuthenticatedPrincipal(p): AuthenticatedPrincipal| async move {
                    p.id().as_str().to_owned()
                },
            ),
        ),
        sig_auth,
        IdentityAuthConfig::new(binding)
            .with_clock(clock_sig)
            .with_error_policy(IamErrorPolicy::detailed()),
    );
    let resp = sig_app
        .oneshot(
            Request::builder()
                .uri("/whoami")
                .header(header::AUTHORIZATION, format!("Bearer {signed_token}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);

    // 3. Deterministic UUIDv7 evaluate_access_for_request (zero process-local AtomicU64).
    let id_gen = DeterministicIdGenerator::new(99);
    let actor = Principal::new(
        PrincipalId::parse("user-1")?,
        PrincipalKind::User,
        PrincipalSource::OpaqueSession,
    );
    let org = ScopeRef::resource("org", "acme");
    let doc = ScopeRef::resource("doc", "d-1");
    let grants = [Grant::try_new(
        GrantSource::Role("editor"),
        org,
        &["doc.write"],
    )?];
    let lattice = PermissionLattice::builder()
        .imply_action("doc.write", "doc.read")?
        .build()?;
    let sod = SodConflictMatrix::builder()
        .forbid_role_pair("editor", "auditor")?
        .build();
    let ancestors = [org, doc];
    let req = AccessRequest::new(
        &actor,
        PrincipalSnapshot::new(actor.id(), &grants),
        doc,
        "doc.read",
    )
    .with_ancestors(&ancestors)
    .with_lattice(Some(&lattice))
    .with_sod(Some(&sod));

    let eval1 = evaluate_access_for_request(
        &req,
        &id_gen,
        &clock,
        Some("corr-1"),
        IamErrorPolicy::detailed(),
    );
    let eval2 = evaluate_access_for_request(
        &req,
        &id_gen,
        &clock,
        Some("corr-1"),
        IamErrorPolicy::detailed(),
    );
    assert!(eval1.is_allowed());
    assert_eq!(
        eval1.audit_event().event_id().as_uuid().get_version_num(),
        7
    );
    assert_ne!(
        eval1.audit_event().event_id(),
        eval2.audit_event().event_id()
    );
    Ok(())
}
