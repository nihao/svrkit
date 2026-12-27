#![cfg(feature = "axum")]
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "test suite assertions and helpers"
)]
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, Bytes, to_bytes};
use axum::extract::Extension;
use axum::http::{HeaderValue, Method, Request, StatusCode, Uri, Version, header};
use axum::response::{IntoResponse as _, Response};
use axum::routing::post;
use http_body_util::BodyExt as _;
use svrkit_axum::observation::{
    HEADER_CORRELATION_ID, HEADER_REQUEST_ID, ObservationConfig, with_observation,
};
use svrkit_axum::response::ProblemObservation;
use svrkit_axum::security::{SecurityAuditEvent, SecurityAuditKind, SecurityAuditSink};
use svrkit_core::{ApplicationError, DataIntegrityError, ErrorKind};
use svrkit_http::{OriginTlsPolicy, ProblemAlias, ProblemPolicy};
use svrkit_mcp_gateway::{
    AiRiskTier, BearerAuthError, BearerAuthPolicy, BearerVerificationRequest, BearerVerifier,
    DEFAULT_MAX_BODY_BYTES, DynBearerVerifier, ErrorCode, HUMAN_CONFIRMATION_REQUIRED_CODE,
    HUMAN_CONFIRMATION_REQUIRED_ERROR_CODE, JsonRpcErrorEnvelope, JsonRpcId, McpErrorPolicy,
    McpGatewayConfig, McpGatewayLayer, OriginPolicy, ProtectedResourceMetadata, ToolRiskRegistry,
    VerifiedBearerPrincipal, map_application_error_to_jsonrpc,
    map_application_error_to_jsonrpc_with_policy, protected_resource_metadata_router,
    with_mcp_gateway, with_mcp_gateway_verifier,
};
use tower::{ServiceBuilder, ServiceExt as _};

#[derive(Debug, Clone, PartialEq, Eq)]
struct TenantClaims {
    tenant_id: String,
    can_write: bool,
}

/// Test verifier demonstrating real token validation (token match + RFC 8707 resource check +
/// scope checks + attaching typed principal claims for downstream application authorization).
struct MockBearerVerifier {
    expected_resource: String,
    calls: AtomicUsize,
}

impl MockBearerVerifier {
    fn new(expected_resource: impl Into<String>) -> Self {
        Self {
            expected_resource: expected_resource.into(),
            calls: AtomicUsize::new(0),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl BearerVerifier for MockBearerVerifier {
    async fn verify(
        &self,
        req: BearerVerificationRequest<'_>,
    ) -> Result<VerifiedBearerPrincipal, BearerAuthError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if req.resource() != self.expected_resource {
            return Err(BearerAuthError::invalid_token("token audience mismatch"));
        }
        match req.token() {
            "valid-read-token" => Ok(VerifiedBearerPrincipal::new("user-reader")
                .with_scopes(["mcp:read"])
                .with_extra(TenantClaims {
                    tenant_id: "tenant-alpha".to_owned(),
                    can_write: false,
                })),
            "valid-admin-token" => Ok(VerifiedBearerPrincipal::new("user-admin")
                .with_scopes(["mcp:read", "mcp:write"])
                .with_extra(TenantClaims {
                    tenant_id: "tenant-alpha".to_owned(),
                    can_write: true,
                })),
            "low-scope-token" => Err(BearerAuthError::insufficient_scope("mcp:read mcp:write")),
            "unsafe-scope-token" => Err(BearerAuthError::insufficient_scope(
                "mcp:read\"\r\nX-Injected: 1",
            )),
            "forbidden-user-token" => Err(BearerAuthError::forbidden("account suspended")),
            "sk-live-unavailable-503" => Err(BearerAuthError::ServiceUnavailable),
            "sk-live-internal-500" => Err(BearerAuthError::Internal),
            _ => Err(BearerAuthError::invalid_token(
                "token signature verification failed",
            )),
        }
    }
}

#[derive(Default)]
struct RecordingAuditSink {
    events: Mutex<Vec<SecurityAuditEvent>>,
}

impl SecurityAuditSink for RecordingAuditSink {
    fn record(&self, event: &SecurityAuditEvent) {
        self.events
            .lock()
            .expect("audit mutex poisoned")
            .push(event.clone());
    }
}

fn path_resource_metadata() -> ProtectedResourceMetadata {
    ProtectedResourceMetadata::builder("https://api.example.com/v1/mcp")
        .with_authorization_server("https://auth.example.com")
        .with_scopes(["mcp:read", "mcp:write"])
        .with_resource_name("Streamable MCP Gateway")
        .build()
        .expect("valid test metadata")
}

fn build_verified_app(
    origin_policy: OriginPolicy,
    verifier: Arc<MockBearerVerifier>,
    audit: Option<Arc<RecordingAuditSink>>,
) -> Router {
    let metadata = path_resource_metadata();
    let mut cfg = McpGatewayConfig::new(
        &["api.example.com", "[::1]:8443"],
        origin_policy,
        metadata.clone(),
        BearerAuthPolicy::Verified(verifier),
    )
    .expect("valid test gateway config");
    if let Some(sink) = audit {
        cfg = cfg.with_audit_sink(sink);
    }

    // Inner MCP endpoint intentionally tries to set a cacheable Cache-Control header to prove
    // the gateway unconditionally enforces `Cache-Control: no-store`.
    let mcp_router = Router::new().route(
        "/v1/mcp",
        post(
            |Extension(principal): Extension<VerifiedBearerPrincipal>, body: Bytes| async move {
                let claims = principal.extra::<TenantClaims>().expect("tenant claims");
                let payload: serde_json::Value =
                    serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
                let action = payload["method"].as_str().unwrap_or("");
                // Real application-level authorization check on the verified principal:
                if action == "tools/call:delete" && !claims.can_write {
                    return svrkit_axum::response::ApiError::new(ApplicationError::forbidden(
                        "APP_WRITE_DENIED",
                        "Principal lacks write permission for this tenant",
                    ))
                    .into_response();
                }

                let mut resp = Response::new(Body::from(
                    serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": payload["id"],
                        "result": {
                            "subject": principal.subject(),
                            "tenant": claims.tenant_id,
                            "bytes": body.len()
                        }
                    })
                    .to_string(),
                ));
                resp.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
                resp.headers_mut().insert(
                    header::CACHE_CONTROL,
                    HeaderValue::from_static("public, max-age=3600"),
                );
                resp
            },
        )
        .get(
            |Extension(principal): Extension<VerifiedBearerPrincipal>| async move {
                let mut resp = Response::new(Body::from(format!(
                    "event: endpoint\ndata: {}\n\n",
                    principal.subject()
                )));
                resp.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("text/event-stream"),
                );
                resp
            },
        )
        .delete(
            |Extension(principal): Extension<VerifiedBearerPrincipal>| async move {
                let mut resp = Response::new(Body::empty());
                *resp.status_mut() = StatusCode::NO_CONTENT;
                resp.headers_mut().insert(
                    "x-closed-by",
                    HeaderValue::from_str(principal.subject()).expect("valid subject header"),
                );
                resp
            },
        ),
    );

    let combined = Router::new()
        .merge(protected_resource_metadata_router(metadata))
        .merge(with_mcp_gateway(mcp_router, cfg));

    with_observation(
        combined,
        ObservationConfig::new().with_problem_policy(ProblemPolicy::new("urn:mcp-test:problem:")),
    )
}

#[tokio::test]
async fn successful_streamable_http_transport_and_rfc9728_metadata_discovery() {
    let verifier = Arc::new(MockBearerVerifier::new("https://api.example.com/v1/mcp"));
    let app = build_verified_app(
        OriginPolicy::require_allowed(
            &["https://client.example.com"],
            OriginTlsPolicy::RequireHttps,
        )
        .unwrap(),
        Arc::clone(&verifier),
        None,
    );

    // 1. Public RFC 9728 discovery route for path-bearing resource (no Bearer token required)
    let meta_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/.well-known/oauth-protected-resource/v1/mcp")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(meta_resp.status(), StatusCode::OK);
    assert_eq!(
        meta_resp.headers().get(header::CONTENT_TYPE),
        Some(&HeaderValue::from_static("application/json"))
    );
    assert_eq!(
        meta_resp.headers().get(header::CACHE_CONTROL),
        Some(&HeaderValue::from_static("no-store"))
    );
    let meta_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(meta_resp.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(meta_json["resource"], "https://api.example.com/v1/mcp");
    assert_eq!(
        meta_json["authorization_servers"],
        serde_json::json!(["https://auth.example.com"])
    );
    assert_eq!(
        meta_json["bearer_methods_supported"],
        serde_json::json!(["header"])
    );
    assert_eq!(
        meta_json["scopes_supported"],
        serde_json::json!(["mcp:read", "mcp:write"])
    );

    // 2. Successful HTTP/1.1 POST with allowed Host, Origin, and verified Bearer token
    let rpc_body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list"
    })
    .to_string();
    let post_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/mcp")
                .header(header::HOST, "API.Example.COM")
                .header(header::ORIGIN, "https://client.example.com")
                .header(header::AUTHORIZATION, "Bearer valid-read-token")
                .header(header::CONTENT_TYPE, "application/json")
                .header(HEADER_CORRELATION_ID, "corr-mcp-ok")
                .body(Body::from(rpc_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(post_resp.status(), StatusCode::OK);
    // Gateway overwrote inner `public, max-age=3600` to `no-store`.
    assert_eq!(
        post_resp.headers().get(header::CACHE_CONTROL),
        Some(&HeaderValue::from_static("no-store"))
    );
    assert_eq!(
        post_resp.headers().get(HEADER_CORRELATION_ID),
        Some(&HeaderValue::from_static("corr-mcp-ok"))
    );
    let post_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(post_resp.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(post_json["result"]["subject"], "user-reader");
    assert_eq!(post_json["result"]["tenant"], "tenant-alpha");
    assert_eq!(verifier.call_count(), 1);

    // 3. Successful HTTP/2 GET (SSE) using :authority in URI without Host header
    let h2_uri: Uri = "https://[::1]:8443/v1/mcp".parse().unwrap();
    let get_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .version(Version::HTTP_2)
                .method(Method::GET)
                .uri(h2_uri)
                .header(header::ORIGIN, "https://client.example.com")
                .header(header::AUTHORIZATION, "Bearer valid-admin-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);
    assert_eq!(
        get_resp.headers().get(header::CACHE_CONTROL),
        Some(&HeaderValue::from_static("no-store"))
    );
    let sse_text =
        String::from_utf8(to_bytes(get_resp.into_body(), 4096).await.unwrap().to_vec()).unwrap();
    assert!(sse_text.contains("data: user-admin"));

    // 4. Successful DELETE session termination
    let del_resp = app
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/v1/mcp")
                .header(header::HOST, "api.example.com")
                .header(header::ORIGIN, "https://client.example.com")
                .header(header::AUTHORIZATION, "Bearer valid-admin-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_resp.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        del_resp.headers().get(header::CACHE_CONTROL),
        Some(&HeaderValue::from_static("no-store"))
    );
    assert_eq!(
        del_resp.headers().get("x-closed-by"),
        Some(&HeaderValue::from_static("user-admin"))
    );
}

#[tokio::test]
async fn cookie_requests_are_rejected_with_401_www_authenticate_before_verifier() {
    let verifier = Arc::new(MockBearerVerifier::new("https://api.example.com/v1/mcp"));
    let audit = Arc::new(RecordingAuditSink::default());
    let app = build_verified_app(
        OriginPolicy::allow_missing_validate_present(
            &["https://client.example.com"],
            OriginTlsPolicy::RequireHttps,
        )
        .unwrap(),
        Arc::clone(&verifier),
        Some(Arc::clone(&audit)),
    );

    let expected_www_auth = HeaderValue::from_static(
        r#"Bearer resource_metadata="https://api.example.com/.well-known/oauth-protected-resource/v1/mcp""#,
    );

    // Cookie only, Cookie + valid Bearer, and empty Cookie must ALL fail with 401 + WWW-Authenticate
    for req in [
        Request::builder()
            .method(Method::POST)
            .uri("/v1/mcp")
            .header(header::HOST, "api.example.com")
            .header(header::COOKIE, "session=abc")
            .body(Body::from("{}"))
            .unwrap(),
        Request::builder()
            .method(Method::POST)
            .uri("/v1/mcp")
            .header(header::HOST, "api.example.com")
            .header(header::COOKIE, "__Host-sid=xyz")
            .header(header::AUTHORIZATION, "Bearer valid-admin-token")
            .body(Body::from("{}"))
            .unwrap(),
        Request::builder()
            .method(Method::GET)
            .uri("/v1/mcp")
            .header(header::HOST, "api.example.com")
            .header(header::COOKIE, "")
            .body(Body::empty())
            .unwrap(),
    ] {
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            resp.headers().get(header::WWW_AUTHENTICATE),
            Some(&expected_www_auth)
        );
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE),
            Some(&HeaderValue::from_static("application/problem+json"))
        );
        let json: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(json["code"], "COOKIE_NOT_ALLOWED");
    }

    // Verifier must NEVER be invoked when Cookie is present.
    assert_eq!(verifier.call_count(), 0);
    assert_eq!(audit.events.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn host_and_http2_authority_validation_rejects_missing_duplicate_malformed_mismatched_unlisted()
 {
    let verifier = Arc::new(MockBearerVerifier::new("https://api.example.com/v1/mcp"));
    let app = build_verified_app(
        OriginPolicy::allow_missing_validate_present(
            &["https://client.example.com"],
            OriginTlsPolicy::RequireHttps,
        )
        .unwrap(),
        Arc::clone(&verifier),
        None,
    );

    // 1. Missing both Host and :authority
    let missing = Request::builder()
        .method(Method::POST)
        .uri("/v1/mcp")
        .header(header::AUTHORIZATION, "Bearer valid-admin-token")
        .body(Body::from("{}"))
        .unwrap();

    // 2. Duplicate Host header
    let duplicate = Request::builder()
        .method(Method::POST)
        .uri("/v1/mcp")
        .header(header::HOST, "api.example.com")
        .header(header::HOST, "api.example.com")
        .header(header::AUTHORIZATION, "Bearer valid-admin-token")
        .body(Body::from("{}"))
        .unwrap();

    // 3. Unlisted Host
    let unlisted = Request::builder()
        .method(Method::POST)
        .uri("/v1/mcp")
        .header(header::HOST, "evil.example.com")
        .header(header::AUTHORIZATION, "Bearer valid-admin-token")
        .body(Body::from("{}"))
        .unwrap();

    // 4. Malformed Host (userinfo)
    let malformed = Request::builder()
        .method(Method::POST)
        .uri("/v1/mcp")
        .header(header::HOST, "user@api.example.com")
        .header(header::AUTHORIZATION, "Bearer valid-admin-token")
        .body(Body::from("{}"))
        .unwrap();

    // 5. HTTP/2 :authority vs Host header mismatch (both individually allowed, but unequal!)
    let mismatched = Request::builder()
        .version(Version::HTTP_2)
        .method(Method::POST)
        .uri("https://[::1]:8443/v1/mcp")
        .header(header::HOST, "api.example.com")
        .header(header::AUTHORIZATION, "Bearer valid-admin-token")
        .body(Body::from("{}"))
        .unwrap();

    // 6. HTTP/2 :authority not in allowlist
    let bad_h2_auth = Request::builder()
        .version(Version::HTTP_2)
        .method(Method::POST)
        .uri("https://attacker.example.com/v1/mcp")
        .header(header::AUTHORIZATION, "Bearer valid-admin-token")
        .body(Body::from("{}"))
        .unwrap();

    for req in [
        missing,
        duplicate,
        unlisted,
        malformed,
        mismatched,
        bad_h2_auth,
    ] {
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );
        let json: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(json["code"], "HOST_NOT_ALLOWED");
    }

    assert_eq!(verifier.call_count(), 0);
}

#[tokio::test]
async fn origin_validation_handles_require_vs_allow_missing_duplicate_null_and_unlisted() {
    let verifier = Arc::new(MockBearerVerifier::new("https://api.example.com/v1/mcp"));
    let strict_app = build_verified_app(
        OriginPolicy::require_allowed(
            &["https://client.example.com"],
            OriginTlsPolicy::RequireHttps,
        )
        .unwrap(),
        Arc::clone(&verifier),
        None,
    );

    // Strict mode: missing Origin, duplicate Origin, null Origin, unlisted Origin all -> 403
    for req in [
        Request::builder()
            .method(Method::POST)
            .uri("/v1/mcp")
            .header(header::HOST, "api.example.com")
            .header(header::AUTHORIZATION, "Bearer valid-read-token")
            .body(Body::from("{}"))
            .unwrap(),
        Request::builder()
            .method(Method::POST)
            .uri("/v1/mcp")
            .header(header::HOST, "api.example.com")
            .header(header::ORIGIN, "https://client.example.com")
            .header(header::ORIGIN, "https://client.example.com")
            .header(header::AUTHORIZATION, "Bearer valid-read-token")
            .body(Body::from("{}"))
            .unwrap(),
        Request::builder()
            .method(Method::POST)
            .uri("/v1/mcp")
            .header(header::HOST, "api.example.com")
            .header(header::ORIGIN, "null")
            .header(header::AUTHORIZATION, "Bearer valid-read-token")
            .body(Body::from("{}"))
            .unwrap(),
        Request::builder()
            .method(Method::POST)
            .uri("/v1/mcp")
            .header(header::HOST, "api.example.com")
            .header(header::ORIGIN, "https://evil.example.com")
            .header(header::AUTHORIZATION, "Bearer valid-read-token")
            .body(Body::from("{}"))
            .unwrap(),
    ] {
        let resp = strict_app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );
        let json: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(json["code"], "ORIGIN_NOT_ALLOWED");
    }
    assert_eq!(verifier.call_count(), 0);

    // AllowMissingValidatePresent mode: missing Origin succeeds, present invalid/duplicate fails
    let non_browser_app = build_verified_app(
        OriginPolicy::allow_missing_validate_present(
            &["https://client.example.com"],
            OriginTlsPolicy::RequireHttps,
        )
        .unwrap(),
        Arc::clone(&verifier),
        None,
    );

    let ok_missing = non_browser_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/mcp")
                .header(header::HOST, "api.example.com")
                .header(header::AUTHORIZATION, "Bearer valid-read-token")
                .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_missing.status(), StatusCode::OK);
    assert_eq!(verifier.call_count(), 1);

    let bad_present = non_browser_app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/mcp")
                .header(header::HOST, "api.example.com")
                .header(header::ORIGIN, "https://evil.example.com")
                .header(header::AUTHORIZATION, "Bearer valid-read-token")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_present.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn bearer_auth_and_application_authorization_boundaries_are_enforced() {
    let verifier = Arc::new(MockBearerVerifier::new("https://api.example.com/v1/mcp"));
    let app = build_verified_app(
        OriginPolicy::allow_missing_validate_present::<&str>(&[], OriginTlsPolicy::RequireHttps)
            .unwrap(),
        Arc::clone(&verifier),
        None,
    );

    // 1. Missing Authorization -> 401 + WWW-Authenticate (verifier not called)
    let missing_auth = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/mcp")
                .header(header::HOST, "api.example.com")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_auth.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        missing_auth.headers().get(header::WWW_AUTHENTICATE),
        Some(&HeaderValue::from_static(
            r#"Bearer resource_metadata="https://api.example.com/.well-known/oauth-protected-resource/v1/mcp""#
        ))
    );
    assert_eq!(verifier.call_count(), 0);

    // 2. Arbitrary syntactically valid Bearer token is REJECTED by verifier (not header-only!)
    let forged = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/mcp")
                .header(header::HOST, "api.example.com")
                .header(header::AUTHORIZATION, "Bearer forged-but-valid-syntax")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forged.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        forged.headers().get(header::WWW_AUTHENTICATE),
        Some(&HeaderValue::from_static(
            r#"Bearer resource_metadata="https://api.example.com/.well-known/oauth-protected-resource/v1/mcp", error="invalid_token""#
        ))
    );
    assert_eq!(verifier.call_count(), 1);

    // 3. Duplicate or Basic Authorization header -> 401 invalid_token
    let dup_auth = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/mcp")
                .header(header::HOST, "api.example.com")
                .header(header::AUTHORIZATION, "Bearer valid-read-token")
                .header(header::AUTHORIZATION, "Bearer valid-admin-token")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dup_auth.status(), StatusCode::UNAUTHORIZED);

    // 4. InsufficientScope -> 403 + WWW-Authenticate with safe scope
    let low_scope = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/mcp")
                .header(header::HOST, "api.example.com")
                .header(header::AUTHORIZATION, "Bearer low-scope-token")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(low_scope.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        low_scope.headers().get(header::WWW_AUTHENTICATE),
        Some(&HeaderValue::from_static(
            r#"Bearer resource_metadata="https://api.example.com/.well-known/oauth-protected-resource/v1/mcp", error="insufficient_scope", scope="mcp:read mcp:write""#
        ))
    );

    // 5. Unsafe dynamic scope from verifier fails safe by omitting `scope` parameter (no header injection)
    let unsafe_scope = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/mcp")
                .header(header::HOST, "api.example.com")
                .header(header::AUTHORIZATION, "Bearer unsafe-scope-token")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unsafe_scope.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        unsafe_scope.headers().get(header::WWW_AUTHENTICATE),
        Some(&HeaderValue::from_static(
            r#"Bearer resource_metadata="https://api.example.com/.well-known/oauth-protected-resource/v1/mcp", error="insufficient_scope""#
        ))
    );

    // 6. Verifier Forbidden -> 403
    let forbidden = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/mcp")
                .header(header::HOST, "api.example.com")
                .header(header::AUTHORIZATION, "Bearer forbidden-user-token")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    // 7. Real application-level authorization: valid-read-token authenticates but inner app denies write
    let app_denied = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/mcp")
                .header(header::HOST, "api.example.com")
                .header(header::AUTHORIZATION, "Bearer valid-read-token")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":2,"method":"tools/call:delete"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(app_denied.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        app_denied.headers().get(header::CACHE_CONTROL),
        Some(&HeaderValue::from_static("no-store"))
    );
    let denied_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(app_denied.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(denied_json["code"], "APP_WRITE_DENIED");

    // 8. Admin token passes both BearerVerifier AND inner application authorization
    let app_allowed = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/mcp")
                .header(header::HOST, "api.example.com")
                .header(header::AUTHORIZATION, "Bearer valid-admin-token")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":3,"method":"tools/call:delete"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(app_allowed.status(), StatusCode::OK);
}

#[tokio::test]
async fn delegated_to_upstream_mode_documents_and_enforces_transport_only_boundary() {
    let metadata = path_resource_metadata();
    let cfg = McpGatewayConfig::new(
        &["api.example.com"],
        OriginPolicy::allow_missing_validate_present::<&str>(&[], OriginTlsPolicy::RequireHttps)
            .unwrap(),
        metadata,
        BearerAuthPolicy::DelegatedToUpstream,
    )
    .unwrap();

    // Inner service verifies it does NOT receive a VerifiedBearerPrincipal from the gateway
    // and enforces its own auth check.
    let inner = Router::new().route(
        "/v1/mcp",
        post(|req: Request<Body>| async move {
            assert!(
                req.extensions().get::<VerifiedBearerPrincipal>().is_none(),
                "DelegatedToUpstream must never fabricate a VerifiedBearerPrincipal"
            );
            if req.headers().get("x-upstream-auth").is_some() {
                StatusCode::OK.into_response()
            } else {
                StatusCode::UNAUTHORIZED.into_response()
            }
        }),
    );

    let app = with_mcp_gateway(inner, cfg);

    // Cookie is STILL rejected by gateway with 401 + WWW-Authenticate
    let cookie_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/mcp")
                .header(header::HOST, "api.example.com")
                .header(header::COOKIE, "sid=1")
                .header("x-upstream-auth", "verified")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cookie_resp.status(), StatusCode::UNAUTHORIZED);
    assert!(cookie_resp.headers().contains_key(header::WWW_AUTHENTICATE));

    // Request without Authorization reaches inner service (which enforces real auth -> 401)
    let unauth_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/mcp")
                .header(header::HOST, "api.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        unauth_resp.headers().get(header::CACHE_CONTROL),
        Some(&HeaderValue::from_static("no-store"))
    );

    // Request with an arbitrary Authorization: Bearer header is NOT auto-authenticated by the
    // gateway and still reaches the inner service without a fabricated VerifiedBearerPrincipal.
    let unverified_bearer_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/mcp")
                .header(header::HOST, "api.example.com")
                .header(header::AUTHORIZATION, "Bearer forged-upstream-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unverified_bearer_resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        unverified_bearer_resp.headers().get(header::CACHE_CONTROL),
        Some(&HeaderValue::from_static("no-store"))
    );

    // Upstream-authenticated request succeeds with Cache-Control: no-store enforced
    let ok_resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/mcp")
                .header(header::HOST, "api.example.com")
                .header("x-upstream-auth", "verified")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
    assert_eq!(
        ok_resp.headers().get(header::CACHE_CONTROL),
        Some(&HeaderValue::from_static("no-store"))
    );
}

fn chunked_body(chunks: Vec<Bytes>) -> Body {
    Body::new(ChunkedTestBody {
        chunks: chunks.into_iter(),
    })
}

struct ChunkedTestBody {
    chunks: std::vec::IntoIter<Bytes>,
}

impl http_body::Body for ChunkedTestBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        std::task::Poll::Ready(
            self.chunks
                .next()
                .map(|chunk| Ok(http_body::Frame::data(chunk))),
        )
    }
}

#[tokio::test]
async fn body_limit_enforces_256kib_default_on_content_length_and_chunked_streaming_bodies() {
    assert_eq!(DEFAULT_MAX_BODY_BYTES, 256 * 1024);
    let verifier = Arc::new(MockBearerVerifier::new("https://api.example.com/v1/mcp"));
    let app = build_verified_app(
        OriginPolicy::allow_missing_validate_present::<&str>(&[], OriginTlsPolicy::RequireHttps)
            .unwrap(),
        Arc::clone(&verifier),
        None,
    );

    // 1. Exact 256 KiB (262_144 bytes) JSON body succeeds!
    let prefix = r#"{"jsonrpc":"2.0","id":1,"method":"ping","pad":""#;
    let suffix = r#""}"#;
    let pad_len = DEFAULT_MAX_BODY_BYTES - prefix.len() - suffix.len();
    let exact_body = format!("{prefix}{}{suffix}", "a".repeat(pad_len));
    assert_eq!(exact_body.len(), DEFAULT_MAX_BODY_BYTES);

    let exact_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/mcp")
                .header(header::HOST, "api.example.com")
                .header(header::AUTHORIZATION, "Bearer valid-read-token")
                .header(header::CONTENT_LENGTH, exact_body.len().to_string())
                .body(Body::from(exact_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(exact_resp.status(), StatusCode::OK);
    assert_eq!(
        exact_resp.headers().get(header::CACHE_CONTROL),
        Some(&HeaderValue::from_static("no-store"))
    );

    // 2. Declared Content-Length = 256 KiB + 1 -> 413 Payload Too Large + no-store
    let declared_too_big = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/mcp")
                .header(header::HOST, "api.example.com")
                .header(header::AUTHORIZATION, "Bearer valid-read-token")
                .header(
                    header::CONTENT_LENGTH,
                    (DEFAULT_MAX_BODY_BYTES + 1).to_string(),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(declared_too_big.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        declared_too_big.headers().get(header::CACHE_CONTROL),
        Some(&HeaderValue::from_static("no-store"))
    );
    let json_cl: serde_json::Value =
        serde_json::from_slice(&to_bytes(declared_too_big.into_body(), 4096).await.unwrap())
            .unwrap();
    assert_eq!(json_cl["code"], "PAYLOAD_TOO_LARGE");

    // 3. Duplicate or invalid Content-Length -> 400 Bad Request + no-store
    for bad_cl_req in [
        Request::builder()
            .method(Method::POST)
            .uri("/v1/mcp")
            .header(header::HOST, "api.example.com")
            .header(header::AUTHORIZATION, "Bearer valid-read-token")
            .header(header::CONTENT_LENGTH, "10")
            .header(header::CONTENT_LENGTH, "10")
            .body(Body::empty())
            .unwrap(),
        Request::builder()
            .method(Method::POST)
            .uri("/v1/mcp")
            .header(header::HOST, "api.example.com")
            .header(header::AUTHORIZATION, "Bearer valid-read-token")
            .header(header::CONTENT_LENGTH, "not-a-number")
            .body(Body::empty())
            .unwrap(),
        Request::builder()
            .method(Method::POST)
            .uri("/v1/mcp")
            .header(header::HOST, "api.example.com")
            .header(header::AUTHORIZATION, "Bearer valid-read-token")
            .header(header::TRANSFER_ENCODING, "chunked")
            .header(header::CONTENT_LENGTH, "10")
            .body(Body::empty())
            .unwrap(),
    ] {
        let resp = app.clone().oneshot(bad_cl_req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );
    }

    // 4. Chunked / streaming body (no Content-Length) exceeding 256 KiB via Axum router -> 413
    let chunks_over = vec![
        Bytes::from(vec![b'x'; 128 * 1024]),
        Bytes::from(vec![b'y'; 128 * 1024]),
        Bytes::from_static(b"z"), // 256 KiB + 1 byte
    ];
    let chunked_resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/mcp")
                .header(header::HOST, "api.example.com")
                .header(header::AUTHORIZATION, "Bearer valid-read-token")
                .body(chunked_body(chunks_over))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(chunked_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        chunked_resp.headers().get(header::CACHE_CONTROL),
        Some(&HeaderValue::from_static("no-store"))
    );

    // 5. Direct Tower `McpGatewayLayer` with custom 64 KiB limit wrapping a raw service that
    // converts body errors to 500 MUST STILL normalize a chunked > 64 KiB body to 413!
    let raw_cfg = McpGatewayConfig::new(
        &["api.example.com"],
        OriginPolicy::allow_missing_validate_present::<&str>(&[], OriginTlsPolicy::RequireHttps)
            .unwrap(),
        path_resource_metadata(),
        BearerAuthPolicy::DelegatedToUpstream,
    )
    .unwrap()
    .with_max_body_bytes(64 * 1024)
    .unwrap();

    let raw_svc = ServiceBuilder::new()
        .layer(McpGatewayLayer::new(raw_cfg))
        .service_fn(|req: Request<Body>| async move {
            let res = req.into_body().collect().await;
            let resp = match res {
                Ok(collected) => Response::new(Body::from(collected.to_bytes())),
                Err(_) => {
                    let mut r = Response::new(Body::from("generic inner failure"));
                    *r.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
                    r
                }
            };
            Ok::<_, std::convert::Infallible>(resp)
        });

    let raw_chunked_resp = raw_svc
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/mcp")
                .header(header::HOST, "api.example.com")
                .body(chunked_body(vec![
                    Bytes::from(vec![b'a'; 40 * 1024]),
                    Bytes::from(vec![b'b'; 30 * 1024]),
                ]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(raw_chunked_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        raw_chunked_resp.headers().get(header::CACHE_CONTROL),
        Some(&HeaderValue::from_static("no-store"))
    );
    let raw_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(raw_chunked_resp.into_body(), 4096).await.unwrap())
            .unwrap();
    assert_eq!(raw_json["code"], "PAYLOAD_TOO_LARGE");
}

#[tokio::test]
async fn root_resource_metadata_router_config_limits_and_jsonrpc_mapping() {
    let root = ProtectedResourceMetadata::builder("https://mcp.example.com")
        .with_authorization_server("https://idp.example.com")
        .build()
        .unwrap();
    assert_eq!(
        root.well_known_path(),
        "/.well-known/oauth-protected-resource"
    );
    assert_eq!(
        root.resource_metadata_url(),
        "https://mcp.example.com/.well-known/oauth-protected-resource"
    );

    let router: Router = protected_resource_metadata_router(root.clone());
    let resp = router
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/.well-known/oauth-protected-resource")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(header::CACHE_CONTROL),
        Some(&HeaderValue::from_static("no-store"))
    );
    let body: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(body["resource"], "https://mcp.example.com");

    // Zero body limit is rejected at configuration time
    let cfg = McpGatewayConfig::new(
        &["mcp.example.com"],
        OriginPolicy::allow_missing_validate_present::<&str>(&[], OriginTlsPolicy::RequireHttps)
            .unwrap(),
        root,
        BearerAuthPolicy::DelegatedToUpstream,
    )
    .unwrap();
    assert!(cfg.with_max_body_bytes(0).is_err());

    let corrupt =
        ApplicationError::from(DataIntegrityError::new("sessions", "token_hash", "bad hex"));
    let rpc_err = map_application_error_to_jsonrpc(&corrupt);
    assert_eq!(rpc_err.code, ErrorCode::INTERNAL_ERROR);
    assert_eq!(rpc_err.message, "Internal error");
    assert_eq!(rpc_err.data, None);
}

#[tokio::test]
async fn error_policy_enforces_standard_jsonrpc_codes_mandatory_id_and_rfc9457_http_rejections() {
    let verifier = Arc::new(MockBearerVerifier::new("https://api.example.com/v1/mcp"));
    let metadata = path_resource_metadata();
    let policy = McpErrorPolicy::new()
        .with_public_message("MCP request rejected")
        .with_title_in_data(true)
        .with_internal_error_data("INTERNAL_ERROR", "Service temporarily unavailable")
        .with_cookie_rejection("UNAUTHENTICATED", "Unauthorized", Some("about:blank"));

    let cfg = McpGatewayConfig::new(
        &["api.example.com"],
        OriginPolicy::require_allowed(
            &["https://client.example.com"],
            OriginTlsPolicy::RequireHttps,
        )
        .unwrap(),
        metadata,
        BearerAuthPolicy::Verified(Arc::clone(&verifier) as Arc<dyn DynBearerVerifier>),
    )
    .unwrap()
    .with_error_policy(policy.clone());

    let inner = Router::new().route(
        "/v1/mcp",
        post(
            |Extension(principal): Extension<VerifiedBearerPrincipal>| async move {
                format!("ok:{}", principal.subject())
            },
        ),
    );
    let app = with_observation(
        with_mcp_gateway(inner, cfg),
        ObservationConfig::new().with_problem_policy(ProblemPolicy::new("urn:compat:problem:")),
    );

    // 1. Cookie rejection emits 401 UNAUTHENTICATED + type=about:blank + no-store + WWW-Authenticate
    let cookie_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/mcp")
                .header(header::HOST, "api.example.com")
                .header(header::ORIGIN, "https://client.example.com")
                .header(header::COOKIE, "sid=abc")
                .header(header::AUTHORIZATION, "Bearer valid-admin-token")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cookie_resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        cookie_resp.headers().get(header::CONTENT_TYPE),
        Some(&HeaderValue::from_static("application/problem+json"))
    );
    assert_eq!(
        cookie_resp.headers().get(header::CACHE_CONTROL),
        Some(&HeaderValue::from_static("no-store"))
    );
    assert_eq!(
        cookie_resp.headers().get(header::WWW_AUTHENTICATE),
        Some(&HeaderValue::from_static(
            r#"Bearer resource_metadata="https://api.example.com/.well-known/oauth-protected-resource/v1/mcp""#
        ))
    );
    let cookie_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(cookie_resp.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(cookie_json["status"], 401);
    assert_eq!(cookie_json["code"], "UNAUTHENTICATED");
    assert_eq!(cookie_json["title"], "Unauthorized");
    assert_eq!(cookie_json["type"], "about:blank");

    // 2. Origin rejection strictly emits HTTP 403 RFC 9457 Problem Details + Cache-Control: no-store
    for req in [
        Request::builder()
            .method(Method::POST)
            .uri("/v1/mcp")
            .header(header::HOST, "api.example.com")
            .header(header::ORIGIN, "https://evil.example.com")
            .header(header::AUTHORIZATION, "Bearer valid-admin-token")
            .body(Body::from("{}"))
            .unwrap(),
        Request::builder()
            .method(Method::POST)
            .uri("/v1/mcp")
            .header(header::HOST, "api.example.com")
            .header(header::ORIGIN, "https://client.example.com")
            .header(header::ORIGIN, "https://client.example.com")
            .header(header::AUTHORIZATION, "Bearer valid-admin-token")
            .body(Body::from("{}"))
            .unwrap(),
        Request::builder()
            .method(Method::POST)
            .uri("/v1/mcp")
            .header(header::HOST, "api.example.com")
            .header(header::AUTHORIZATION, "Bearer valid-admin-token")
            .body(Body::from("{}"))
            .unwrap(),
    ] {
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE),
            Some(&HeaderValue::from_static("application/problem+json"))
        );
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(body["status"], 403);
        assert_eq!(body["code"], "ORIGIN_NOT_ALLOWED");
    }

    assert_eq!(verifier.call_count(), 0);

    // 3. Valid request passes Bearer verification and succeeds with no-store
    let ok_resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/mcp")
                .header(header::HOST, "api.example.com")
                .header(header::ORIGIN, "https://client.example.com")
                .header(header::AUTHORIZATION, "Bearer valid-admin-token")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
    assert_eq!(
        to_bytes(ok_resp.into_body(), 256).await.unwrap().as_ref(),
        b"ok:user-admin"
    );

    // 4. Standard JSON-RPC 2.0 codes (-32600 / -32603 / -32601) + mandatory "id" envelope
    let auth_rpc = map_application_error_to_jsonrpc_with_policy(
        &ApplicationError::forbidden("DENIED", "Denied"),
        &policy,
    );
    assert_eq!(auth_rpc.code, ErrorCode::INVALID_REQUEST);
    assert_eq!(auth_rpc.message, "MCP request rejected");
    assert_eq!(auth_rpc.data.as_ref().unwrap()["title"], "Denied");

    let env = JsonRpcErrorEnvelope::from_application_error(
        JsonRpcId::Null,
        &ApplicationError::from(DataIntegrityError::new("items", "state", "secret-corrupt")),
        &policy,
    );
    let env_json: serde_json::Value = serde_json::from_slice(&env.to_json_bytes_lossy()).unwrap();
    assert_eq!(env_json["jsonrpc"], "2.0");
    assert_eq!(env_json["id"], serde_json::Value::Null);
    assert_eq!(env_json["error"]["code"], ErrorCode::INTERNAL_ERROR.0);
    assert_eq!(
        env_json["error"]["data"],
        serde_json::json!({
            "code": "INTERNAL_ERROR",
            "title": "Service temporarily unavailable",
        })
    );

    let unsupported = ApplicationError::unsupported_operation(
        "TOOL_METHOD_UNSUPPORTED",
        "Tool method is not supported",
    );
    let unsupported_rpc =
        svrkit_mcp_gateway::jsonrpc::map_application_error_to_jsonrpc(&unsupported);
    assert_eq!(unsupported_rpc.code, ErrorCode::METHOD_NOT_FOUND);
    assert_eq!(unsupported_rpc.data.as_ref().unwrap()["status"], 405);

    let ready = ApplicationError::service_not_ready("Service not ready").with_detail("db warming");
    let ready_custom =
        svrkit_mcp_gateway::jsonrpc::map_application_error_to_jsonrpc_with_policy(&ready, &policy);
    assert_eq!(ready_custom.code, ErrorCode::INTERNAL_ERROR);
    assert_eq!(
        ready_custom.data,
        Some(serde_json::json!({
            "code": "INTERNAL_ERROR",
            "title": "Service temporarily unavailable",
        }))
    );
}

#[tokio::test]
async fn bearer_verifier_5xx_faults_project_sanitized_rfc9457_with_audit_and_aliases() {
    const COMPAT_ALIASES: &[ProblemAlias] = &[ProblemAlias::new(
        "INTERNAL_ERROR",
        "service_fault",
        "Service temporarily unavailable",
    )];

    let verifier = Arc::new(MockBearerVerifier::new("https://api.example.com/v1/mcp"));
    let audit = Arc::new(RecordingAuditSink::default());
    let origin_policy =
        OriginPolicy::allow_missing_validate_present::<&str>(&[], OriginTlsPolicy::RequireHttps)
            .unwrap();
    let app = build_verified_app(
        origin_policy.clone(),
        Arc::clone(&verifier),
        Some(Arc::clone(&audit)),
    );

    let cases = [
        (
            "sk-live-unavailable-503",
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorKind::Unavailable,
            "corr-503-audit",
            "req-503-ext",
            "mcp_bearer_unavailable",
        ),
        (
            "sk-live-internal-500",
            StatusCode::INTERNAL_SERVER_ERROR,
            ErrorKind::Internal,
            "corr-500-fault",
            "req-500-ext",
            "mcp_bearer_internal_error",
        ),
    ];

    // 1. Observed router path: sanitized RFC 9457 503/500, no-store, no WWW-Authenticate, audit event
    for (token, expected_status, _, corr_id, req_id, _) in cases {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/mcp")
                    .header(header::HOST, "api.example.com")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .header(HEADER_CORRELATION_ID, corr_id)
                    .header(HEADER_REQUEST_ID, req_id)
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), expected_status);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE),
            Some(&HeaderValue::from_static("application/problem+json"))
        );
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );
        assert!(resp.headers().get(header::WWW_AUTHENTICATE).is_none());
        assert!(
            resp.headers()
                .values()
                .all(|v| !v.to_str().unwrap_or("").contains(token))
        );

        let raw =
            String::from_utf8(to_bytes(resp.into_body(), 4096).await.unwrap().to_vec()).unwrap();
        assert!(!raw.contains(token));
        assert!(!raw.contains("SERVICE_UNAVAILABLE"));
        let json: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "type": "urn:mcp-test:problem:internal_error",
                "title": "Internal Server Error",
                "status": expected_status.as_u16(),
                "code": "INTERNAL_ERROR",
                "correlationId": corr_id,
                "requestId": req_id,
            })
        );
    }

    {
        let events = audit.events.lock().unwrap();
        assert_eq!(events.len(), cases.len());
        for (event, (token, _, _, corr_id, _, audit_kind)) in events.iter().zip(cases) {
            assert_eq!(event.kind, SecurityAuditKind::Custom(audit_kind));
            assert_eq!(event.method, "POST");
            assert_eq!(event.path, "/v1/mcp");
            assert_eq!(event.correlation_id.as_deref(), Some(corr_id));
            assert!(!event.detail.contains(token));
        }
    }

    // 2. Direct Tower service path: existing ProblemPolicy aliases, ProblemObservation, handler never called
    let handler_calls = Arc::new(AtomicUsize::new(0));
    let calls_for_svc = Arc::clone(&handler_calls);
    let cfg = McpGatewayConfig::new(
        &["api.example.com"],
        origin_policy,
        path_resource_metadata(),
        BearerAuthPolicy::Verified(verifier),
    )
    .unwrap();
    let svc = ServiceBuilder::new()
        .layer(McpGatewayLayer::new(cfg))
        .service_fn(move |_req: Request<Body>| {
            let calls = Arc::clone(&calls_for_svc);
            async move {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok::<_, std::convert::Infallible>(StatusCode::OK.into_response())
            }
        });

    let aliased_policy = ProblemPolicy::new("urn:compat:problem:").with_aliases(COMPAT_ALIASES);

    for (token, expected_status, expected_kind, _, _, _) in cases {
        let mut req = Request::builder()
            .method(Method::POST)
            .uri("/v1/mcp")
            .header(header::HOST, "api.example.com")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        req.extensions_mut().insert(aliased_policy.clone());

        let resp = svc.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), expected_status);
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );
        assert!(resp.headers().get(header::WWW_AUTHENTICATE).is_none());

        let obs = resp
            .extensions()
            .get::<ProblemObservation>()
            .expect("ProblemObservation attached")
            .clone();
        assert_eq!(obs.status, expected_status.as_u16());
        assert_eq!(obs.kind, expected_kind);
        assert_eq!(obs.code, "service_fault");
        assert_eq!(obs.title, "Service temporarily unavailable");
        assert_eq!(obs.problem_type, "urn:compat:problem:service_fault");
        assert!(obs.is_server_error);
        assert!(!obs.is_corrupt_fact);
        assert!(!obs.safe_diagnostic.as_deref().unwrap_or("").contains(token));

        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(body["status"], expected_status.as_u16());
        assert_eq!(body["code"], "service_fault");
        assert_eq!(body["title"], "Service temporarily unavailable");
        assert_eq!(body["type"], "urn:compat:problem:service_fault");
        assert!(body.get("error").is_none());
        assert!(body.get("detail").is_none());
    }

    assert_eq!(handler_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn extension_injected_problem_policy_applies_uniformly_to_4xx_gateway_rejections() {
    let verifier = Arc::new(MockBearerVerifier::new("https://api.example.com/v1/mcp"));
    let cfg = McpGatewayConfig::new(
        &["api.example.com"],
        OriginPolicy::allow_missing_validate_present(
            &["https://app.example.com"],
            OriginTlsPolicy::RequireHttps,
        )
        .unwrap(),
        path_resource_metadata(),
        BearerAuthPolicy::Verified(verifier),
    )
    .unwrap()
    .with_max_body_bytes(16)
    .unwrap();

    let svc = tower::ServiceBuilder::new()
        .layer(McpGatewayLayer::new(cfg))
        .service_fn(|req: Request<Body>| async move {
            let _ = to_bytes(req.into_body(), 1024).await;
            Ok::<_, std::convert::Infallible>(StatusCode::OK.into_response())
        });

    let custom_policy = ProblemPolicy::new("urn:custom-ext:problem:");

    let test_cases = [
        (
            "bad-host",
            Request::builder()
                .method(Method::POST)
                .uri("/v1/mcp")
                .header(header::HOST, "evil.example.com")
                .body(Body::empty())
                .unwrap(),
            StatusCode::FORBIDDEN,
            "urn:custom-ext:problem:host_not_allowed",
        ),
        (
            "bad-origin",
            Request::builder()
                .method(Method::POST)
                .uri("/v1/mcp")
                .header(header::HOST, "api.example.com")
                .header(header::ORIGIN, "https://evil.example.com")
                .body(Body::empty())
                .unwrap(),
            StatusCode::FORBIDDEN,
            "urn:custom-ext:problem:origin_not_allowed",
        ),
        (
            "ambient-cookie",
            Request::builder()
                .method(Method::POST)
                .uri("/v1/mcp")
                .header(header::HOST, "api.example.com")
                .header(header::COOKIE, "__Host-sess=abc")
                .body(Body::empty())
                .unwrap(),
            StatusCode::UNAUTHORIZED,
            "urn:custom-ext:problem:cookie_not_allowed",
        ),
        (
            "missing-bearer",
            Request::builder()
                .method(Method::POST)
                .uri("/v1/mcp")
                .header(header::HOST, "api.example.com")
                .body(Body::empty())
                .unwrap(),
            StatusCode::UNAUTHORIZED,
            "urn:custom-ext:problem:bearer_token_required",
        ),
        (
            "oversized-body",
            Request::builder()
                .method(Method::POST)
                .uri("/v1/mcp")
                .header(header::HOST, "api.example.com")
                .header(header::AUTHORIZATION, "Bearer valid-read-token")
                .body(Body::from(vec![b'x'; 32]))
                .unwrap(),
            StatusCode::PAYLOAD_TOO_LARGE,
            "urn:custom-ext:problem:payload_too_large",
        ),
    ];

    for (label, mut req, expected_status, expected_type) in test_cases {
        req.extensions_mut().insert(custom_policy.clone());
        let resp = svc.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), expected_status, "case `{label}` status");
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(body["type"], expected_type, "case `{label}` problem type");
    }
}

#[tokio::test]
async fn static_generic_mcp_gateway_verifier_dispatches_without_dyn_erasure() {
    let verifier = Arc::new(MockBearerVerifier::new("https://api.example.com/v1/mcp"));
    let metadata = ProtectedResourceMetadata::builder("https://api.example.com/v1/mcp")
        .with_authorization_server("https://auth.example.com")
        .build()
        .unwrap();
    let config = McpGatewayConfig::new(
        &["api.example.com"],
        OriginPolicy::allow_missing_validate_present::<&str>(&[], OriginTlsPolicy::RequireHttps)
            .unwrap(),
        metadata,
        BearerAuthPolicy::DelegatedToUpstream,
    )
    .unwrap();

    let app = with_mcp_gateway_verifier(
        Router::new().route(
            "/v1/mcp",
            post(
                |Extension(principal): Extension<VerifiedBearerPrincipal>| async move {
                    (StatusCode::OK, principal.subject().to_owned())
                },
            ),
        ),
        config,
        Arc::clone(&verifier),
    );

    // Valid token -> 200 OK with principal injected by concrete AsyncBearerVerifier.
    let ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/mcp")
                .header(header::HOST, "api.example.com")
                .header(header::AUTHORIZATION, "Bearer valid-read-token")
                .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
    assert_eq!(
        ok.headers().get(header::CACHE_CONTROL),
        Some(&HeaderValue::from_static("no-store"))
    );
    assert_eq!(
        to_bytes(ok.into_body(), 256).await.unwrap(),
        Bytes::from_static(b"user-reader")
    );
    assert_eq!(verifier.call_count(), 1);

    // Missing token -> 401 without calling verifier.
    let missing = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/mcp")
                .header(header::HOST, "api.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(verifier.call_count(), 1);

    // Invalid token -> 401 with WWW-Authenticate + verifier invoked.
    let bad = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/mcp")
                .header(header::HOST, "api.example.com")
                .header(header::AUTHORIZATION, "Bearer invalid-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);
    assert!(bad.headers().contains_key(header::WWW_AUTHENTICATE));
    assert_eq!(verifier.call_count(), 2);
}

#[tokio::test]
async fn human_only_commit_tool_risk_guard_blocks_autonomous_calls_with_jsonrpc_id_and_audit() {
    let verifier = Arc::new(MockBearerVerifier::new("https://api.example.com/v1/mcp"));
    let audit = Arc::new(RecordingAuditSink::default());
    let inner_calls = Arc::new(AtomicUsize::new(0));
    let inner_calls_route = Arc::clone(&inner_calls);

    let registry = ToolRiskRegistry::new()
        .with_tool("ledger.balance", AiRiskTier::ReadOnly)
        .with_tool("draft.save", AiRiskTier::ReversibleWrite)
        .with_tool("order.cancel", AiRiskTier::HighImpactWrite)
        .with_tool("payout.commit", AiRiskTier::HumanOnlyCommit);

    let cfg = McpGatewayConfig::new(
        &["api.example.com"],
        OriginPolicy::allow_missing_validate_present::<&str>(&[], OriginTlsPolicy::RequireHttps)
            .unwrap(),
        path_resource_metadata(),
        BearerAuthPolicy::Verified(Arc::clone(&verifier) as Arc<dyn DynBearerVerifier>),
    )
    .unwrap()
    .with_tool_risk_registry(registry)
    .with_audit_sink(Arc::clone(&audit) as Arc<dyn SecurityAuditSink>)
    .with_max_body_bytes(4096)
    .unwrap();

    let inner = Router::new().route(
        "/v1/mcp",
        post(move |body: Bytes| {
            let calls = Arc::clone(&inner_calls_route);
            async move {
                calls.fetch_add(1, Ordering::SeqCst);
                let val: serde_json::Value =
                    serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
                let resp = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": val["id"],
                    "result": { "ok": true }
                });
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/json")],
                    resp.to_string(),
                )
            }
        }),
    );

    let app = with_observation(
        with_mcp_gateway(inner, cfg),
        ObservationConfig::new().with_problem_policy(ProblemPolicy::new("urn:mcp-risk:problem:")),
    );

    // 1. ReadOnly, ReversibleWrite, and HighImpactWrite calls pass through cleanly!
    for tool in ["ledger.balance", "draft.save", "order.cancel"] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/mcp")
                    .header(header::HOST, "api.example.com")
                    .header(header::AUTHORIZATION, "Bearer valid-admin-token")
                    .body(Body::from(
                        serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": "ok-1",
                            "method": "tools/call",
                            "params": { "name": tool, "arguments": {} }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "tool `{tool}` should pass");
    }
    assert_eq!(inner_calls.load(Ordering::SeqCst), 3);

    // 2. HumanOnlyCommit with string id -> 403 JSON-RPC 2.0 envelope echoing string "id" + audit!
    let blocked_str = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/mcp")
                .header(header::HOST, "api.example.com")
                .header(header::AUTHORIZATION, "Bearer valid-admin-token")
                .header(HEADER_CORRELATION_ID, "corr-risk-1")
                .body(Body::from(
                    serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": "call-str-9",
                        "method": "tools/call",
                        "params": { "name": "payout.commit", "arguments": { "amount": 10000 } }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blocked_str.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        blocked_str.headers().get(header::CONTENT_TYPE),
        Some(&HeaderValue::from_static("application/json"))
    );
    assert_eq!(
        blocked_str.headers().get(header::CACHE_CONTROL),
        Some(&HeaderValue::from_static("no-store"))
    );
    let body_str: serde_json::Value =
        serde_json::from_slice(&to_bytes(blocked_str.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(body_str["jsonrpc"], "2.0");
    assert_eq!(body_str["id"], "call-str-9");
    assert_eq!(
        body_str["error"]["code"],
        HUMAN_CONFIRMATION_REQUIRED_ERROR_CODE.0
    );
    assert_eq!(
        body_str["error"]["data"]["code"],
        HUMAN_CONFIRMATION_REQUIRED_CODE
    );
    assert_eq!(body_str["error"]["data"]["tier"], "human_only_commit");
    assert_eq!(body_str["error"]["data"]["tool"], "payout.commit");

    // 3. HumanOnlyCommit with missing id -> mandatory `"id": null` per JSON-RPC 2.0 §5!
    let blocked_null = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/mcp")
                .header(header::HOST, "api.example.com")
                .header(header::AUTHORIZATION, "Bearer valid-admin-token")
                .body(Body::from(
                    serde_json::json!({
                        "jsonrpc": "2.0",
                        "method": "tools/call",
                        "params": { "name": "payout.commit" }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blocked_null.status(), StatusCode::FORBIDDEN);
    let body_null: serde_json::Value =
        serde_json::from_slice(&to_bytes(blocked_null.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(body_null["jsonrpc"], "2.0");
    assert!(body_null.as_object().unwrap().contains_key("id"));
    assert_eq!(body_null["id"], serde_json::Value::Null);
    assert_eq!(
        body_null["error"]["data"]["code"],
        HUMAN_CONFIRMATION_REQUIRED_CODE
    );

    // 4. Inner handler was NEVER invoked for blocked HumanOnlyCommit calls, and 2 audit events emitted
    assert_eq!(inner_calls.load(Ordering::SeqCst), 3);
    {
        let events = audit.events.lock().unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(
            events[0].kind,
            SecurityAuditKind::Custom("mcp_human_only_commit_blocked")
        );
        assert_eq!(events[0].correlation_id.as_deref(), Some("corr-risk-1"));
        assert!(events[0].detail.contains("payout.commit"));
    }

    // 5. Oversized chunked body STILL triggers 413 Payload Too Large when tool risk registry is active!
    let over_resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/mcp")
                .header(header::HOST, "api.example.com")
                .header(header::AUTHORIZATION, "Bearer valid-admin-token")
                .body(chunked_body(vec![Bytes::from(vec![b'a'; 5000])]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(over_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
}
