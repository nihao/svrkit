//! Unit, adversarial DNS-rebinding/redirect, and `OutboundExchange` tests for `HttpClient`.

#![expect(clippy::indexing_slicing, reason = "unit test assertions")]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::outbound::OutboundUrlPolicy;
use bytes::Bytes;
use http::{HeaderMap, Method, Request, Response, StatusCode, header};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use serde_json::{Value, json};
use svrkit_core::runtime::cancel::CancellationToken;
use svrkit_core::{ApplicationError, BoxFuture, ErrorKind, SecretString};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::{Notify, mpsc};

use super::*;
use crate::url::HttpBaseUrl;

#[derive(Clone)]
struct StaticDnsResolver(Vec<SocketAddr>);

impl Resolve for StaticDnsResolver {
    fn resolve(&self, _name: Name) -> Resolving {
        let addrs = self.0.clone();
        Box::pin(async move {
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

struct MpscBodyStream(mpsc::Receiver<Result<Bytes, TransportError>>);

impl OutboundBodyStream for MpscBodyStream {
    fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<Bytes>, TransportError>> {
        Box::pin(async move {
            match self.0.recv().await {
                Some(Ok(bytes)) => Ok(Some(bytes)),
                Some(Err(err)) => Err(err),
                None => Ok(None),
            }
        })
    }
}

struct FnExchange<F>(F);

impl<F> OutboundExchange for FnExchange<F>
where
    F: Fn(Request<Bytes>) -> BoxFuture<'static, Result<ExchangeResponse, TransportError>>
        + Send
        + Sync,
{
    fn exchange(
        &self,
        request: Request<Bytes>,
    ) -> BoxFuture<'_, Result<ExchangeResponse, TransportError>> {
        (self.0)(request)
    }
}

#[test]
fn client_defaults_disable_proxy_and_redirects_and_redact_debug() {
    let cfg = HttpClientConfig::default();
    assert!(cfg.no_proxy);
    assert_eq!(cfg.max_redirects, 0);
    assert!(cfg.outbound_policy.is_none());
    assert!(cfg.root_ca_pems.is_empty());

    let client =
        HttpClient::new(cfg).expect("reqwest client builds cleanly without global CryptoProvider");

    let opts = RequestOptions::new()
        .with_bearer_token(SecretString::new("sk-live-secret-999"))
        .with_secret_header("x-goog-api-key", SecretString::new("AIza-secret"))
        .with_header("authorization", "Bearer raw-leak-check")
        .with_query_param("token", "query-secret-value");

    let dbg = format!("{client:?} {opts:?}");
    assert!(!dbg.contains("sk-live-secret-999"));
    assert!(!dbg.contains("AIza-secret"));
    assert!(!dbg.contains("raw-leak-check"));
    assert!(!dbg.contains("query-secret-value"));
    assert!(dbg.contains("[REDACTED]"));
}

#[test]
fn invalid_root_ca_pem_returns_tls_config_error() {
    let mut cfg = HttpClientConfig::default();
    cfg.root_ca_pems
        .push(b"not-a-valid-pem-certificate".to_vec());
    let err = HttpClient::new(cfg).expect_err("invalid PEM must fail");
    assert_eq!(err, TransportError::TlsConfig);
}

#[tokio::test]
async fn policy_dns_resolver_blocks_private_loopback_imds_cgnat_nat64_and_dual_records() {
    let policy = OutboundUrlPolicy::new().allow_host("rebind.public.example");
    let blocked_ips: &[IpAddr] = &[
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6("::ffff:127.0.0.1".parse().expect("v4-mapped")),
        IpAddr::V6("64:ff9b::127.0.0.1".parse().expect("nat64")),
        IpAddr::V6("fe80::1".parse().expect("link-local")),
        IpAddr::V6("fc00::1".parse().expect("ula")),
    ];

    for &ip in blocked_ips {
        let resolver = PolicyDnsResolver::with_resolver(
            StaticDnsResolver(vec![SocketAddr::new(ip, 443)]),
            policy.clone(),
        );
        let name: Name = "rebind.public.example".parse().expect("name");
        assert!(
            resolver.resolve(name).await.is_err(),
            "DNS resolver must reject disallowed IP {ip}"
        );
    }

    // Dual-record DNS rebinding (public IP + loopback IP) must fail closed.
    let dual = PolicyDnsResolver::with_resolver(
        StaticDnsResolver(vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
        ]),
        policy.clone(),
    );
    let name: Name = "rebind.public.example".parse().expect("name");
    assert!(dual.resolve(name).await.is_err());

    // Empty resolution must fail closed.
    let empty = PolicyDnsResolver::with_resolver(StaticDnsResolver(Vec::new()), policy.clone());
    let name: Name = "rebind.public.example".parse().expect("name");
    assert!(empty.resolve(name).await.is_err());

    // Public IPv4 & IPv6 succeed.
    let public = PolicyDnsResolver::with_resolver(
        StaticDnsResolver(vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443),
            SocketAddr::new(
                IpAddr::V6("2606:2800:220:1:248:1893:25c8:1946".parse().expect("v6")),
                443,
            ),
        ]),
        policy,
    );
    let name: Name = "rebind.public.example".parse().expect("name");
    let resolved: Vec<SocketAddr> = public
        .resolve(name)
        .await
        .expect("public IPs allowed")
        .collect();
    assert_eq!(resolved.len(), 2);
}

#[tokio::test]
async fn dns_rebinding_hostname_resolving_to_loopback_or_imds_is_blocked_before_connect() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);

    let server = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            hits_srv.fetch_add(1, Ordering::SeqCst);
            let mut buf = vec![0_u8; 512];
            let _ = stream.read(&mut buf).await;
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
            let _ = stream.shutdown().await;
        }
    });

    // Public-looking domain allowed by syntactic URL policy, but DNS rebinds it to 127.0.0.1!
    let strict_policy = OutboundUrlPolicy::new()
        .with_require_https(false)
        .allow_host("rebind.public.example");

    let cfg_loopback = HttpClientConfig {
        outbound_policy: Some(strict_policy.clone()),
        ..HttpClientConfig::default()
    };
    let client_loopback =
        HttpClient::with_dns_resolver(cfg_loopback, StaticDnsResolver(vec![addr])).expect("client");

    let url = HttpBaseUrl::parse(&format!(
        "http://rebind.public.example:{}/secret",
        addr.port()
    ))
    .expect("url");
    let err = client_loopback
        .get_text(&url, &RequestOptions::new())
        .await
        .expect_err("DNS rebinding to 127.0.0.1 must be blocked");
    assert_eq!(
        err,
        TransportError::Transport {
            kind: TransportFailureKind::Connect
        }
    );
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // DNS rebinding to cloud metadata IMDS 169.254.169.254 is blocked before connect.
    let cfg_imds = HttpClientConfig {
        outbound_policy: Some(strict_policy),
        ..HttpClientConfig::default()
    };
    let client_imds = HttpClient::with_dns_resolver(
        cfg_imds,
        StaticDnsResolver(vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            80,
        )]),
    )
    .expect("imds client");
    let imds_url =
        HttpBaseUrl::parse("http://rebind.public.example/latest/meta-data").expect("url");
    let imds_err = client_imds
        .get_text(&imds_url, &RequestOptions::new())
        .await
        .expect_err("DNS rebinding to 169.254.169.254 must be blocked");
    assert_eq!(
        imds_err,
        TransportError::Transport {
            kind: TransportFailureKind::Connect
        }
    );

    // Positive control: explicitly permitting loopback allows the resolved loopback socket.
    let relaxed_policy = OutboundUrlPolicy::new()
        .with_require_https(false)
        .with_deny_private_and_loopback(false)
        .allow_host("rebind.public.example");
    let cfg_allowed = HttpClientConfig {
        outbound_policy: Some(relaxed_policy),
        ..HttpClientConfig::default()
    };
    let client_allowed = HttpClient::with_dns_resolver(cfg_allowed, StaticDnsResolver(vec![addr]))
        .expect("allowed client");
    let body = client_allowed
        .get_text(&url, &RequestOptions::new())
        .await
        .expect("relaxed policy connects");
    assert_eq!(body, "ok");
    server.await.expect("server");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn reqwest_client_disables_http_redirects_by_default() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_server = Arc::clone(&hits);

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        hits_server.fetch_add(1, Ordering::SeqCst);
        let mut buf = vec![0_u8; 1024];
        let _ = stream.read(&mut buf).await;
        let resp = format!(
            "HTTP/1.1 302 Found\r\nLocation: http://{addr}/target\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.shutdown().await;
    });

    let client = HttpClient::with_defaults().expect("client");
    let url = HttpBaseUrl::parse(&format!("http://{addr}/start")).expect("url");
    let err = client
        .get_text(&url, &RequestOptions::new())
        .await
        .expect_err("302 must not be followed by default");
    assert_eq!(err, TransportError::HttpStatus { status: 302 });
    server.await.expect("server");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn bounded_redirects_block_imds_unapproved_hosts_and_protect_credentials_cross_origin() {
    // 1. Server redirecting to 169.254.169.254 and unapproved public host.
    let listener1 = TcpListener::bind("127.0.0.1:0").await.expect("bind1");
    let addr1 = listener1.local_addr().expect("addr1");
    let listener2 = TcpListener::bind("127.0.0.1:0").await.expect("bind2");
    let addr2 = listener2.local_addr().expect("addr2");
    let target_hits = Arc::new(AtomicUsize::new(0));
    let target_hits_srv = Arc::clone(&target_hits);

    let srv1 = tokio::spawn(async move {
        for idx in 0..4 {
            let (mut stream, _) = listener1.accept().await.expect("accept1");
            let mut buf = vec![0_u8; 1024];
            let _ = stream.read(&mut buf).await;
            let location = match idx {
                0 => "http://169.254.169.254/latest/meta-data".to_owned(),
                1 => "https://evil.unapproved.example/steal".to_owned(),
                _ => format!("http://{addr2}/final"),
            };
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });

    let srv2 = tokio::spawn(async move {
        let (mut stream, _) = listener2.accept().await.expect("accept2");
        target_hits_srv.fetch_add(1, Ordering::SeqCst);
        let mut buf = vec![0_u8; 2048];
        let n = stream.read(&mut buf).await.unwrap_or(0);
        let raw_req = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
        assert!(
            !raw_req.contains("authorization:"),
            "Authorization header must be stripped on cross-origin redirect: {raw_req}"
        );
        assert!(
            !raw_req.contains("bearer-secret-xyz"),
            "Bearer token must not leak cross-origin: {raw_req}"
        );
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nreached")
            .await;
        let _ = stream.shutdown().await;
    });

    let policy = OutboundUrlPolicy::new()
        .with_require_https(false)
        .with_deny_private_and_loopback(false)
        .allow_host("127.0.0.1");
    let redirect_cfg = HttpClientConfig {
        max_redirects: 3,
        outbound_policy: Some(policy),
        ..HttpClientConfig::default()
    };
    let client = HttpClient::new(redirect_cfg).expect("client");

    // Hop 0: 302 -> http://169.254.169.254/latest/meta-data must be blocked before connecting!
    let start_url = HttpBaseUrl::parse(&format!("http://{addr1}/imds")).expect("url");
    let imds_err = client
        .get_text(&start_url, &RequestOptions::new())
        .await
        .expect_err("redirect to IMDS must be rejected");
    assert_eq!(
        imds_err,
        TransportError::Transport {
            kind: TransportFailureKind::Redirect
        }
    );

    // Hop 1: 302 -> https://evil.unapproved.example/steal must be blocked before connecting!
    let unapproved_err = client
        .get_text(&start_url, &RequestOptions::new())
        .await
        .expect_err("redirect to unapproved host must be rejected");
    assert_eq!(
        unapproved_err,
        TransportError::Transport {
            kind: TransportFailureKind::Redirect
        }
    );

    // Hop 2: 302 -> allowed 127.0.0.1:addr2 (different port = cross-origin) strips Authorization.
    let body = client
        .get_text(
            &start_url,
            &RequestOptions::new().with_bearer_token(SecretString::new("bearer-secret-xyz")),
        )
        .await
        .expect("allowed redirect succeeds with stripped auth");
    assert_eq!(body, "reached");
    assert_eq!(target_hits.load(Ordering::SeqCst), 1);

    // Hop 3: 302 -> cross-origin with custom non-standard secret header (x-api-key) is blocked
    // so custom credentials can NEVER leak cross-origin!
    let custom_secret_err = client
        .get_text(
            &start_url,
            &RequestOptions::new()
                .with_secret_header("x-api-key", SecretString::new("custom-key-secret")),
        )
        .await
        .expect_err("cross-origin redirect with custom secret header must be blocked");
    assert_eq!(
        custom_secret_err,
        TransportError::Transport {
            kind: TransportFailureKind::Redirect
        }
    );
    assert_eq!(target_hits.load(Ordering::SeqCst), 1);

    srv1.await.expect("srv1");
    srv2.await.expect("srv2");
}

#[tokio::test(start_paused = true)]
async fn exchange_supports_streaming_timeouts_cancellation_and_outbound_policy() {
    let chunk2_gate = Arc::new(Notify::new());
    let gate_clone = Arc::clone(&chunk2_gate);
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_ref = Arc::clone(&hits);

    let exchange = FnExchange(
        move |req: Request<Bytes>| -> BoxFuture<'static, Result<ExchangeResponse, TransportError>> {
            let gate = Arc::clone(&gate_clone);
            let hits_ref = Arc::clone(&hits_ref);
            Box::pin(async move {
                hits_ref.fetch_add(1, Ordering::SeqCst);
                match (req.method().clone(), req.uri().path()) {
                    (Method::GET, "/items") => {
                        assert_eq!(
                            req.headers()
                                .get(header::AUTHORIZATION)
                                .and_then(|v| v.to_str().ok()),
                            Some("Bearer sk-demo")
                        );
                        assert_eq!(req.uri().query(), Some("page=2"));
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .body(Bytes::from_static(br#"{"ok":true,"items":[1,2]}"#))
                            .expect("resp");
                        Ok(ExchangeResponse::from_http(resp))
                    }
                    (Method::POST, "/stream") => {
                        let (tx, rx) = mpsc::channel(4);
                        tokio::spawn(async move {
                            let _ = tx.send(Ok(Bytes::from_static(b"chunk-1:"))).await;
                            gate.notified().await;
                            let _ = tx.send(Ok(Bytes::from_static(b"chunk-2"))).await;
                        });
                        Ok(ExchangeResponse::streaming(
                            StatusCode::OK,
                            HeaderMap::new(),
                            None,
                            MpscBodyStream(rx),
                        ))
                    }
                    (Method::GET, "/slow-first-byte") => {
                        tokio::time::sleep(Duration::from_secs(10)).await;
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .body(Bytes::from_static(b"late"))
                            .expect("resp");
                        Ok(ExchangeResponse::from_http(resp))
                    }
                    (Method::POST, "/slow-idle") => {
                        let (tx, rx) = mpsc::channel(4);
                        tokio::spawn(async move {
                            let _ = tx.send(Ok(Bytes::from_static(b"ok"))).await;
                            tokio::time::sleep(Duration::from_secs(10)).await;
                            let _ = tx.send(Ok(Bytes::from_static(b"late"))).await;
                        });
                        Ok(ExchangeResponse::streaming(
                            StatusCode::OK,
                            HeaderMap::new(),
                            None,
                            MpscBodyStream(rx),
                        ))
                    }
                    (Method::POST, "/trickle-wall") => {
                        let (tx, rx) = mpsc::channel(4);
                        tokio::spawn(async move {
                            for _ in 0..10 {
                                tokio::time::sleep(Duration::from_secs(1)).await;
                                if tx.send(Ok(Bytes::from_static(b"x"))).await.is_err() {
                                    break;
                                }
                            }
                        });
                        Ok(ExchangeResponse::streaming(
                            StatusCode::OK,
                            HeaderMap::new(),
                            None,
                            MpscBodyStream(rx),
                        ))
                    }
                    (Method::GET, "/too-big") => {
                        let (tx, rx) = mpsc::channel(4);
                        tokio::spawn(async move {
                            let _ = tx.send(Ok(Bytes::from_static(b"12345"))).await;
                            let _ = tx.send(Ok(Bytes::from_static(b"6789"))).await;
                        });
                        Ok(ExchangeResponse::streaming(
                            StatusCode::OK,
                            HeaderMap::new(),
                            None,
                            MpscBodyStream(rx),
                        ))
                    }
                    (Method::DELETE, "/raw") => {
                        let resp = Response::builder()
                            .status(StatusCode::CONFLICT)
                            .header("x-provider-sig", "sig-err-xyz")
                            .body(Bytes::from_static(br#"{"code":"ORDERPAID"}"#))
                            .expect("resp");
                        Ok(ExchangeResponse::from_http(resp))
                    }
                    _ => {
                        let resp = Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(Bytes::new())
                            .expect("resp");
                        Ok(ExchangeResponse::from_http(resp))
                    }
                }
            })
        },
    );

    let cfg = HttpClientConfig {
        first_byte_timeout: Duration::from_secs(2),
        chunk_idle_timeout: Duration::from_secs(3),
        total_wall_timeout: Duration::from_secs(5),
        max_response_bytes: 1024,
        outbound_policy: Some(OutboundUrlPolicy::new().allow_host("api.allowed.example")),
        ..HttpClientConfig::default()
    };
    let client = HttpClient::from_exchange(cfg, exchange);

    // 1. OutboundUrlPolicy rejects unapproved host without invoking exchange.
    let blocked_url = HttpBaseUrl::parse("https://evil.blocked.example/items").expect("url");
    let err = client
        .get::<Value>(&blocked_url, &RequestOptions::new())
        .await
        .expect_err("policy must reject");
    assert!(matches!(err, TransportError::OutboundPolicyDenied { .. }));
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    let app_err: ApplicationError = err.into();
    assert_eq!(app_err.kind(), ErrorKind::Internal);

    // 2. Pre-cancelled token never invokes exchange.
    let pre = CancellationToken::new();
    pre.cancel();
    let ok_url = HttpBaseUrl::parse("https://api.allowed.example/items").expect("url");
    assert_eq!(
        client
            .get_text(&ok_url, &RequestOptions::new().with_cancel_token(pre))
            .await,
        Err(TransportError::Cancelled)
    );
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // 3. GET with bearer token + query.
    let val: Value = client
        .get(
            &ok_url,
            &RequestOptions::new()
                .with_bearer_token(SecretString::new("sk-demo"))
                .with_query_param("page", "2"),
        )
        .await
        .expect("get");
    assert_eq!(val, json!({ "ok": true, "items": [1, 2] }));

    // 4. True incremental streaming: chunk-1 arrives before chunk-2 is released.
    let stream_url = HttpBaseUrl::parse("https://api.allowed.example/stream").expect("url");
    let mut stream = client
        .post_json_stream(&stream_url, &json!({}), &RequestOptions::new())
        .await
        .expect("stream");
    assert_eq!(
        stream.next_chunk().await.expect("c1").as_deref(),
        Some(&b"chunk-1:"[..])
    );
    chunk2_gate.notify_one();
    assert_eq!(
        stream.next_chunk().await.expect("c2").as_deref(),
        Some(&b"chunk-2"[..])
    );
    assert_eq!(stream.next_chunk().await.expect("eof"), None);

    // 5. Three-tier timeouts: first-byte, chunk-idle, total-wall.
    let fb_url = HttpBaseUrl::parse("https://api.allowed.example/slow-first-byte").expect("url");
    assert_eq!(
        client.get_text(&fb_url, &RequestOptions::new()).await,
        Err(TransportError::FirstByteTimeout {
            timeout: Duration::from_secs(2)
        })
    );

    let idle_url = HttpBaseUrl::parse("https://api.allowed.example/slow-idle").expect("url");
    let mut idle = client
        .post_json_stream(&idle_url, &json!({}), &RequestOptions::new())
        .await
        .expect("idle stream");
    assert_eq!(
        idle.next_chunk().await.expect("ok").as_deref(),
        Some(&b"ok"[..])
    );
    assert_eq!(
        idle.next_chunk().await,
        Err(TransportError::ChunkIdleTimeout {
            timeout: Duration::from_secs(3)
        })
    );

    let wall_url = HttpBaseUrl::parse("https://api.allowed.example/trickle-wall").expect("url");
    assert_eq!(
        client
            .post_json_text(&wall_url, &json!({}), &RequestOptions::new())
            .await,
        Err(TransportError::TotalWallTimeout {
            timeout: Duration::from_secs(5)
        })
    );

    // 6. Max response bytes enforcement.
    let big_url = HttpBaseUrl::parse("https://api.allowed.example/too-big").expect("url");
    assert_eq!(
        client
            .get_text(&big_url, &RequestOptions::new().with_max_response_bytes(8))
            .await,
        Err(TransportError::ResponseTooLarge { max_bytes: 8 })
    );

    // 7. send_raw with standard http::Method preserves non-2xx status, headers, and body.
    let raw_url = HttpBaseUrl::parse("https://api.allowed.example/raw").expect("url");
    let raw = client
        .send_raw(Method::DELETE, &raw_url, None, &RequestOptions::new())
        .await
        .expect("send_raw");
    assert_eq!(raw.status(), 409);
    assert_eq!(raw.header("X-Provider-Sig"), Some("sig-err-xyz"));
    let parsed: Value = raw.json().expect("json");
    assert_eq!(parsed["code"], "ORDERPAID");
}

#[test]
fn transport_error_into_application_error_preserves_phase_retry_snapshot() {
    use svrkit_core::{ApplicationError, CommitPhase, RetryClass, SafeDiagnosticError as _};

    let bad_400: ApplicationError = TransportError::HttpStatus { status: 400 }.into();
    assert_eq!(
        bad_400.retry_class(CommitPhase::BeforeCommit),
        RetryClass::Permanent
    );
    assert_eq!(
        bad_400.retry_class(CommitPhase::DuringCommit),
        RetryClass::Permanent
    );

    let too_large: ApplicationError = TransportError::ResponseTooLarge { max_bytes: 1024 }.into();
    assert_eq!(
        too_large.retry_class(CommitPhase::BeforeCommit),
        RetryClass::Permanent
    );

    let cancelled: ApplicationError = TransportError::Cancelled.into();
    assert_eq!(
        cancelled.retry_class(CommitPhase::BeforeCommit),
        RetryClass::Permanent
    );

    let status_503: ApplicationError = TransportError::HttpStatus { status: 503 }.into();
    assert_eq!(
        status_503.retry_class(CommitPhase::BeforeCommit),
        RetryClass::Transient
    );
    assert_eq!(
        status_503.retry_class(CommitPhase::DuringCommit),
        RetryClass::Transient
    );

    let status_504: ApplicationError = TransportError::HttpStatus { status: 504 }.into();
    assert_eq!(
        status_504.retry_class(CommitPhase::BeforeCommit),
        RetryClass::Transient
    );
    assert_eq!(
        status_504.retry_class(CommitPhase::DuringCommit),
        RetryClass::UnknownOutcome
    );
}

#[test]
fn http_client_new_and_try_from_exchange_reject_zero_timeouts_and_zero_max_bytes() {
    use svrkit_core::config::{ConfigIssues, ValidateConfig as _};

    let bad_configs = [
        HttpClientConfig {
            connect_timeout: Duration::ZERO,
            ..HttpClientConfig::default()
        },
        HttpClientConfig {
            first_byte_timeout: Duration::ZERO,
            ..HttpClientConfig::default()
        },
        HttpClientConfig {
            chunk_idle_timeout: Duration::ZERO,
            ..HttpClientConfig::default()
        },
        HttpClientConfig {
            total_wall_timeout: Duration::ZERO,
            ..HttpClientConfig::default()
        },
        HttpClientConfig {
            max_response_bytes: 0,
            ..HttpClientConfig::default()
        },
    ];

    for bad in bad_configs {
        let mut issues = ConfigIssues::new();
        bad.validate(&mut issues);
        assert!(!issues.is_empty(), "ValidateConfig must flag {bad:?}");

        let new_err = HttpClient::new(bad.clone()).expect_err("HttpClient::new must reject");
        assert!(matches!(new_err, TransportError::InvalidConfig { .. }));

        let ex_err = HttpClient::try_from_exchange(
            bad.clone(),
            FnExchange(
                |_req: Request<Bytes>| -> BoxFuture<'static, Result<ExchangeResponse, TransportError>> {
                    Box::pin(async {
                        Ok(ExchangeResponse::from_http(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Bytes::new())
                                .expect("resp"),
                        ))
                    })
                },
            ),
        )
        .expect_err("try_from_exchange must reject");
        assert!(matches!(ex_err, TransportError::InvalidConfig { .. }));

        let resolver_err =
            HttpClient::with_dns_resolver(bad, StaticDnsResolver(Vec::new())).expect_err("reject");
        assert!(matches!(resolver_err, TransportError::InvalidConfig { .. }));
    }
}

#[tokio::test]
async fn send_stream_raw_streams_incrementally_preserves_non_2xx_and_drops_early() {
    let chunk2_gate = Arc::new(Notify::new());
    let gate_clone = Arc::clone(&chunk2_gate);
    let dropped_tx_closed = Arc::new(Notify::new());
    let dropped_clone = Arc::clone(&dropped_tx_closed);

    let exchange = FnExchange(
        move |req: Request<Bytes>| -> BoxFuture<'static, Result<ExchangeResponse, TransportError>> {
            let gate = Arc::clone(&gate_clone);
            let dropped = Arc::clone(&dropped_clone);
            Box::pin(async move {
                match (req.method().clone(), req.uri().path()) {
                    (Method::GET, "/chunks") => {
                        let (tx, rx) = mpsc::channel(1);
                        tokio::spawn(async move {
                            let _ = tx.send(Ok(Bytes::from_static(b"part-1:"))).await;
                            gate.notified().await;
                            let _ = tx.send(Ok(Bytes::from_static(b"part-2"))).await;
                        });
                        let mut headers = HeaderMap::new();
                        headers.insert(header::ETAG, "\"etag-1\"".parse().expect("hdr"));
                        Ok(ExchangeResponse::streaming(
                            StatusCode::OK,
                            headers,
                            Some(13),
                            MpscBodyStream(rx),
                        ))
                    }
                    (Method::GET, "/drop-early") => {
                        let (tx, rx) = mpsc::channel(1);
                        tokio::spawn(async move {
                            let _ = tx.send(Ok(Bytes::from_static(b"first"))).await;
                            tx.closed().await;
                            dropped.notify_one();
                        });
                        Ok(ExchangeResponse::streaming(
                            StatusCode::OK,
                            HeaderMap::new(),
                            None,
                            MpscBodyStream(rx),
                        ))
                    }
                    _ => {
                        let resp = Response::builder()
                            .status(StatusCode::FORBIDDEN)
                            .header("x-err", "denied")
                            .body(Bytes::from_static(
                                b"<Error><Code>AccessDenied</Code></Error>",
                            ))
                            .expect("resp");
                        Ok(ExchangeResponse::from_http(resp))
                    }
                }
            })
        },
    );

    let client = HttpClient::try_from_exchange(HttpClientConfig::default(), exchange)
        .expect("valid exchange client");

    // 1. Incremental GET streaming: first chunk arrives before chunk2_gate is notified.
    let url = HttpBaseUrl::parse("https://api.example.com/chunks").expect("url");
    let mut stream = client
        .send_stream_raw(Method::GET, &url, None, &RequestOptions::new())
        .await
        .expect("stream");
    assert_eq!(stream.status(), 200);
    assert!(stream.is_success());
    assert_eq!(stream.header("etag"), Some("\"etag-1\""));
    assert_eq!(
        stream.next_chunk().await.expect("c1").as_deref(),
        Some(&b"part-1:"[..])
    );
    chunk2_gate.notify_one();
    assert_eq!(
        stream.next_chunk().await.expect("c2").as_deref(),
        Some(&b"part-2"[..])
    );
    assert_eq!(stream.next_chunk().await.expect("eof"), None);

    // 2. Dropping StreamResponse mid-stream closes underlying receiver promptly.
    let drop_url = HttpBaseUrl::parse("https://api.example.com/drop-early").expect("url");
    let mut early = client
        .send_stream_raw(Method::GET, &drop_url, None, &RequestOptions::new())
        .await
        .expect("early stream");
    assert_eq!(
        early.next_chunk().await.expect("first").as_deref(),
        Some(&b"first"[..])
    );
    drop(early);
    tokio::time::timeout(Duration::from_secs(1), dropped_tx_closed.notified())
        .await
        .expect("dropping StreamResponse must close upstream channel");

    // 3. Non-2xx response with Content-Length > max_response_bytes still yields status/headers
    //    via send_stream_raw while incremental reads remain strictly bounded by max_response_bytes.
    let err_url = HttpBaseUrl::parse("https://api.example.com/forbidden").expect("url");
    let err_stream = client
        .send_stream_raw(
            Method::GET,
            &err_url,
            None,
            &RequestOptions::new().with_max_response_bytes(16),
        )
        .await
        .expect("non-2xx stream must expose status even when Content-Length > max_response_bytes");
    assert_eq!(err_stream.status(), 403);
    assert!(!err_stream.is_success());
    assert_eq!(err_stream.header("x-err"), Some("denied"));
    assert_eq!(
        err_stream.into_raw_parts().await,
        Err(TransportError::ResponseTooLarge { max_bytes: 16 })
    );

    let err_stream_full = client
        .send_stream_raw(Method::GET, &err_url, None, &RequestOptions::new())
        .await
        .expect("non-2xx stream");
    let (status, _headers, body) = err_stream_full.into_raw_parts().await.expect("raw parts");
    assert_eq!(status, 403);
    assert!(body.starts_with(b"<Error><Code>AccessDenied</Code>"));
}

#[tokio::test]
async fn same_origin_redirect_client_preserves_custom_dns_resolver() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let resolver_calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = Arc::clone(&resolver_calls);

    #[derive(Clone)]
    struct CountingDnsResolver {
        addrs: Vec<SocketAddr>,
        calls: Arc<AtomicUsize>,
    }

    impl Resolve for CountingDnsResolver {
        fn resolve(&self, _name: Name) -> Resolving {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let addrs = self.addrs.clone();
            Box::pin(async move {
                let iter: Addrs = Box::new(addrs.into_iter());
                Ok(iter)
            })
        }
    }

    let server = tokio::spawn(async move {
        for idx in 0..2 {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut buf = vec![0_u8; 1024];
            let _ = stream.read(&mut buf).await;
            let resp = if idx == 0 {
                format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://custom.dns.test:{}/final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    addr.port()
                )
            } else {
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_owned()
            };
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });

    let policy = OutboundUrlPolicy::new()
        .with_require_https(false)
        .with_deny_private_and_loopback(false)
        .allow_host("custom.dns.test");
    let cfg = HttpClientConfig {
        max_redirects: 2,
        outbound_policy: Some(policy),
        ..HttpClientConfig::default()
    };
    let client = HttpClient::with_dns_resolver(
        cfg,
        CountingDnsResolver {
            addrs: vec![addr],
            calls: calls_ref,
        },
    )
    .expect("client");

    // Custom credential header forces the lazily constructed `same_origin_client` path.
    // Because `custom.dns.test` does not exist in real DNS, succeeding proves the custom
    // DNS resolver was preserved on the same-origin redirect client!
    let url =
        HttpBaseUrl::parse(&format!("http://custom.dns.test:{}/start", addr.port())).expect("url");
    let body = client
        .get_text(
            &url,
            &RequestOptions::new().with_secret_header("x-api-key", SecretString::new("k-secret")),
        )
        .await
        .expect("same-origin redirect must use preserved custom DNS resolver");
    assert_eq!(body, "ok");
    assert!(resolver_calls.load(Ordering::SeqCst) >= 1);
    server.await.expect("server");
}
