#![expect(clippy::indexing_slicing, reason = "test suite assertions and helpers")]
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use svrkit_core::runtime::clock::EpochClock;
use svrkit_core::runtime::lifecycle::Lifecycle;
use svrkit_core::runtime::readiness::{ProbeSpec, ReadinessRegistry};
use svrkit_core::{EpochMs, SecretString};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::storage::{
    ObjectStorage, PutOptions, StorageConcurrency, StorageError, get_content_addressed,
    put_content_addressed,
};
use crate::{
    ByteRange, ListObjectsOptions, ObjectKey, RangeError, S3AddressingStyle, Sha256Digest,
    SigV4Method,
};

use super::*;

const MOCK_AK: &str = "AKIA_MOCK_KEY_12345";
const MOCK_SK: &str = "SUPER_SECRET_MOCK_S3_KEY_987654321";
const MOCK_REGION: &str = "us-east-1";
const MOCK_BUCKET: &str = "test-bucket";

#[derive(Clone, Default)]
enum RangeFault {
    #[default]
    None,
    Return200FullBody,
    WrongContentRange,
    TruncatedBody,
    ExtraBytesBody,
}

type MockObjectMap = HashMap<String, (Vec<u8>, Option<String>)>;

#[derive(Default)]
struct MockS3State {
    objects: Mutex<MockObjectMap>,
    force_redirect: AtomicBool,
    unhealthy_bucket: AtomicBool,
    corrupt_get: AtomicBool,
    force_500_with_sensitive_body: AtomicBool,
    range_fault: Mutex<RangeFault>,
    get_delay_ms: AtomicUsize,
    active_gets: AtomicUsize,
    max_concurrent_gets_observed: AtomicUsize,
    requests_seen: AtomicUsize,
}

struct MockS3Server {
    endpoint: String,
    state: Arc<MockS3State>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for MockS3Server {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn spawn_mock_s3() -> MockS3Server {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback mock");
    let addr = listener.local_addr().expect("local addr");
    let state = Arc::new(MockS3State::default());
    let state_srv = Arc::clone(&state);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let state = Arc::clone(&state_srv);
            tokio::spawn(async move {
                handle_http_connection(&mut stream, &state).await;
            });
        }
    });

    MockS3Server {
        endpoint: format!("http://{addr}"),
        state,
        handle,
    }
}

fn percent_decode_utf8(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
        {
            out.push(((hi << 4) | lo) as u8);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_query_params(query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let dk = percent_decode_utf8(k);
        let dv = percent_decode_utf8(v);
        map.insert(dk, dv);
    }
    map
}

async fn handle_http_connection(stream: &mut tokio::net::TcpStream, state: &MockS3State) {
    let mut buf = Vec::new();
    let mut tmp = [0_u8; 4096];
    let header_end;
    loop {
        let Ok(n) = stream.read(&mut tmp).await else {
            return;
        };
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }

    let header_text = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("/");
    let (path, raw_query) = raw_target.split_once('?').unwrap_or((raw_target, ""));

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }

    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_len {
        let Ok(n) = stream.read(&mut tmp).await else {
            return;
        };
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);

    state.requests_seen.fetch_add(1, Ordering::Relaxed);

    let auth_ok = headers
        .get("authorization")
        .is_some_and(|a| a.starts_with("AWS4-HMAC-SHA256 Credential=") && a.contains("Signature="));
    let date_ok = headers.contains_key("x-amz-date");
    let body_sha = Sha256Digest::of_bytes(&body).to_hex();
    let sha_ok = headers
        .get("x-amz-content-sha256")
        .is_some_and(|h| h == &body_sha);
    if !(auth_ok && date_ok && sha_ok) {
        let xml = "<Error><Code>SignatureDoesNotMatch</Code></Error>";
        let resp = format!(
            "HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
            xml.len()
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        return;
    }

    if state.force_redirect.load(Ordering::Acquire) {
        let resp = "HTTP/1.1 302 Found\r\nLocation: https://evil.example.com/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let _ = stream.write_all(resp.as_bytes()).await;
        return;
    }

    let bucket_prefix = format!("/{MOCK_BUCKET}");
    if path == bucket_prefix || path == format!("{bucket_prefix}/") {
        if method == "HEAD" {
            if state.unhealthy_bucket.load(Ordering::Acquire) {
                let resp = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes()).await;
            } else {
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes()).await;
            }
            return;
        }
        if method == "GET" {
            let params = parse_query_params(raw_query);
            if params.get("list-type").map(String::as_str) == Some("2") {
                let prefix = params.get("prefix").map(String::as_str).unwrap_or("");
                let cursor = params.get("continuation-token").map(String::as_str);
                let max_keys: usize = params
                    .get("max-keys")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(1000);

                let mut matched: Vec<(String, usize)> = state
                    .objects
                    .lock()
                    .expect("lock")
                    .iter()
                    .filter(|(k, _)| k.starts_with(prefix))
                    .filter(|(k, _)| cursor.is_none_or(|c| k.as_str() > c))
                    .map(|(k, (v, _))| (k.clone(), v.len()))
                    .collect();
                matched.sort_by(|a, b| a.0.cmp(&b.0));

                let is_truncated = matched.len() > max_keys;
                if is_truncated {
                    matched.truncate(max_keys);
                }
                let next_token = if is_truncated {
                    matched.last().map(|(k, _)| k.clone())
                } else {
                    None
                };

                let mut xml = String::from(
                    r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">"#,
                );
                xml.push_str(&format!("<IsTruncated>{is_truncated}</IsTruncated>"));
                if let Some(tok) = next_token {
                    xml.push_str(&format!(
                        "<NextContinuationToken>{tok}</NextContinuationToken>"
                    ));
                }
                for (k, size) in matched {
                    xml.push_str(&format!(
                        "<Contents><Key>{k}</Key><LastModified>2026-01-15T12:00:00.000Z</LastModified><ETag>&quot;mock-etag&quot;</ETag><Size>{size}</Size></Contents>"
                    ));
                }
                xml.push_str("</ListBucketResult>");

                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                    xml.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                return;
            }
        }
    }

    if state.force_500_with_sensitive_body.load(Ordering::Acquire) {
        let xml = "<Error><Code>InternalError</Code><Message>https://internal.secret/?token=leak_me_123</Message></Error>";
        let resp = format!(
            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
            xml.len()
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        return;
    }

    let Some(key) = path.strip_prefix(&format!("/{MOCK_BUCKET}/")) else {
        let xml = "<Error><Code>NoSuchBucket</Code></Error>";
        let resp = format!(
            "HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
            xml.len()
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        return;
    };

    match method {
        "PUT" => {
            let ct = headers.get("content-type").cloned();
            let etag = format!("\"{body_sha}\"");
            state
                .objects
                .lock()
                .expect("lock")
                .insert(key.to_owned(), (body, ct));
            let resp = format!(
                "HTTP/1.1 200 OK\r\nETag: {etag}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
        "HEAD" => {
            let found = state.objects.lock().expect("lock").get(key).cloned();
            match found {
                Some((data, ct)) => {
                    let ct_hdr = ct.map_or_else(String::new, |c| format!("Content-Type: {c}\r\n"));
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n{ct_hdr}ETag: \"mock-etag\"\r\nConnection: close\r\n\r\n",
                        data.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                }
                None => {
                    let resp =
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes()).await;
                }
            }
        }
        "GET" => {
            let active = state.active_gets.fetch_add(1, Ordering::AcqRel) + 1;
            state
                .max_concurrent_gets_observed
                .fetch_max(active, Ordering::AcqRel);
            let delay = state.get_delay_ms.load(Ordering::Acquire);
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay as u64)).await;
            }

            let found = state.objects.lock().expect("lock").get(key).cloned();
            match found {
                None => {
                    let xml = "<Error><Code>NoSuchKey</Code></Error>";
                    let resp = format!(
                        "HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                        xml.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                }
                Some((mut data, ct)) => {
                    if let Some(range_hdr) = headers.get("range") {
                        let fault = state.range_fault.lock().expect("lock").clone();
                        match fault {
                            RangeFault::Return200FullBody => {
                                let head = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    data.len()
                                );
                                let _ = stream.write_all(head.as_bytes()).await;
                                let _ = stream.write_all(&data).await;
                            }
                            RangeFault::WrongContentRange => {
                                let slice = &data[..data.len().min(2)];
                                let head = format!(
                                    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-1/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    data.len(),
                                    slice.len()
                                );
                                let _ = stream.write_all(head.as_bytes()).await;
                                let _ = stream.write_all(slice).await;
                            }
                            RangeFault::TruncatedBody => {
                                let head = format!(
                                    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 2-5/{}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n",
                                    data.len()
                                );
                                let _ = stream.write_all(head.as_bytes()).await;
                                let _ = stream.write_all(&data[2..4]).await;
                            }
                            RangeFault::ExtraBytesBody => {
                                let head = format!(
                                    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 2-5/{}\r\nContent-Length: 6\r\nConnection: close\r\n\r\n",
                                    data.len()
                                );
                                let _ = stream.write_all(head.as_bytes()).await;
                                let _ = stream.write_all(&data[2..8]).await;
                            }
                            RangeFault::None => {
                                let span = range_hdr.strip_prefix("bytes=").unwrap_or("");
                                let (s_str, e_str) = span.split_once('-').unwrap_or(("0", "0"));
                                let start: usize = s_str.parse().unwrap_or(0);
                                let end: usize = e_str.parse().unwrap_or(0);
                                if data.is_empty() || start >= data.len() {
                                    let resp = format!(
                                        "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                        data.len()
                                    );
                                    let _ = stream.write_all(resp.as_bytes()).await;
                                } else {
                                    let clamped_end = end.min(data.len() - 1);
                                    let slice = &data[start..=clamped_end];
                                    let head = format!(
                                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{clamped_end}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                        data.len(),
                                        slice.len()
                                    );
                                    let _ = stream.write_all(head.as_bytes()).await;
                                    let _ = stream.write_all(slice).await;
                                }
                            }
                        }
                    } else {
                        if state.corrupt_get.load(Ordering::Acquire) && !data.is_empty() {
                            data[0] ^= 0xff;
                        }
                        let ct_hdr =
                            ct.map_or_else(String::new, |c| format!("Content-Type: {c}\r\n"));
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n{ct_hdr}ETag: \"mock-etag\"\r\nConnection: close\r\n\r\n",
                            data.len()
                        );
                        let _ = stream.write_all(head.as_bytes()).await;
                        let _ = stream.write_all(&data).await;
                    }
                }
            }
            state.active_gets.fetch_sub(1, Ordering::AcqRel);
        }
        "DELETE" => {
            state.objects.lock().expect("lock").remove(key);
            let resp = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(resp.as_bytes()).await;
        }
        _ => {
            let resp =
                "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    }
}

fn build_test_s3(endpoint: &str) -> S3Storage {
    let mut cfg = S3StorageConfig::new(endpoint, MOCK_BUCKET, MOCK_REGION, MOCK_AK, MOCK_SK);
    cfg.addressing_style = S3AddressingStyle::PathStyle;
    cfg.no_proxy = true;
    cfg.clock = EpochClock::fixed(EpochMs::from_secs(1_700_000_000));
    S3Storage::new(cfg).expect("build S3Storage without global rustls CryptoProvider")
}

#[test]
fn s3_config_uses_secret_string_accepts_str_string_secret_and_redacts_debug() {
    let mut cfg = S3StorageConfig::new(
        "https://s3.example.com",
        MOCK_BUCKET,
        MOCK_REGION,
        SecretString::from(MOCK_AK),
        MOCK_SK.to_owned(),
    );
    cfg.session_token = Some(SecretString::from("TEMP_SESSION_TOKEN_SECRET"));
    cfg.addressing_style = S3AddressingStyle::PathStyle;
    cfg.no_proxy = true;
    cfg.clock = EpochClock::fixed(EpochMs::from_secs(1_700_000_000));

    assert!(cfg.no_proxy);
    assert_eq!(cfg.access_key_id.expose_secret(), MOCK_AK);
    assert_eq!(cfg.secret_access_key.expose_secret(), MOCK_SK);
    assert_eq!(
        cfg.session_token.as_ref().map(SecretString::expose_secret),
        Some("TEMP_SESSION_TOKEN_SECRET")
    );

    let cfg_dbg = format!("{cfg:?}");
    assert!(!cfg_dbg.contains(MOCK_AK));
    assert!(!cfg_dbg.contains(MOCK_SK));
    assert!(!cfg_dbg.contains("TEMP_SESSION_TOKEN_SECRET"));

    let storage = S3Storage::new(cfg).expect("build S3Storage");
    let storage_dbg = format!("{storage:?}");
    assert!(!storage_dbg.contains(MOCK_AK));
    assert!(!storage_dbg.contains(MOCK_SK));
    assert!(!storage_dbg.contains("TEMP_SESSION_TOKEN_SECRET"));

    let key = ObjectKey::parse("docs/hello.txt").unwrap();
    let presigned = storage
        .presign_url(SigV4Method::Get, &key, 300, None)
        .expect("presign");
    assert!(presigned.expose_url().contains("X-Amz-Security-Token="));
    assert!(presigned.expose_url().contains("X-Amz-Signature="));
}

#[tokio::test]
async fn s3_e2e_put_get_head_delete_list_prefix_and_redaction() {
    let server = spawn_mock_s3().await;
    let storage = build_test_s3(&server.endpoint);

    let dbg = format!("{storage:?}");
    assert!(!dbg.contains(MOCK_SK));
    assert!(!dbg.contains(MOCK_AK));

    let payload = Bytes::from_static(b"s3-content-addressed-payload-bytes");
    let (key, meta) = put_content_addressed(
        &storage,
        "objects",
        payload.clone(),
        Some("application/octet-stream".into()),
    )
    .await
    .expect("put_content_addressed");
    assert_eq!(meta.size, payload.len() as u64);

    let head = storage.head(&key).await.expect("head");
    assert_eq!(head.size, payload.len() as u64);
    assert_eq!(
        head.content_type.as_deref(),
        Some("application/octet-stream")
    );

    let got = get_content_addressed(&storage, &key)
        .await
        .expect("get_content_addressed");
    assert_eq!(got.bytes, payload);

    // Seed extra objects and verify ListObjectsV2 prefix filtering + pagination + last_modified.
    for (k, v) in [
        ("gc/01/a.bin", b"1".as_slice()),
        ("gc/01/b.bin", b"22".as_slice()),
        ("gc/02/c.bin", b"333".as_slice()),
    ] {
        storage
            .put(
                &ObjectKey::parse(k).unwrap(),
                Bytes::copy_from_slice(v),
                PutOptions::new(),
            )
            .await
            .expect("seed");
    }

    let page1 = storage
        .list_prefix(
            &ListObjectsOptions::new()
                .try_with_prefix("gc/")
                .unwrap()
                .with_max_keys(2),
        )
        .await
        .expect("s3 list page 1");
    assert!(page1.is_truncated);
    assert_eq!(page1.objects.len(), 2);
    assert_eq!(page1.objects[0].key.as_str(), "gc/01/a.bin");
    assert_eq!(page1.objects[0].size, 1);
    assert!(page1.objects[0].last_modified.is_some());
    assert_eq!(page1.objects[1].key.as_str(), "gc/01/b.bin");
    let token = page1.next_continuation_token.clone().expect("next token");

    let page2 = storage
        .list_prefix(
            &ListObjectsOptions::new()
                .try_with_prefix("gc/")
                .unwrap()
                .with_max_keys(2)
                .with_continuation_token(token),
        )
        .await
        .expect("s3 list page 2");
    assert!(!page2.is_truncated);
    assert!(page2.next_continuation_token.is_none());
    assert_eq!(page2.objects.len(), 1);
    assert_eq!(page2.objects[0].key.as_str(), "gc/02/c.bin");
    assert_eq!(page2.objects[0].size, 3);

    server.state.corrupt_get.store(true, Ordering::Release);
    let corrupt_err = get_content_addressed(&storage, &key)
        .await
        .expect_err("corrupted body must fail sha256 verification");
    assert!(matches!(corrupt_err, StorageError::DigestMismatch { .. }));
    server.state.corrupt_get.store(false, Ordering::Release);

    let before = server.state.requests_seen.load(Ordering::Relaxed);
    let bad_put = storage
        .put(
            &key,
            Bytes::from_static(b"mismatch"),
            PutOptions::new().with_expected_sha256(Sha256Digest::of_bytes(b"other")),
        )
        .await
        .expect_err("put digest mismatch must fail locally");
    assert!(matches!(bad_put, StorageError::DigestMismatch { .. }));
    assert_eq!(server.state.requests_seen.load(Ordering::Relaxed), before);

    storage.delete(&key).await.expect("delete");
    assert!(matches!(
        storage.get(&key, None).await,
        Err(StorageError::NotFound)
    ));
}

#[tokio::test]
async fn s3_strict_range_validation_and_negative_server_responses() {
    let server = spawn_mock_s3().await;
    let mut cfg =
        S3StorageConfig::new(&server.endpoint, MOCK_BUCKET, MOCK_REGION, MOCK_AK, MOCK_SK);
    cfg.addressing_style = S3AddressingStyle::PathStyle;
    cfg.no_proxy = true;
    cfg.max_object_bytes = 16;
    cfg.max_range_bytes = 6;
    let storage = S3Storage::new(cfg).expect("init s3");

    let key = ObjectKey::parse("range/data.bin").unwrap();
    storage
        .put(&key, Bytes::from_static(b"0123456789"), PutOptions::new())
        .await
        .expect("put");

    let ok = storage
        .get_range(&key, ByteRange::try_new(2, 5).unwrap())
        .await
        .expect("valid range");
    assert_eq!(ok.bytes, Bytes::from_static(b"2345"));
    assert_eq!(ok.total_len, 10);

    assert!(matches!(
        storage
            .get_range(&key, ByteRange::try_new(0, 6).unwrap())
            .await,
        Err(StorageError::InvalidRange(
            RangeError::ExceedsMaxBytes { .. }
        ))
    ));

    assert!(matches!(
        storage
            .get_range(&key, ByteRange::try_new(10, 12).unwrap())
            .await,
        Err(StorageError::RangeOutOfBounds {
            start: 10,
            end_inclusive: 12,
            object_len: Some(10)
        })
    ));

    assert!(matches!(
        storage
            .get_range(&key, ByteRange::try_new(8, 11).unwrap())
            .await,
        Err(StorageError::RangeOutOfBounds {
            start: 8,
            end_inclusive: 11,
            object_len: Some(10)
        })
    ));

    *server.state.range_fault.lock().unwrap() = RangeFault::Return200FullBody;
    assert!(matches!(
        storage
            .get_range(&key, ByteRange::try_new(2, 5).unwrap())
            .await,
        Err(StorageError::InvalidServerResponse(_))
    ));

    *server.state.range_fault.lock().unwrap() = RangeFault::WrongContentRange;
    assert!(matches!(
        storage
            .get_range(&key, ByteRange::try_new(2, 5).unwrap())
            .await,
        Err(StorageError::InvalidServerResponse(_))
    ));

    *server.state.range_fault.lock().unwrap() = RangeFault::TruncatedBody;
    assert!(matches!(
        storage
            .get_range(&key, ByteRange::try_new(2, 5).unwrap())
            .await,
        Err(StorageError::InvalidServerResponse(_))
    ));

    *server.state.range_fault.lock().unwrap() = RangeFault::ExtraBytesBody;
    assert!(matches!(
        storage
            .get_range(&key, ByteRange::try_new(2, 5).unwrap())
            .await,
        Err(StorageError::InvalidServerResponse(_))
    ));

    let big = Bytes::from(vec![b'x'; 17]);
    assert!(matches!(
        storage.put(&key, big, PutOptions::new()).await,
        Err(StorageError::ObjectTooLarge { max_bytes: 16 })
    ));
    server
        .state
        .objects
        .lock()
        .unwrap()
        .insert(key.as_str().to_owned(), (vec![b'y'; 32], None));
    assert!(matches!(
        storage.get(&key, None).await,
        Err(StorageError::ObjectTooLarge { max_bytes: 16 })
    ));

    server
        .state
        .force_500_with_sensitive_body
        .store(true, Ordering::Release);
    let err_500 = storage.get(&key, None).await.expect_err("500 error");
    assert!(matches!(
        &err_500,
        StorageError::HttpStatus {
            status: 500,
            code: Some(c)
        } if c == "InternalError"
    ));
    let err_text = format!("{err_500} | {err_500:?}");
    assert!(!err_text.contains("internal.secret"));
    assert!(!err_text.contains("leak_me_123"));
    server
        .state
        .force_500_with_sensitive_body
        .store(false, Ordering::Release);

    for method in [
        SigV4Method::Get,
        SigV4Method::Put,
        SigV4Method::Head,
        SigV4Method::Delete,
    ] {
        let ct = matches!(method, SigV4Method::Put).then_some("application/octet-stream");
        let url = storage.presign_url(method, &key, 300, ct).expect("presign");
        assert!(url.expose_url().contains("X-Amz-Signature="));
        assert!(!format!("{url:?}").contains("X-Amz-Signature="));
        assert!(!format!("{url}").contains(MOCK_AK));
    }
}

#[tokio::test]
async fn s3_rejects_redirects_enforces_concurrency_and_integrates_readiness() {
    let server = spawn_mock_s3().await;
    let mut cfg =
        S3StorageConfig::new(&server.endpoint, MOCK_BUCKET, MOCK_REGION, MOCK_AK, MOCK_SK);
    cfg.addressing_style = S3AddressingStyle::PathStyle;
    cfg.no_proxy = true;
    cfg.concurrency = StorageConcurrency::new(1, 1);
    let storage = Arc::new(S3Storage::new(cfg).expect("init s3"));

    let key = ObjectKey::parse("item/one.bin").unwrap();
    storage
        .put(&key, Bytes::from_static(b"hello"), PutOptions::new())
        .await
        .expect("put");

    server.state.force_redirect.store(true, Ordering::Release);
    let redir_err = storage
        .get(&key, None)
        .await
        .expect_err("redirect must be rejected");
    assert!(matches!(
        redir_err,
        StorageError::UnexpectedRedirect { status: 302 }
    ));
    let err_msg = format!("{redir_err} | {redir_err:?}");
    assert!(!err_msg.contains("evil.example.com"));
    assert!(!err_msg.contains(MOCK_SK));
    server.state.force_redirect.store(false, Ordering::Release);

    server.state.get_delay_ms.store(40, Ordering::Release);
    let s1 = Arc::clone(&storage);
    let s2 = Arc::clone(&storage);
    let k1 = key.clone();
    let k2 = key.clone();
    let (r1, r2) = tokio::join!(s1.get(&k1, None), s2.get(&k2, None));
    r1.expect("get 1");
    r2.expect("get 2");
    assert_eq!(
        server
            .state
            .max_concurrent_gets_observed
            .load(Ordering::Acquire),
        1
    );
    server.state.get_delay_ms.store(0, Ordering::Release);

    let lifecycle = Arc::new(Lifecycle::default());
    let registry = ReadinessRegistry::with_clock(
        lifecycle.signal(),
        EpochClock::fixed(EpochMs::from_secs(1_700_000_000)),
        Duration::from_secs(5),
        Duration::from_secs(15),
    );
    registry
        .register_probe(
            ProbeSpec::critical("s3-storage", Duration::from_secs(2)),
            move || {
                let storage = Arc::clone(&storage);
                async move { storage.check_readiness().await }
            },
        )
        .expect("register s3 readiness");

    let report_ok = registry.refresh_all().await;
    assert!(report_ok.public.ready);

    server.state.unhealthy_bucket.store(true, Ordering::Release);
    let report_bad = registry.refresh_all().await;
    assert!(!report_bad.public.ready);
    assert_eq!(report_bad.public.reason, Some("dependency check failed"));
}

#[tokio::test]
async fn s3_auto_addressing_outbound_policy_streaming_and_tolerant_listing() {
    use crate::byte_stream_from_chunks;
    use svrkit_http_client::OutboundUrlPolicy;

    let server = spawn_mock_s3().await;

    // 1. Default S3StorageConfig (`no_proxy = true`, `addressing_style = Auto`) preserves
    //    `/{bucket}` on `http://127.0.0.1:<port>` without manually setting PathStyle!
    let mut cfg =
        S3StorageConfig::new(&server.endpoint, MOCK_BUCKET, MOCK_REGION, MOCK_AK, MOCK_SK);
    cfg.clock = EpochClock::fixed(EpochMs::from_secs(1_700_000_000));
    assert!(cfg.no_proxy);
    assert_eq!(cfg.addressing_style, S3AddressingStyle::Auto);

    let storage = S3Storage::new(cfg).expect("build S3Storage");
    let key = ObjectKey::parse("streamed/file.bin").unwrap();
    let payload = b"hello-from-s3-stream-test";
    let digest = Sha256Digest::of_bytes(payload);

    let put_meta = storage
        .put_stream(
            &key,
            byte_stream_from_chunks([
                Ok(Bytes::from_static(b"hello-from-")),
                Ok(Bytes::from_static(b"s3-stream-test")),
            ]),
            PutOptions::new()
                .with_content_type("application/octet-stream")
                .with_expected_sha256(digest),
        )
        .await
        .expect("s3 put_stream");
    assert_eq!(put_meta.size, payload.len() as u64);
    assert_eq!(put_meta.sha256, Some(digest));

    let stream = storage.get_stream(&key).await.expect("s3 get_stream");
    let collected = stream
        .collect_bytes(Some(digest))
        .await
        .expect("collect s3 stream");
    assert_eq!(collected.bytes.as_ref(), payload);

    // 2. External unparseable keys in bucket are skipped gracefully without failing the page.
    server.state.objects.lock().unwrap().insert(
        "streamed/bad key with spaces.txt".to_owned(),
        (b"x".to_vec(), None),
    );
    let listed = storage
        .list_prefix(
            &ListObjectsOptions::new()
                .try_with_prefix("streamed/")
                .unwrap(),
        )
        .await
        .expect("tolerant list");
    assert_eq!(listed.objects.len(), 1);
    assert_eq!(listed.objects[0].key, key);
    assert_eq!(listed.skipped_invalid_keys, 1);

    // 3. OutboundUrlPolicy is enforced by underlying hardened HttpClient before any I/O.
    let mut blocked_cfg =
        S3StorageConfig::new(&server.endpoint, MOCK_BUCKET, MOCK_REGION, MOCK_AK, MOCK_SK);
    blocked_cfg.outbound_policy = Some(OutboundUrlPolicy::new());
    let blocked = S3Storage::new(blocked_cfg).expect("build policy-guarded S3Storage");
    let before = server.state.requests_seen.load(Ordering::Relaxed);
    let err = blocked
        .head(&key)
        .await
        .expect_err("OutboundUrlPolicy must block plaintext loopback");
    assert!(matches!(err, StorageError::Transport(_)));
    assert_eq!(server.state.requests_seen.load(Ordering::Relaxed), before);
}

#[tokio::test]
async fn s3_get_stream_is_truly_incremental_and_early_drop_releases_read_permit() {
    use http::{HeaderMap, Request, StatusCode, header};
    use svrkit_core::BoxFuture;
    use svrkit_http_client::{
        ExchangeResponse, HttpClient, HttpClientConfig, OutboundBodyStream, OutboundExchange,
        TransportError,
    };
    use tokio::sync::{Notify, mpsc};

    struct ChannelStream(mpsc::Receiver<Result<Bytes, TransportError>>);
    impl OutboundBodyStream for ChannelStream {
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

    struct MockStreamExchange {
        gate: Arc<Notify>,
        closed: Arc<Notify>,
    }

    impl OutboundExchange for MockStreamExchange {
        fn exchange(
            &self,
            _request: Request<Bytes>,
        ) -> BoxFuture<'_, Result<ExchangeResponse, TransportError>> {
            let gate = Arc::clone(&self.gate);
            let closed = Arc::clone(&self.closed);
            Box::pin(async move {
                let (tx, rx) = mpsc::channel(1);
                tokio::spawn(async move {
                    if tx
                        .send(Ok(Bytes::from_static(b"chunk-one:")))
                        .await
                        .is_err()
                    {
                        closed.notify_one();
                        return;
                    }
                    tokio::select! {
                        () = gate.notified() => {
                            let _ = tx.send(Ok(Bytes::from_static(b"chunk-two"))).await;
                        }
                        () = tx.closed() => {
                            closed.notify_one();
                        }
                    }
                });
                let mut headers = HeaderMap::new();
                headers.insert(header::CONTENT_LENGTH, "19".parse().expect("cl"));
                headers.insert(
                    header::CONTENT_TYPE,
                    "application/octet-stream".parse().expect("ct"),
                );
                headers.insert(header::ETAG, "\"stream-etag\"".parse().expect("etag"));
                Ok(ExchangeResponse::streaming(
                    StatusCode::OK,
                    headers,
                    Some(19),
                    ChannelStream(rx),
                ))
            })
        }
    }

    let gate = Arc::new(Notify::new());
    let closed = Arc::new(Notify::new());
    let http_client = HttpClient::try_from_exchange(
        HttpClientConfig::default(),
        MockStreamExchange {
            gate: Arc::clone(&gate),
            closed: Arc::clone(&closed),
        },
    )
    .expect("exchange client");

    let mut cfg = S3StorageConfig::new(
        "https://s3.example.com",
        MOCK_BUCKET,
        MOCK_REGION,
        MOCK_AK,
        MOCK_SK,
    );
    cfg.concurrency = StorageConcurrency::new(1, 1);
    cfg.clock = EpochClock::fixed(EpochMs::from_secs(1_700_000_000));
    let storage = S3Storage::with_http_client(cfg, http_client).expect("s3 storage");
    let key = ObjectKey::parse("blobs/stream.bin").expect("key");

    // 1. First chunk and metadata arrive immediately BEFORE chunk 2 is released.
    assert_eq!(storage.available_read_permits(), 1);
    let mut stream = storage.get_stream(&key).await.expect("open stream");
    assert_eq!(storage.available_read_permits(), 0);
    assert_eq!(stream.meta().size, 19);
    assert_eq!(stream.meta().etag.as_deref(), Some("\"stream-etag\""));
    assert_eq!(
        stream.meta().content_type.as_deref(),
        Some("application/octet-stream")
    );
    let c1 = tokio::time::timeout(Duration::from_secs(1), stream.next_chunk())
        .await
        .expect("chunk 1 must arrive without waiting for chunk 2")
        .expect("c1 ok")
        .expect("c1 some");
    assert_eq!(c1.as_ref(), b"chunk-one:");

    // Now release chunk 2 and drain to EOF; permit must be returned automatically at EOF.
    gate.notify_one();
    let c2 = stream.next_chunk().await.expect("c2 ok").expect("c2 some");
    assert_eq!(c2.as_ref(), b"chunk-two");
    assert_eq!(stream.next_chunk().await.expect("eof"), None);
    assert_eq!(storage.available_read_permits(), 1);

    // 2. Dropping ObjectByteStream mid-stream immediately releases read permit & cancels producer.
    let mut early = storage.get_stream(&key).await.expect("open early stream");
    assert_eq!(storage.available_read_permits(), 0);
    let first = early
        .next_chunk()
        .await
        .expect("first ok")
        .expect("first some");
    assert_eq!(first.as_ref(), b"chunk-one:");
    drop(early);
    assert_eq!(storage.available_read_permits(), 1);
    tokio::time::timeout(Duration::from_secs(1), closed.notified())
        .await
        .expect("dropping ObjectByteStream must close upstream channel");
}

#[tokio::test]
async fn s3_get_stream_and_get_fault_paths_enforce_exact_limits_and_release_permits() {
    use http::{HeaderMap, Request, StatusCode, header};
    use svrkit_core::BoxFuture;
    use svrkit_http_client::{
        ExchangeResponse, HttpClient, HttpClientConfig, OutboundBodyStream, OutboundExchange,
        TransportError,
    };

    struct VecStream(std::collections::VecDeque<Bytes>);
    impl OutboundBodyStream for VecStream {
        fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<Bytes>, TransportError>> {
            let next = self.0.pop_front();
            Box::pin(async move { Ok(next) })
        }
    }

    #[derive(Clone, Copy)]
    enum FaultCase {
        TruncatedBeforeContentLength,
        ExceedsContentLength,
        ExceedsSmallMaxObjectByHeader,
        ExceedsSmallMaxObjectByChunks,
        NotFound404,
        Forbidden403LargeBody,
        ServiceUnavailable503,
        Redirect302,
    }

    struct FaultExchange {
        case: Arc<Mutex<FaultCase>>,
    }

    impl OutboundExchange for FaultExchange {
        fn exchange(
            &self,
            _request: Request<Bytes>,
        ) -> BoxFuture<'_, Result<ExchangeResponse, TransportError>> {
            let case = *self.case.lock().expect("lock");
            Box::pin(async move {
                match case {
                    FaultCase::TruncatedBeforeContentLength => {
                        let mut headers = HeaderMap::new();
                        headers.insert(header::CONTENT_LENGTH, "100".parse().expect("cl"));
                        Ok(ExchangeResponse::streaming(
                            StatusCode::OK,
                            headers,
                            Some(100),
                            VecStream(std::collections::VecDeque::from([
                                Bytes::from_static(b"hello-"),
                                Bytes::from_static(b"short"),
                            ])),
                        ))
                    }
                    FaultCase::ExceedsContentLength => {
                        let mut headers = HeaderMap::new();
                        headers.insert(header::CONTENT_LENGTH, "5".parse().expect("cl"));
                        Ok(ExchangeResponse::streaming(
                            StatusCode::OK,
                            headers,
                            Some(5),
                            VecStream(std::collections::VecDeque::from([
                                Bytes::from_static(b"1234"),
                                Bytes::from_static(b"5678"),
                            ])),
                        ))
                    }
                    FaultCase::ExceedsSmallMaxObjectByHeader => {
                        let mut headers = HeaderMap::new();
                        headers.insert(header::CONTENT_LENGTH, "32768".parse().expect("cl"));
                        Ok(ExchangeResponse::streaming(
                            StatusCode::OK,
                            headers,
                            Some(32_768),
                            VecStream(std::collections::VecDeque::from([Bytes::from(vec![
                                b'a';
                                32_768
                            ])])),
                        ))
                    }
                    FaultCase::ExceedsSmallMaxObjectByChunks => Ok(ExchangeResponse::streaming(
                        StatusCode::OK,
                        HeaderMap::new(),
                        None,
                        VecStream(std::collections::VecDeque::from([
                            Bytes::from(vec![b'a'; 600]),
                            Bytes::from(vec![b'b'; 600]),
                        ])),
                    )),
                    FaultCase::NotFound404 => {
                        let body = Bytes::from_static(b"<Error><Code>NoSuchKey</Code></Error>");
                        let mut headers = HeaderMap::new();
                        headers.insert(
                            header::CONTENT_LENGTH,
                            body.len().to_string().parse().expect("cl"),
                        );
                        Ok(ExchangeResponse::streaming(
                            StatusCode::NOT_FOUND,
                            headers,
                            Some(body.len() as u64),
                            VecStream(std::collections::VecDeque::from([body])),
                        ))
                    }
                    FaultCase::Forbidden403LargeBody => {
                        // Oversized 403 body (> MAX_ERROR_BODY_BYTES and > max_object_bytes)
                        // must still surface HTTP 403 (AccessDenied), never ObjectTooLarge!
                        let prefix = b"<Error><Code>AccessDenied</Code><Message>";
                        let suffix = b"</Message></Error>";
                        let pad = vec![b'x'; 24 * 1024];
                        let total_len = prefix.len() + pad.len() + suffix.len();
                        let mut headers = HeaderMap::new();
                        headers.insert(
                            header::CONTENT_LENGTH,
                            total_len.to_string().parse().expect("cl"),
                        );
                        Ok(ExchangeResponse::streaming(
                            StatusCode::FORBIDDEN,
                            headers,
                            Some(total_len as u64),
                            VecStream(std::collections::VecDeque::from([
                                Bytes::from_static(prefix),
                                Bytes::from(pad),
                                Bytes::from_static(suffix),
                            ])),
                        ))
                    }
                    FaultCase::ServiceUnavailable503 => {
                        let body = Bytes::from_static(b"<Error><Code>SlowDown</Code></Error>");
                        let mut headers = HeaderMap::new();
                        headers.insert(
                            header::CONTENT_LENGTH,
                            body.len().to_string().parse().expect("cl"),
                        );
                        Ok(ExchangeResponse::streaming(
                            StatusCode::SERVICE_UNAVAILABLE,
                            headers,
                            Some(body.len() as u64),
                            VecStream(std::collections::VecDeque::from([body])),
                        ))
                    }
                    FaultCase::Redirect302 => {
                        let mut headers = HeaderMap::new();
                        headers.insert(
                            header::LOCATION,
                            "https://evil.example.com/x".parse().expect("loc"),
                        );
                        headers.insert(header::CONTENT_LENGTH, "0".parse().expect("cl"));
                        Ok(ExchangeResponse::streaming(
                            StatusCode::FOUND,
                            headers,
                            Some(0),
                            VecStream(std::collections::VecDeque::new()),
                        ))
                    }
                }
            })
        }
    }

    let case = Arc::new(Mutex::new(FaultCase::TruncatedBeforeContentLength));
    let http_client = HttpClient::try_from_exchange(
        HttpClientConfig::default(),
        FaultExchange {
            case: Arc::clone(&case),
        },
    )
    .expect("exchange client");

    let mut cfg = S3StorageConfig::new(
        "https://s3.example.com",
        MOCK_BUCKET,
        MOCK_REGION,
        MOCK_AK,
        MOCK_SK,
    );
    // Deliberately smaller than MAX_ERROR_BODY_BYTES (16 KiB).
    cfg.max_object_bytes = 1024;
    cfg.concurrency = StorageConcurrency::new(1, 1);
    cfg.clock = EpochClock::fixed(EpochMs::from_secs(1_700_000_000));
    let storage = S3Storage::with_http_client(cfg, http_client).expect("s3 storage");
    let key = ObjectKey::parse("faults/item.bin").expect("key");

    // 1. Truncated stream (EOF before declared Content-Length) fails closed and returns permit.
    *case.lock().unwrap() = FaultCase::TruncatedBeforeContentLength;
    let mut s = storage.get_stream(&key).await.expect("open truncated");
    assert_eq!(storage.available_read_permits(), 0);
    assert_eq!(
        s.next_chunk().await.expect("c1").as_deref(),
        Some(&b"hello-"[..])
    );
    assert_eq!(
        s.next_chunk().await.expect("c2").as_deref(),
        Some(&b"short"[..])
    );
    let trunc_err = s
        .next_chunk()
        .await
        .expect_err("premature EOF must return InvalidServerResponse");
    assert!(matches!(trunc_err, StorageError::InvalidServerResponse(_)));
    assert_eq!(storage.available_read_permits(), 1);

    // 2. Stream exceeding declared Content-Length fails closed and returns permit.
    *case.lock().unwrap() = FaultCase::ExceedsContentLength;
    let mut s = storage.get_stream(&key).await.expect("open overflow cl");
    assert_eq!(storage.available_read_permits(), 0);
    assert_eq!(
        s.next_chunk().await.expect("c1").as_deref(),
        Some(&b"1234"[..])
    );
    let cl_err = s
        .next_chunk()
        .await
        .expect_err("body exceeding Content-Length must fail");
    assert!(matches!(cl_err, StorageError::InvalidServerResponse(_)));
    assert_eq!(storage.available_read_permits(), 1);

    // 3. 200 + Content-Length > max_object_bytes (with max_object_bytes = 1024 < 16 KiB)
    //    reports exact `max_bytes == 1024` for BOTH `get_stream` and `get`, and releases permit.
    *case.lock().unwrap() = FaultCase::ExceedsSmallMaxObjectByHeader;
    assert!(matches!(
        storage.get_stream(&key).await,
        Err(StorageError::ObjectTooLarge { max_bytes: 1024 })
    ));
    assert_eq!(storage.available_read_permits(), 1);
    assert!(matches!(
        storage.get(&key, None).await,
        Err(StorageError::ObjectTooLarge { max_bytes: 1024 })
    ));
    assert_eq!(storage.available_read_permits(), 1);

    // 4. Chunked 200 without Content-Length exceeding max_object_bytes = 1024 reports exact 1024.
    *case.lock().unwrap() = FaultCase::ExceedsSmallMaxObjectByChunks;
    let mut s = storage.get_stream(&key).await.expect("open chunked big");
    assert_eq!(
        s.next_chunk().await.expect("c1").map(|b| b.len()),
        Some(600)
    );
    assert!(matches!(
        s.next_chunk().await,
        Err(StorageError::ObjectTooLarge { max_bytes: 1024 })
    ));
    assert_eq!(storage.available_read_permits(), 1);
    assert!(matches!(
        storage.get(&key, None).await,
        Err(StorageError::ObjectTooLarge { max_bytes: 1024 })
    ));
    assert_eq!(storage.available_read_permits(), 1);

    // 5. 404 NotFound -> StorageError::NotFound and releases permit.
    *case.lock().unwrap() = FaultCase::NotFound404;
    assert!(matches!(
        storage.get_stream(&key).await,
        Err(StorageError::NotFound)
    ));
    assert_eq!(storage.available_read_permits(), 1);

    // 6. 403 Forbidden with oversized body (> 16 KiB and > 1 KiB max_object_bytes) still maps
    //    to HttpStatus { status: 403, code: Some("AccessDenied") } (never ObjectTooLarge!).
    *case.lock().unwrap() = FaultCase::Forbidden403LargeBody;
    for res in [
        storage.get_stream(&key).await.map(|_| ()),
        storage.get(&key, None).await.map(|_| ()),
    ] {
        let err = res.expect_err("403 must fail");
        assert!(
            matches!(
                &err,
                StorageError::HttpStatus {
                    status: 403,
                    code: Some(code)
                } if code == "AccessDenied"
            ),
            "expected 403 AccessDenied, got {err:?}"
        );
        assert_eq!(storage.available_read_permits(), 1);
    }

    // 7. 503 Service Unavailable -> HttpStatus { status: 503, code: Some("SlowDown") }.
    *case.lock().unwrap() = FaultCase::ServiceUnavailable503;
    let err_503 = storage.get_stream(&key).await.expect_err("503 must fail");
    assert!(matches!(
        &err_503,
        StorageError::HttpStatus {
            status: 503,
            code: Some(code)
        } if code == "SlowDown"
    ));
    assert_eq!(storage.available_read_permits(), 1);

    // 8. 302 Redirect -> UnexpectedRedirect { status: 302 } and releases permit.
    *case.lock().unwrap() = FaultCase::Redirect302;
    assert!(matches!(
        storage.get_stream(&key).await,
        Err(StorageError::UnexpectedRedirect { status: 302 })
    ));
    assert_eq!(storage.available_read_permits(), 1);
}
