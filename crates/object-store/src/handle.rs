//! Unified zero-vtable [`ObjectStore`] handle (`local-fs` / `s3`), tagged deserializable
//! [`ObjectStoreConfig`], and unified [`EpochMs`] presigning.

use std::fmt;
#[cfg(feature = "local-fs")]
use std::path::PathBuf;
use std::sync::Arc;
#[cfg(feature = "s3")]
use std::time::Duration;

use bytes::Bytes;
use serde::Deserialize;
#[cfg(feature = "s3")]
use svrkit_core::SecretString;
use svrkit_core::config::{ConfigIssues, ValidateConfig, require_positive_u64};
#[cfg(feature = "s3")]
use svrkit_core::config::{require_http_url_normalized, require_non_empty};
use svrkit_core::{Clock as _, EpochMs};

use crate::key::{ObjectKey, Sha256Digest};
use crate::list::{ListObjectsOptions, ListObjectsPage};
#[cfg(feature = "local-fs")]
use crate::providers::local_fs::{LocalFsConfig, LocalFsStorage};
#[cfg(feature = "s3")]
use crate::providers::s3::{
    DEFAULT_S3_CONNECT_TIMEOUT, DEFAULT_S3_REQUEST_TIMEOUT, S3Storage, S3StorageConfig,
};
use crate::range::ByteRange;
#[cfg(feature = "s3")]
use crate::sigv4::S3AddressingStyle;
use crate::sigv4::{PresignedUrl, SigV4Method};
use crate::storage::{
    BoxByteStream, DEFAULT_MAX_CONCURRENT_READS, DEFAULT_MAX_CONCURRENT_WRITES,
    DEFAULT_MAX_OBJECT_BYTES, DEFAULT_MAX_RANGE_BYTES, ObjectByteStream, ObjectData, ObjectMeta,
    ObjectStorage, PutOptions, RangeRead, StorageConcurrency, StorageError,
};

#[cfg(feature = "s3")]
use svrkit_http_client::{HttpBaseUrl, OutboundUrlPolicy};

#[cfg(feature = "local-fs")]
const fn default_create_root() -> bool {
    true
}

const fn default_max_object_bytes() -> usize {
    DEFAULT_MAX_OBJECT_BYTES
}

const fn default_max_range_bytes() -> usize {
    DEFAULT_MAX_RANGE_BYTES
}

const fn default_max_concurrent_reads() -> usize {
    DEFAULT_MAX_CONCURRENT_READS
}

const fn default_max_concurrent_writes() -> usize {
    DEFAULT_MAX_CONCURRENT_WRITES
}

#[cfg(feature = "s3")]
const fn default_s3_connect_timeout_ms() -> u64 {
    DEFAULT_S3_CONNECT_TIMEOUT.as_millis() as u64
}

#[cfg(feature = "s3")]
const fn default_s3_request_timeout_ms() -> u64 {
    DEFAULT_S3_REQUEST_TIMEOUT.as_millis() as u64
}

#[cfg(feature = "s3")]
const fn default_no_proxy() -> bool {
    true
}

#[cfg(feature = "s3")]
fn build_s3_outbound_policy(
    endpoint_base_url: &str,
    bucket: &str,
    addressing_style: S3AddressingStyle,
    allowed_hosts: &[String],
    allow_http: bool,
    allow_private_and_loopback: bool,
) -> OutboundUrlPolicy {
    let mut policy = OutboundUrlPolicy::new()
        .with_require_https(!allow_http)
        .with_deny_private_and_loopback(!allow_private_and_loopback);
    if !allowed_hosts.is_empty() {
        for host in allowed_hosts {
            policy = policy.allow_host(host.as_str());
        }
        return policy;
    }
    if let Ok(parsed) = HttpBaseUrl::parse(endpoint_base_url) {
        let host = parsed.host().trim_start_matches('[').trim_end_matches(']');
        policy = policy.allow_host(host);
        if addressing_style != S3AddressingStyle::PathStyle
            && !bucket.trim().is_empty()
            && !host.starts_with(&format!("{bucket}."))
        {
            policy = policy.allow_host(format!("{bucket}.{host}"));
        }
    }
    policy
}

/// Composable tagged configuration enum for constructing an [`ObjectStore`] from TOML/JSON/env
/// or programmatic constructors.
#[non_exhaustive]
#[derive(Clone, Deserialize)]
#[serde(tag = "backend", rename_all = "snake_case")]
pub enum ObjectStoreConfig {
    #[cfg(feature = "local-fs")]
    LocalFs {
        root_dir: PathBuf,
        #[serde(default = "default_create_root")]
        create_root_if_missing: bool,
        #[serde(default = "default_max_object_bytes")]
        max_object_bytes: usize,
        #[serde(default = "default_max_range_bytes")]
        max_range_bytes: usize,
        #[serde(default = "default_max_concurrent_reads")]
        max_concurrent_reads: usize,
        #[serde(default = "default_max_concurrent_writes")]
        max_concurrent_writes: usize,
    },
    #[cfg(feature = "s3")]
    S3 {
        endpoint_base_url: String,
        bucket: String,
        region: String,
        access_key_id: SecretString,
        secret_access_key: SecretString,
        #[serde(default)]
        session_token: Option<SecretString>,
        #[serde(default)]
        addressing_style: S3AddressingStyle,
        #[serde(default = "default_s3_connect_timeout_ms")]
        connect_timeout_ms: u64,
        #[serde(default = "default_s3_request_timeout_ms")]
        request_timeout_ms: u64,
        #[serde(default = "default_max_object_bytes")]
        max_object_bytes: usize,
        #[serde(default = "default_max_range_bytes")]
        max_range_bytes: usize,
        #[serde(default = "default_max_concurrent_reads")]
        max_concurrent_reads: usize,
        #[serde(default = "default_max_concurrent_writes")]
        max_concurrent_writes: usize,
        #[serde(default = "default_no_proxy")]
        no_proxy: bool,
        /// Optional explicit hostname allowlist enforced by [`OutboundUrlPolicy`] (including
        /// post-DNS IP verification). When empty, defaults to the host extracted from
        /// `endpoint_base_url` (plus `<bucket>.<host>` for virtual-hosted addressing).
        #[serde(default)]
        allowed_hosts: Vec<String>,
        /// Permits plaintext `http://` endpoints (`false` by default, enforcing `https://`).
        #[serde(default)]
        allow_http: bool,
        /// Permits private, loopback, or link-local endpoint hosts/IPs (`false` by default,
        /// blocking SSRF and DNS rebinding to private ranges).
        #[serde(default)]
        allow_private_and_loopback: bool,
    },
}

impl fmt::Debug for ObjectStoreConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            #[cfg(feature = "local-fs")]
            Self::LocalFs {
                root_dir,
                create_root_if_missing,
                max_object_bytes,
                max_range_bytes,
                max_concurrent_reads,
                max_concurrent_writes,
            } => f
                .debug_struct("ObjectStoreConfig::LocalFs")
                .field("root_dir", root_dir)
                .field("create_root_if_missing", create_root_if_missing)
                .field("max_object_bytes", max_object_bytes)
                .field("max_range_bytes", max_range_bytes)
                .field("max_concurrent_reads", max_concurrent_reads)
                .field("max_concurrent_writes", max_concurrent_writes)
                .finish(),
            #[cfg(feature = "s3")]
            Self::S3 {
                endpoint_base_url,
                bucket,
                region,
                addressing_style,
                connect_timeout_ms,
                request_timeout_ms,
                max_object_bytes,
                max_range_bytes,
                max_concurrent_reads,
                max_concurrent_writes,
                no_proxy,
                allowed_hosts,
                allow_http,
                allow_private_and_loopback,
                session_token,
                ..
            } => f
                .debug_struct("ObjectStoreConfig::S3")
                .field("endpoint_base_url", endpoint_base_url)
                .field("bucket", bucket)
                .field("region", region)
                .field("access_key_id", &"[REDACTED]")
                .field("secret_access_key", &"[REDACTED]")
                .field(
                    "session_token",
                    &session_token.as_ref().map(|_| "[REDACTED]"),
                )
                .field("addressing_style", addressing_style)
                .field("connect_timeout_ms", connect_timeout_ms)
                .field("request_timeout_ms", request_timeout_ms)
                .field("max_object_bytes", max_object_bytes)
                .field("max_range_bytes", max_range_bytes)
                .field("max_concurrent_reads", max_concurrent_reads)
                .field("max_concurrent_writes", max_concurrent_writes)
                .field("no_proxy", no_proxy)
                .field("allowed_hosts", allowed_hosts)
                .field("allow_http", allow_http)
                .field("allow_private_and_loopback", allow_private_and_loopback)
                .finish(),
        }
    }
}

impl ObjectStoreConfig {
    /// Constructs a local filesystem [`ObjectStoreConfig`] with hardened defaults.
    #[cfg(feature = "local-fs")]
    #[must_use]
    pub fn local_fs(root_dir: impl Into<PathBuf>) -> Self {
        Self::LocalFs {
            root_dir: root_dir.into(),
            create_root_if_missing: default_create_root(),
            max_object_bytes: default_max_object_bytes(),
            max_range_bytes: default_max_range_bytes(),
            max_concurrent_reads: default_max_concurrent_reads(),
            max_concurrent_writes: default_max_concurrent_writes(),
        }
    }

    /// Constructs an S3-compatible [`ObjectStoreConfig`] with hardened defaults (`no_proxy = true`,
    /// `addressing_style = S3AddressingStyle::Auto`).
    #[cfg(feature = "s3")]
    #[must_use]
    pub fn s3(
        endpoint_base_url: impl Into<String>,
        bucket: impl Into<String>,
        region: impl Into<String>,
        access_key_id: impl Into<SecretString>,
        secret_access_key: impl Into<SecretString>,
    ) -> Self {
        Self::S3 {
            endpoint_base_url: endpoint_base_url.into(),
            bucket: bucket.into(),
            region: region.into(),
            access_key_id: access_key_id.into(),
            secret_access_key: secret_access_key.into(),
            session_token: None,
            addressing_style: S3AddressingStyle::Auto,
            connect_timeout_ms: default_s3_connect_timeout_ms(),
            request_timeout_ms: default_s3_request_timeout_ms(),
            max_object_bytes: default_max_object_bytes(),
            max_range_bytes: default_max_range_bytes(),
            max_concurrent_reads: default_max_concurrent_reads(),
            max_concurrent_writes: default_max_concurrent_writes(),
            no_proxy: default_no_proxy(),
            allowed_hosts: Vec::new(),
            allow_http: false,
            allow_private_and_loopback: false,
        }
    }

    /// Validates all fields and records every issue into `issues`.
    pub fn validate(&self, issues: &mut ConfigIssues) {
        match self {
            #[cfg(feature = "local-fs")]
            Self::LocalFs {
                root_dir,
                max_object_bytes,
                max_range_bytes,
                max_concurrent_reads,
                max_concurrent_writes,
                ..
            } => {
                if root_dir.as_os_str().is_empty() {
                    issues.push("object_store.root_dir", "must not be empty");
                }
                let _ = issues.record(
                    "object_store.max_object_bytes",
                    require_positive_u64(
                        "object_store",
                        "max_object_bytes",
                        *max_object_bytes as u64,
                    ),
                );
                let _ = issues.record(
                    "object_store.max_range_bytes",
                    require_positive_u64(
                        "object_store",
                        "max_range_bytes",
                        *max_range_bytes as u64,
                    ),
                );
                let _ = issues.record(
                    "object_store.max_concurrent_reads",
                    require_positive_u64(
                        "object_store",
                        "max_concurrent_reads",
                        *max_concurrent_reads as u64,
                    ),
                );
                let _ = issues.record(
                    "object_store.max_concurrent_writes",
                    require_positive_u64(
                        "object_store",
                        "max_concurrent_writes",
                        *max_concurrent_writes as u64,
                    ),
                );
            }
            #[cfg(feature = "s3")]
            Self::S3 {
                endpoint_base_url,
                bucket,
                region,
                access_key_id,
                secret_access_key,
                addressing_style,
                connect_timeout_ms,
                request_timeout_ms,
                max_object_bytes,
                max_range_bytes,
                max_concurrent_reads,
                max_concurrent_writes,
                allowed_hosts,
                allow_http,
                allow_private_and_loopback,
                ..
            } => {
                let normalized_url = issues.record(
                    "object_store.endpoint_base_url",
                    require_http_url_normalized(
                        "object_store",
                        "endpoint_base_url",
                        endpoint_base_url,
                    ),
                );
                if let Some(url) = normalized_url {
                    let policy = build_s3_outbound_policy(
                        &url,
                        bucket,
                        *addressing_style,
                        allowed_hosts,
                        *allow_http,
                        *allow_private_and_loopback,
                    );
                    if let Err(err) = policy.check_url(&url) {
                        issues.push("object_store.endpoint_base_url", err.to_string());
                    }
                }
                let _ = issues.record(
                    "object_store.bucket",
                    require_non_empty("object_store", "bucket", bucket),
                );
                let _ = issues.record(
                    "object_store.region",
                    require_non_empty("object_store", "region", region),
                );
                let _ = issues.record(
                    "object_store.access_key_id",
                    require_non_empty(
                        "object_store",
                        "access_key_id",
                        access_key_id.expose_secret(),
                    ),
                );
                let _ = issues.record(
                    "object_store.secret_access_key",
                    require_non_empty(
                        "object_store",
                        "secret_access_key",
                        secret_access_key.expose_secret(),
                    ),
                );
                let _ = issues.record(
                    "object_store.connect_timeout_ms",
                    require_positive_u64("object_store", "connect_timeout_ms", *connect_timeout_ms),
                );
                let _ = issues.record(
                    "object_store.request_timeout_ms",
                    require_positive_u64("object_store", "request_timeout_ms", *request_timeout_ms),
                );
                let _ = issues.record(
                    "object_store.max_object_bytes",
                    require_positive_u64(
                        "object_store",
                        "max_object_bytes",
                        *max_object_bytes as u64,
                    ),
                );
                let _ = issues.record(
                    "object_store.max_range_bytes",
                    require_positive_u64(
                        "object_store",
                        "max_range_bytes",
                        *max_range_bytes as u64,
                    ),
                );
                let _ = issues.record(
                    "object_store.max_concurrent_reads",
                    require_positive_u64(
                        "object_store",
                        "max_concurrent_reads",
                        *max_concurrent_reads as u64,
                    ),
                );
                let _ = issues.record(
                    "object_store.max_concurrent_writes",
                    require_positive_u64(
                        "object_store",
                        "max_concurrent_writes",
                        *max_concurrent_writes as u64,
                    ),
                );
            }
        }
    }
}

impl ValidateConfig for ObjectStoreConfig {
    fn validate(&self, issues: &mut ConfigIssues) {
        Self::validate(self, issues);
    }
}

#[derive(Debug, Clone)]
enum ObjectStoreInner {
    #[cfg(feature = "local-fs")]
    LocalFs(Arc<LocalFsStorage>),
    #[cfg(feature = "s3")]
    S3(Arc<S3Storage>),
}

/// Encapsulated zero-vtable object storage handle supporting seamless switching between
/// enabled providers (`local-fs` and `s3`).
#[derive(Debug, Clone)]
pub struct ObjectStore {
    inner: ObjectStoreInner,
}

impl ObjectStore {
    /// Wraps a [`LocalFsStorage`] backend.
    #[cfg(feature = "local-fs")]
    #[must_use]
    pub fn local_fs(storage: LocalFsStorage) -> Self {
        Self {
            inner: ObjectStoreInner::LocalFs(Arc::new(storage)),
        }
    }

    /// Wraps an [`S3Storage`] backend.
    #[cfg(feature = "s3")]
    #[must_use]
    pub fn s3(storage: S3Storage) -> Self {
        Self {
            inner: ObjectStoreInner::S3(Arc::new(storage)),
        }
    }

    /// Builds an [`ObjectStore`] from a validated [`ObjectStoreConfig`].
    pub fn from_config(config: &ObjectStoreConfig) -> Result<Self, StorageError> {
        let mut issues = ConfigIssues::new();
        config.validate(&mut issues);
        issues
            .into_result()
            .map_err(|err| StorageError::InvalidConfig(err.to_string()))?;

        match config {
            #[cfg(feature = "local-fs")]
            ObjectStoreConfig::LocalFs {
                root_dir,
                create_root_if_missing,
                max_object_bytes,
                max_range_bytes,
                max_concurrent_reads,
                max_concurrent_writes,
            } => {
                let mut fs_cfg = LocalFsConfig::new(root_dir);
                fs_cfg.create_root_if_missing = *create_root_if_missing;
                fs_cfg.max_object_bytes = *max_object_bytes;
                fs_cfg.max_range_bytes = *max_range_bytes;
                fs_cfg.concurrency =
                    StorageConcurrency::new(*max_concurrent_reads, *max_concurrent_writes);
                Ok(Self::local_fs(LocalFsStorage::new(fs_cfg)?))
            }
            #[cfg(feature = "s3")]
            ObjectStoreConfig::S3 {
                endpoint_base_url,
                bucket,
                region,
                access_key_id,
                secret_access_key,
                session_token,
                addressing_style,
                connect_timeout_ms,
                request_timeout_ms,
                max_object_bytes,
                max_range_bytes,
                max_concurrent_reads,
                max_concurrent_writes,
                no_proxy,
                allowed_hosts,
                allow_http,
                allow_private_and_loopback,
            } => {
                let mut s3_cfg = S3StorageConfig::new(
                    endpoint_base_url.clone(),
                    bucket.clone(),
                    region.clone(),
                    access_key_id.clone(),
                    secret_access_key.clone(),
                );
                s3_cfg.addressing_style = *addressing_style;
                s3_cfg.connect_timeout = Duration::from_millis(*connect_timeout_ms);
                s3_cfg.request_timeout = Duration::from_millis(*request_timeout_ms);
                s3_cfg.max_object_bytes = *max_object_bytes;
                s3_cfg.max_range_bytes = *max_range_bytes;
                s3_cfg.concurrency =
                    StorageConcurrency::new(*max_concurrent_reads, *max_concurrent_writes);
                s3_cfg.no_proxy = *no_proxy;
                s3_cfg.session_token.clone_from(session_token);
                s3_cfg.outbound_policy = Some(build_s3_outbound_policy(
                    endpoint_base_url,
                    bucket,
                    *addressing_style,
                    allowed_hosts,
                    *allow_http,
                    *allow_private_and_loopback,
                ));
                Ok(Self::s3(S3Storage::new(s3_cfg)?))
            }
        }
    }

    /// Generates a presigned URL using the backend's configured [`svrkit_core::runtime::EpochClock`].
    ///
    /// - On S3: issues a standard AWS SigV4 presigned URL.
    /// - On LocalFs: always fails closed with [`StorageError::UnsupportedOperation`].
    pub fn presign_url(
        &self,
        method: SigV4Method,
        key: &ObjectKey,
        expires_in_secs: u64,
        content_type: Option<&str>,
    ) -> Result<PresignedUrl, StorageError> {
        let now = match &self.inner {
            #[cfg(feature = "local-fs")]
            ObjectStoreInner::LocalFs(storage) => storage.clock().now_ms(),
            #[cfg(feature = "s3")]
            ObjectStoreInner::S3(storage) => storage.clock().now_ms(),
        };
        self.presign_url_at(method, key, expires_in_secs, content_type, now)
    }

    /// Generates a presigned URL anchored at explicit [`EpochMs`].
    ///
    /// - On S3: issues a standard AWS SigV4 presigned URL.
    /// - On LocalFs: always fails closed with [`StorageError::UnsupportedOperation`].
    pub fn presign_url_at(
        &self,
        method: SigV4Method,
        key: &ObjectKey,
        expires_in_secs: u64,
        content_type: Option<&str>,
        now: EpochMs,
    ) -> Result<PresignedUrl, StorageError> {
        match &self.inner {
            #[cfg(feature = "s3")]
            ObjectStoreInner::S3(storage) => storage
                .presign_url_at(method, key, expires_in_secs, content_type, now)
                .map_err(StorageError::from),
            #[cfg(feature = "local-fs")]
            ObjectStoreInner::LocalFs(_) => {
                let _ = (method, key, expires_in_secs, content_type, now);
                Err(StorageError::UnsupportedOperation(
                    "local filesystem backend does not support presigned URLs",
                ))
            }
        }
    }
}

impl ObjectStorage for ObjectStore {
    async fn put<'a>(
        &'a self,
        key: &'a ObjectKey,
        data: Bytes,
        options: PutOptions,
    ) -> Result<ObjectMeta, StorageError> {
        match &self.inner {
            #[cfg(feature = "local-fs")]
            ObjectStoreInner::LocalFs(storage) => storage.put(key, data, options).await,
            #[cfg(feature = "s3")]
            ObjectStoreInner::S3(storage) => storage.put(key, data, options).await,
        }
    }

    async fn put_stream<'a>(
        &'a self,
        key: &'a ObjectKey,
        stream: BoxByteStream<'a>,
        options: PutOptions,
    ) -> Result<ObjectMeta, StorageError> {
        match &self.inner {
            #[cfg(feature = "local-fs")]
            ObjectStoreInner::LocalFs(storage) => storage.put_stream(key, stream, options).await,
            #[cfg(feature = "s3")]
            ObjectStoreInner::S3(storage) => storage.put_stream(key, stream, options).await,
        }
    }

    async fn get<'a>(
        &'a self,
        key: &'a ObjectKey,
        expected_sha256: Option<Sha256Digest>,
    ) -> Result<ObjectData, StorageError> {
        match &self.inner {
            #[cfg(feature = "local-fs")]
            ObjectStoreInner::LocalFs(storage) => storage.get(key, expected_sha256).await,
            #[cfg(feature = "s3")]
            ObjectStoreInner::S3(storage) => storage.get(key, expected_sha256).await,
        }
    }

    async fn get_stream<'a>(
        &'a self,
        key: &'a ObjectKey,
    ) -> Result<ObjectByteStream, StorageError> {
        match &self.inner {
            #[cfg(feature = "local-fs")]
            ObjectStoreInner::LocalFs(storage) => storage.get_stream(key).await,
            #[cfg(feature = "s3")]
            ObjectStoreInner::S3(storage) => storage.get_stream(key).await,
        }
    }

    async fn get_range<'a>(
        &'a self,
        key: &'a ObjectKey,
        range: ByteRange,
    ) -> Result<RangeRead, StorageError> {
        match &self.inner {
            #[cfg(feature = "local-fs")]
            ObjectStoreInner::LocalFs(storage) => storage.get_range(key, range).await,
            #[cfg(feature = "s3")]
            ObjectStoreInner::S3(storage) => storage.get_range(key, range).await,
        }
    }

    async fn head<'a>(&'a self, key: &'a ObjectKey) -> Result<ObjectMeta, StorageError> {
        match &self.inner {
            #[cfg(feature = "local-fs")]
            ObjectStoreInner::LocalFs(storage) => storage.head(key).await,
            #[cfg(feature = "s3")]
            ObjectStoreInner::S3(storage) => storage.head(key).await,
        }
    }

    async fn delete<'a>(&'a self, key: &'a ObjectKey) -> Result<(), StorageError> {
        match &self.inner {
            #[cfg(feature = "local-fs")]
            ObjectStoreInner::LocalFs(storage) => storage.delete(key).await,
            #[cfg(feature = "s3")]
            ObjectStoreInner::S3(storage) => storage.delete(key).await,
        }
    }

    async fn list_prefix<'a>(
        &'a self,
        options: &'a ListObjectsOptions,
    ) -> Result<ListObjectsPage, StorageError> {
        match &self.inner {
            #[cfg(feature = "local-fs")]
            ObjectStoreInner::LocalFs(storage) => storage.list_prefix(options).await,
            #[cfg(feature = "s3")]
            ObjectStoreInner::S3(storage) => storage.list_prefix(options).await,
        }
    }

    async fn check_readiness(&self) -> Result<(), StorageError> {
        match &self.inner {
            #[cfg(feature = "local-fs")]
            ObjectStoreInner::LocalFs(storage) => storage.check_readiness().await,
            #[cfg(feature = "s3")]
            ObjectStoreInner::S3(storage) => storage.check_readiness().await,
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "local-fs")]
    use std::fs;
    #[cfg(feature = "local-fs")]
    use std::sync::atomic::{AtomicU64, Ordering};
    #[cfg(feature = "local-fs")]
    use std::time::Duration;

    #[cfg(feature = "local-fs")]
    use svrkit_core::runtime::{Lifecycle, ReadinessRegistry};
    use svrkit_core::{ApplicationError, ErrorKind};

    use crate::{PresignError, RangeError};

    #[cfg(feature = "local-fs")]
    use super::*;

    #[cfg(feature = "local-fs")]
    fn unique_temp_dir(label: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "svrkit-object-store-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[cfg(feature = "local-fs")]
    #[tokio::test]
    async fn object_store_local_fs_always_fails_closed_on_presign_and_registers_readiness() {
        let dir = unique_temp_dir("handle");
        let cfg = ObjectStoreConfig::local_fs(&dir);
        let store = ObjectStore::from_config(&cfg).expect("build store from config");
        let key = ObjectKey::parse("uploads/demo.txt").expect("key");

        store
            .put(
                &key,
                Bytes::from_static(b"hello"),
                PutOptions::new().with_content_type("text/plain"),
            )
            .await
            .expect("put");
        let data = store.get(&key, None).await.expect("get");
        assert_eq!(data.bytes.as_ref(), b"hello");
        assert_eq!(data.meta.content_type.as_deref(), Some("text/plain"));

        // LocalFs always fails closed on presign (no unverified local presign URLs).
        let err = store
            .presign_url_at(
                SigV4Method::Put,
                &key,
                300,
                Some("text/plain"),
                EpochMs::from_millis(1_700_000_000_000),
            )
            .expect_err("must fail closed");
        assert!(matches!(err, StorageError::UnsupportedOperation(_)));
        let app_err = ApplicationError::from(err);
        assert_eq!(app_err.kind(), ErrorKind::UnsupportedOperation);

        // Readiness check integrates directly with `ReadinessRegistry` / `RuntimeScope::manage`.
        let lifecycle = Lifecycle::new();
        let registry = ReadinessRegistry::new(lifecycle.signal());
        let probe_store = store.clone();
        registry
            .register_critical("object-store", Duration::from_secs(2), move || {
                let s = probe_store.clone();
                async move { s.check_readiness().await }
            })
            .expect("register probe");
        let report = registry.refresh_all().await;
        assert!(report.public.ready);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn presign_and_range_errors_converge_to_application_error() {
        let bad_req = ApplicationError::from(PresignError::BadRequest("bad key".into()));
        assert_eq!(bad_req.kind(), ErrorKind::BadRequest);
        let bad_cfg = ApplicationError::from(PresignError::InvalidConfig("bad endpoint".into()));
        assert_eq!(bad_cfg.kind(), ErrorKind::Internal);
        let range = ApplicationError::from(RangeError::Empty);
        assert_eq!(range.kind(), ErrorKind::BadRequest);
    }

    #[cfg(feature = "s3")]
    #[test]
    fn s3_config_enforces_fail_closed_outbound_policy_by_default() {
        let plaintext = ObjectStoreConfig::s3(
            "http://s3.us-east-1.amazonaws.com",
            "demo",
            "us-east-1",
            "ak",
            "sk",
        );
        let mut issues = ConfigIssues::new();
        plaintext.validate(&mut issues);
        assert!(
            !issues.is_empty(),
            "plaintext http:// S3 endpoint must fail validation unless allow_http = true"
        );

        let private =
            ObjectStoreConfig::s3("https://127.0.0.1:9000", "demo", "us-east-1", "ak", "sk");
        let mut issues = ConfigIssues::new();
        private.validate(&mut issues);
        assert!(
            !issues.is_empty(),
            "loopback S3 endpoint must fail validation unless allow_private_and_loopback = true"
        );

        let public_https = ObjectStoreConfig::s3(
            "https://s3.us-east-1.amazonaws.com",
            "demo",
            "us-east-1",
            "ak",
            "sk",
        );
        let mut issues = ConfigIssues::new();
        public_https.validate(&mut issues);
        assert!(issues.is_empty(), "public https S3 endpoint should pass");
    }
}
