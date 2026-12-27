//! Unified zero-vtable [`ObjectStore`] handle (`LocalFs | S3`), deserializable
//! [`ObjectStoreConfig`], readiness registration, and unified [`EpochMs`] presigning.

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use serde::Deserialize;
use svrkit_config::{
    ConfigIssues, require_http_url_normalized, require_non_empty, require_positive_u64,
};
use svrkit_core::crypto::{hex_lower, hmac_sha256};
use svrkit_core::{Clock as _, EpochMs, SecretString};
use svrkit_runtime::readiness::{ProbeSpec, ReadinessRegistrationError, ReadinessRegistry};

use crate::key::{ObjectKey, Sha256Digest};
use crate::list::{ListObjectsOptions, ListObjectsPage};
use crate::providers::local_fs::{LocalFsConfig, LocalFsStorage};
use crate::providers::s3::{
    DEFAULT_S3_CONNECT_TIMEOUT, DEFAULT_S3_REQUEST_TIMEOUT, S3Storage, S3StorageConfig,
};
use crate::range::ByteRange;
use crate::sigv4::{
    MAX_PRESIGN_EXPIRES_SECS, PresignError, PresignedUrl, S3AddressingStyle, SigV4Method,
    uri_encode_component, uri_encode_path,
};
use crate::storage::{
    DEFAULT_MAX_CONCURRENT_READS, DEFAULT_MAX_CONCURRENT_WRITES, DEFAULT_MAX_OBJECT_BYTES,
    DEFAULT_MAX_RANGE_BYTES, ObjectData, ObjectMeta, ObjectStorage, PutOptions, RangeRead,
    StorageConcurrency, StorageError, register_storage_readiness,
};

/// Explicit signing parameters enabling HMAC-SHA256 local presigned URLs on [`ObjectStore::LocalFs`].
///
/// Without this configuration, [`ObjectStore::presign_url`] fails closed with
/// [`StorageError::UnsupportedOperation`].
#[derive(Clone, Deserialize)]
pub struct LocalPresignConfig {
    /// Base HTTP(S) URL serving local direct upload/download endpoints (e.g. `http://127.0.0.1:8080/objects`).
    pub base_url: String,
    /// Secret HMAC-SHA256 key used to sign local presigned URLs (redacted in `Debug`).
    pub signing_secret: SecretString,
}

impl fmt::Debug for LocalPresignConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalPresignConfig")
            .field("base_url", &self.base_url)
            .field("signing_secret", &"[REDACTED]")
            .finish()
    }
}

impl LocalPresignConfig {
    /// Creates a new [`LocalPresignConfig`].
    #[must_use]
    pub fn new(base_url: impl Into<String>, signing_secret: impl Into<SecretString>) -> Self {
        Self {
            base_url: base_url.into(),
            signing_secret: signing_secret.into(),
        }
    }

    /// Validates base URL format and non-empty signing secret.
    pub fn validate(&self, issues: &mut ConfigIssues) {
        let _ = issues.record(
            "object_store.local_presign.base_url",
            require_http_url_normalized("object_store.local_presign", "base_url", &self.base_url),
        );
        let _ = issues.record(
            "object_store.local_presign.signing_secret",
            require_non_empty(
                "object_store.local_presign",
                "signing_secret",
                self.signing_secret.expose_secret(),
            ),
        );
    }
}

/// Serde-compatible bucket addressing style for [`ObjectStoreConfig::S3`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum S3AddressingModeConfig {
    #[default]
    Auto,
    PathStyle,
    VirtualHosted,
}

impl From<S3AddressingModeConfig> for S3AddressingStyle {
    fn from(value: S3AddressingModeConfig) -> Self {
        match value {
            S3AddressingModeConfig::Auto => Self::Auto,
            S3AddressingModeConfig::PathStyle => Self::PathStyle,
            S3AddressingModeConfig::VirtualHosted => Self::VirtualHosted,
        }
    }
}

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

const fn default_s3_connect_timeout_ms() -> u64 {
    DEFAULT_S3_CONNECT_TIMEOUT.as_millis() as u64
}

const fn default_s3_request_timeout_ms() -> u64 {
    DEFAULT_S3_REQUEST_TIMEOUT.as_millis() as u64
}

/// Standard composable configuration slice for constructing an [`ObjectStore`] from TOML/JSON/env.
#[derive(Clone, Deserialize)]
#[serde(tag = "backend", rename_all = "snake_case")]
pub enum ObjectStoreConfig {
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
        #[serde(default)]
        local_presign: Option<LocalPresignConfig>,
    },
    S3 {
        endpoint_base_url: String,
        bucket: String,
        region: String,
        access_key_id: SecretString,
        secret_access_key: SecretString,
        #[serde(default)]
        session_token: Option<SecretString>,
        #[serde(default)]
        addressing_style: S3AddressingModeConfig,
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
        #[serde(default)]
        no_proxy: bool,
    },
}

impl fmt::Debug for ObjectStoreConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LocalFs {
                root_dir,
                create_root_if_missing,
                max_object_bytes,
                max_range_bytes,
                max_concurrent_reads,
                max_concurrent_writes,
                local_presign,
            } => f
                .debug_struct("ObjectStoreConfig::LocalFs")
                .field("root_dir", root_dir)
                .field("create_root_if_missing", create_root_if_missing)
                .field("max_object_bytes", max_object_bytes)
                .field("max_range_bytes", max_range_bytes)
                .field("max_concurrent_reads", max_concurrent_reads)
                .field("max_concurrent_writes", max_concurrent_writes)
                .field("local_presign", local_presign)
                .finish(),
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
                .finish(),
        }
    }
}

impl ObjectStoreConfig {
    /// Validates all fields and records every issue into `issues`.
    pub fn validate(&self, issues: &mut ConfigIssues) {
        match self {
            Self::LocalFs {
                root_dir,
                max_object_bytes,
                max_range_bytes,
                max_concurrent_reads,
                max_concurrent_writes,
                local_presign,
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
                if let Some(presign) = local_presign {
                    presign.validate(issues);
                }
            }
            Self::S3 {
                endpoint_base_url,
                bucket,
                region,
                access_key_id,
                secret_access_key,
                connect_timeout_ms,
                request_timeout_ms,
                max_object_bytes,
                max_range_bytes,
                max_concurrent_reads,
                max_concurrent_writes,
                ..
            } => {
                let _ = issues.record(
                    "object_store.endpoint_base_url",
                    require_http_url_normalized(
                        "object_store",
                        "endpoint_base_url",
                        endpoint_base_url,
                    ),
                );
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

/// Unified zero-vtable object storage handle supporting seamless switching between
/// [`LocalFsStorage`] and [`S3Storage`].
#[derive(Debug, Clone)]
pub enum ObjectStore {
    LocalFs {
        storage: Arc<LocalFsStorage>,
        presign: Option<Arc<LocalPresignConfig>>,
    },
    S3(Arc<S3Storage>),
}

impl ObjectStore {
    /// Wraps a [`LocalFsStorage`] without local presigning (calls to [`Self::presign_url`] fail
    /// closed with [`StorageError::UnsupportedOperation`]).
    #[must_use]
    pub fn local_fs(storage: LocalFsStorage) -> Self {
        Self::LocalFs {
            storage: Arc::new(storage),
            presign: None,
        }
    }

    /// Wraps a [`LocalFsStorage`] with explicit local HMAC presigning support for dev/test flows.
    pub fn local_fs_with_presign(
        storage: LocalFsStorage,
        presign: LocalPresignConfig,
    ) -> Result<Self, StorageError> {
        let mut issues = ConfigIssues::new();
        presign.validate(&mut issues);
        issues
            .into_result()
            .map_err(|err| StorageError::InvalidConfig(err.to_string()))?;
        Ok(Self::LocalFs {
            storage: Arc::new(storage),
            presign: Some(Arc::new(presign)),
        })
    }

    /// Wraps an [`S3Storage`] backend.
    #[must_use]
    pub fn s3(storage: S3Storage) -> Self {
        Self::S3(Arc::new(storage))
    }

    /// Builds an [`ObjectStore`] from a validated [`ObjectStoreConfig`].
    pub fn from_config(config: &ObjectStoreConfig) -> Result<Self, StorageError> {
        let mut issues = ConfigIssues::new();
        config.validate(&mut issues);
        issues
            .into_result()
            .map_err(|err| StorageError::InvalidConfig(err.to_string()))?;

        match config {
            ObjectStoreConfig::LocalFs {
                root_dir,
                create_root_if_missing,
                max_object_bytes,
                max_range_bytes,
                max_concurrent_reads,
                max_concurrent_writes,
                local_presign,
            } => {
                let fs_cfg = LocalFsConfig::new(root_dir)
                    .with_create_root_if_missing(*create_root_if_missing)
                    .with_max_object_bytes(*max_object_bytes)
                    .with_max_range_bytes(*max_range_bytes)
                    .with_concurrency(StorageConcurrency::new(
                        *max_concurrent_reads,
                        *max_concurrent_writes,
                    ));
                let storage = LocalFsStorage::new(fs_cfg)?;
                match local_presign {
                    Some(presign) => Self::local_fs_with_presign(storage, presign.clone()),
                    None => Ok(Self::local_fs(storage)),
                }
            }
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
            } => {
                let mut s3_cfg = S3StorageConfig::new(
                    endpoint_base_url.clone(),
                    bucket.clone(),
                    region.clone(),
                    access_key_id.clone(),
                    secret_access_key.clone(),
                )
                .with_addressing_style((*addressing_style).into())
                .with_timeouts(
                    Duration::from_millis(*connect_timeout_ms),
                    Duration::from_millis(*request_timeout_ms),
                )
                .with_max_object_bytes(*max_object_bytes)
                .with_max_range_bytes(*max_range_bytes)
                .with_concurrency(StorageConcurrency::new(
                    *max_concurrent_reads,
                    *max_concurrent_writes,
                ))
                .with_no_proxy(*no_proxy);
                if let Some(token) = session_token {
                    s3_cfg = s3_cfg.with_session_token(token.clone());
                }
                Ok(Self::s3(S3Storage::new(s3_cfg)?))
            }
        }
    }

    /// Generates a presigned URL using the backend's configured [`svrkit_runtime::EpochClock`].
    ///
    /// - On [`Self::S3`]: issues a standard AWS SigV4 presigned URL.
    /// - On [`Self::LocalFs`]: issues a deterministic HMAC-SHA256 signed local URL when
    ///   [`LocalPresignConfig`] is configured; otherwise fails closed with
    ///   [`StorageError::UnsupportedOperation`].
    pub fn presign_url(
        &self,
        method: SigV4Method,
        key: &ObjectKey,
        expires_in_secs: u64,
        content_type: Option<&str>,
    ) -> Result<PresignedUrl, StorageError> {
        let now = match self {
            Self::LocalFs { storage, .. } => storage.clock().now_ms(),
            Self::S3(storage) => storage.clock().now_ms(),
        };
        self.presign_url_at(method, key, expires_in_secs, content_type, now)
    }

    /// Generates a presigned URL anchored at explicit [`EpochMs`].
    pub fn presign_url_at(
        &self,
        method: SigV4Method,
        key: &ObjectKey,
        expires_in_secs: u64,
        content_type: Option<&str>,
        now: EpochMs,
    ) -> Result<PresignedUrl, StorageError> {
        match self {
            Self::S3(storage) => storage
                .presign_url_at(method, key, expires_in_secs, content_type, now)
                .map_err(StorageError::from),
            Self::LocalFs { presign: None, .. } => Err(StorageError::UnsupportedOperation(
                "local filesystem backend requires LocalPresignConfig to issue presigned URLs",
            )),
            Self::LocalFs {
                presign: Some(cfg), ..
            } => presign_local_url(cfg, method, key, expires_in_secs, content_type, now),
        }
    }

    /// Registers a critical readiness probe for this store on `registry`.
    pub fn register_readiness_probe(
        &self,
        registry: &ReadinessRegistry,
        name: impl Into<String>,
        timeout: Duration,
    ) -> Result<(), ReadinessRegistrationError> {
        register_storage_readiness(
            registry,
            ProbeSpec::critical(name, timeout),
            Arc::new(self.clone()),
        )
    }
}

fn presign_local_url(
    cfg: &LocalPresignConfig,
    method: SigV4Method,
    key: &ObjectKey,
    expires_in_secs: u64,
    content_type: Option<&str>,
    now: EpochMs,
) -> Result<PresignedUrl, StorageError> {
    if expires_in_secs == 0 || expires_in_secs > MAX_PRESIGN_EXPIRES_SECS {
        return Err(PresignError::BadRequest(format!(
            "expires_in_secs must be within 1..={MAX_PRESIGN_EXPIRES_SECS}"
        ))
        .into());
    }
    let base = cfg.base_url.trim().trim_end_matches('/');
    let encoded_key = uri_encode_path(key.as_str());
    let expires_at_ms = now
        .saturating_add_duration(Duration::from_secs(expires_in_secs))
        .as_millis();
    let ct = content_type.unwrap_or("");
    let canonical = format!(
        "{}\n{}\n{}\n{}",
        method.as_str(),
        encoded_key,
        expires_at_ms,
        ct
    );
    let sig = hex_lower(&hmac_sha256(
        cfg.signing_secret.expose_secret().as_bytes(),
        canonical.as_bytes(),
    ));
    let mut url = format!(
        "{base}/{encoded_key}?method={}&expires_ms={expires_at_ms}&sig={sig}",
        method.as_str()
    );
    if let Some(ct_val) = content_type {
        url.push_str("&content_type=");
        url.push_str(&uri_encode_component(ct_val));
    }
    Ok(PresignedUrl::from_signed_url(url))
}

impl ObjectStorage for ObjectStore {
    async fn put<'a>(
        &'a self,
        key: &'a ObjectKey,
        data: Bytes,
        options: PutOptions,
    ) -> Result<ObjectMeta, StorageError> {
        match self {
            Self::LocalFs { storage, .. } => storage.put(key, data, options).await,
            Self::S3(storage) => storage.put(key, data, options).await,
        }
    }

    async fn get<'a>(
        &'a self,
        key: &'a ObjectKey,
        expected_sha256: Option<Sha256Digest>,
    ) -> Result<ObjectData, StorageError> {
        match self {
            Self::LocalFs { storage, .. } => storage.get(key, expected_sha256).await,
            Self::S3(storage) => storage.get(key, expected_sha256).await,
        }
    }

    async fn get_range<'a>(
        &'a self,
        key: &'a ObjectKey,
        range: ByteRange,
    ) -> Result<RangeRead, StorageError> {
        match self {
            Self::LocalFs { storage, .. } => storage.get_range(key, range).await,
            Self::S3(storage) => storage.get_range(key, range).await,
        }
    }

    async fn head<'a>(&'a self, key: &'a ObjectKey) -> Result<ObjectMeta, StorageError> {
        match self {
            Self::LocalFs { storage, .. } => storage.head(key).await,
            Self::S3(storage) => storage.head(key).await,
        }
    }

    async fn delete<'a>(&'a self, key: &'a ObjectKey) -> Result<(), StorageError> {
        match self {
            Self::LocalFs { storage, .. } => storage.delete(key).await,
            Self::S3(storage) => storage.delete(key).await,
        }
    }

    async fn list_prefix<'a>(
        &'a self,
        options: &'a ListObjectsOptions,
    ) -> Result<ListObjectsPage, StorageError> {
        match self {
            Self::LocalFs { storage, .. } => storage.list_prefix(options).await,
            Self::S3(storage) => storage.list_prefix(options).await,
        }
    }

    async fn check_readiness(&self) -> Result<(), StorageError> {
        match self {
            Self::LocalFs { storage, .. } => storage.check_readiness().await,
            Self::S3(storage) => storage.check_readiness().await,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use svrkit_core::{ApplicationError, ErrorKind};
    use svrkit_runtime::Lifecycle;

    use crate::RangeError;

    use super::*;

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

    #[tokio::test]
    async fn object_store_local_fs_fail_closed_presign_and_signed_mode() {
        let dir = unique_temp_dir("handle");
        let storage = LocalFsStorage::new(LocalFsConfig::new(&dir)).expect("local fs");
        let store = ObjectStore::local_fs(storage);
        let key = ObjectKey::parse("uploads/demo.txt").expect("key");

        store
            .put(&key, Bytes::from_static(b"hello"), PutOptions::new())
            .await
            .expect("put");
        let data = store.get(&key, None).await.expect("get");
        assert_eq!(data.bytes.as_ref(), b"hello");

        // Fail closed when local presign is not configured.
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

        // Configured local presign produces deterministic redacted PresignedUrl.
        let signed_store = ObjectStore::local_fs_with_presign(
            LocalFsStorage::new(LocalFsConfig::new(&dir)).expect("local fs"),
            LocalPresignConfig::new("http://127.0.0.1:8080/objects", "local-dev-secret"),
        )
        .expect("signed store");
        let url = signed_store
            .presign_url_at(
                SigV4Method::Put,
                &key,
                300,
                Some("text/plain"),
                EpochMs::from_millis(1_700_000_000_000),
            )
            .expect("signed url");
        assert!(url.expose_url().starts_with(
            "http://127.0.0.1:8080/objects/uploads/demo.txt?method=PUT&expires_ms=1700000300000&sig="
        ));
        assert!(url.redacted_url().ends_with("?[REDACTED]"));

        // Readiness probe registration works cleanly.
        let lifecycle = Lifecycle::new();
        let registry = ReadinessRegistry::new(lifecycle.signal());
        signed_store
            .register_readiness_probe(&registry, "object-store", Duration::from_secs(2))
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
}
