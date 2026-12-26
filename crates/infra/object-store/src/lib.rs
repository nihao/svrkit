#![forbid(unsafe_code)]
//! Synchronous AWS Signature Version 4 (`AWS4-HMAC-SHA256`) presigning and request header
//! signing, validated [`ObjectKey`] / [`ObjectPrefix`] and content-addressed SHA-256 key
//! primitives, bounded HTTP byte-range & S3 `ListObjectsV2` XML parsing, and optional (`backend`
//! feature) pluggable async `ObjectStorage` providers (`providers::local_fs`, `providers::s3`) for
//! `svrkit`.
//!
//! By default (`default = []`), this crate has zero Tokio or I/O dependencies and exposes only
//! deterministic, explicit-timestamp object-store and S3 SigV4 signing primitives. Enable the
//! `backend` feature to pull in the async `ObjectStorage` trait, pluggable storage providers,
//! and `svrkit-runtime` readiness integration.
//!
//! # Example (zero-Tokio SigV4 signing & content-addressed keys)
//!
//! ```
//! use svrkit_core::EpochSecs;
//! use svrkit_object_store::{
//!     PresignRequestUnixParams, S3AddressingStyle, Sha256Digest, SigV4Method,
//!     content_addressed_key_for_digest, presign_url_unix,
//! };
//!
//! let digest = Sha256Digest::of_bytes(b"hello world");
//! let key = content_addressed_key_for_digest("blobs", &digest).expect("valid key");
//!
//! let presigned = presign_url_unix(&PresignRequestUnixParams {
//!     method: SigV4Method::Put,
//!     endpoint_base_url: "https://examplebucket.s3.amazonaws.com",
//!     bucket: "examplebucket",
//!     object_key: key.as_str(),
//!     region: "us-east-1",
//!     access_key_id: "AKIAIOSFODNN7EXAMPLE",
//!     secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
//!     session_token: None,
//!     addressing_style: S3AddressingStyle::Auto,
//!     content_type: Some("application/octet-stream"),
//!     extra_headers: &[],
//!     extra_query_params: &[],
//!     expires_in_secs: 600,
//!     now_unix_secs: EpochSecs::from_secs(1_709_251_199),
//! })
//! .expect("presigned url");
//!
//! assert!(presigned.expose_url().contains("X-Amz-Signature="));
//! assert!(presigned.redacted_url().ends_with("?[REDACTED]"));
//! ```

#[cfg(feature = "backend")]
mod handle;
mod key;
mod list;
#[cfg(feature = "backend")]
pub mod providers;
mod range;
mod sigv4;
#[cfg(feature = "backend")]
mod storage;

#[cfg(test)]
mod tests;

// Object keys, prefixes, SHA-256 digests, pagination & XML parsers, and HTTP byte-range primitives.
pub use key::{
    MAX_OBJECT_KEY_LEN, MAX_OBJECT_KEY_SEGMENT_LEN, MAX_SAFE_SEGMENT_LEN, ObjectKey, ObjectPrefix,
    Sha256Digest, content_addressed_key, content_addressed_key_for_digest,
    validate_safe_path_segment,
};
pub use list::{
    DEFAULT_LIST_MAX_KEYS, DEFAULT_MAX_LIST_RESPONSE_BYTES, ListObjectsOptions, ListObjectsPage,
    ListedObject, MAX_CONTINUATION_TOKEN_LEN, MAX_LIST_KEYS_PER_PAGE, S3ListXmlError,
    extract_s3_xml_error_code, parse_s3_list_objects_v2_xml,
};
pub use range::{ByteRange, ContentRange, RangeError, parse_content_range};

// Zero-Tokio AWS SigV4 (S3 / R2) presigning and header signing primitives.
pub use sigv4::{
    EMPTY_PAYLOAD_SHA256_HEX, MAX_PRESIGN_EXPIRES_SECS, PresignError, PresignRequestUnixParams,
    PresignedUrl, S3AddressingStyle, SigV4Method, SigV4Payload, SigV4Target, SignHeadersUnixParams,
    SignedRequest, format_amz_timestamps_unix, presign_url_unix, sign_headers_unix,
    uri_encode_component, uri_encode_path,
};

// Async object-storage contract and helpers (`backend` feature).
#[cfg(feature = "backend")]
pub use storage::{
    DEFAULT_MAX_CONCURRENT_READS, DEFAULT_MAX_CONCURRENT_WRITES, DEFAULT_MAX_OBJECT_BYTES,
    DEFAULT_MAX_RANGE_BYTES, DynObjectStorage, ObjectData, ObjectMeta, ObjectStorage, PutOptions,
    RangeRead, StorageConcurrency, StorageError, get_content_addressed, put_content_addressed,
    register_storage_readiness,
};

// Unified ObjectStore handle & configuration slice (`backend` feature).
#[cfg(feature = "backend")]
pub use handle::{LocalPresignConfig, ObjectStore, ObjectStoreConfig, S3AddressingModeConfig};

// Local filesystem backend (`backend` feature).
#[cfg(feature = "backend")]
pub use providers::local_fs::{CleanupReport, LocalFsConfig, LocalFsStorage};

// S3-compatible HTTP/HTTPS backend (`backend` feature).
#[cfg(feature = "backend")]
pub use providers::s3::{
    DEFAULT_S3_CONNECT_TIMEOUT, DEFAULT_S3_REQUEST_TIMEOUT, S3Storage, S3StorageConfig,
};
