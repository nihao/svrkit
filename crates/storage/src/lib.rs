#![forbid(unsafe_code)]
//! Synchronous AWS Signature Version 4 (`AWS4-HMAC-SHA256`) presigning, header signing,
//! content-addressed key primitives, and optional (`backend` feature) async [`ObjectStorage`]
//! backends (`LocalFsStorage` and `S3Storage`) for `svrkit`.

pub mod pure;
pub mod s3_presign;

#[cfg(feature = "backend")]
pub mod local_fs;
#[cfg(feature = "backend")]
pub mod s3;
#[cfg(feature = "backend")]
pub mod storage;

pub use pure::{
    ByteRange, ContentRange, EMPTY_PAYLOAD_SHA256_HEX, MAX_OBJECT_KEY_LEN,
    MAX_OBJECT_KEY_SEGMENT_LEN, MAX_PRESIGN_EXPIRES_SECS, MAX_SAFE_SEGMENT_LEN, ObjectKey,
    PresignError, PresignPutUnixParams, PresignRequestUnixParams, PresignedUrl, RangeError,
    S3AddressingStyle, Sha256Digest, SigV4Method, SigV4Payload, SigV4Target, SignHeadersUnixParams,
    SignedRequest, content_addressed_key, content_addressed_key_for_digest,
    format_amz_timestamps_unix, parse_content_range, presign_put_url_unix, presign_url_unix,
    sign_headers_unix, uri_encode_component, uri_encode_path, validate_safe_path_segment,
};
pub use s3_presign::{PresignPutParams, format_amz_timestamps, presign_put_url};

#[cfg(feature = "backend")]
pub use local_fs::{CleanupReport, LocalFsConfig, LocalFsStorage};
#[cfg(feature = "backend")]
pub use s3::{DEFAULT_S3_CONNECT_TIMEOUT, DEFAULT_S3_REQUEST_TIMEOUT, S3Storage, S3StorageConfig};
#[cfg(feature = "backend")]
pub use storage::{
    BoxStorageFuture, DEFAULT_MAX_CONCURRENT_READS, DEFAULT_MAX_CONCURRENT_WRITES,
    DEFAULT_MAX_OBJECT_BYTES, DEFAULT_MAX_RANGE_BYTES, ObjectData, ObjectMeta, ObjectStorage,
    PutOptions, RangeRead, StorageConcurrency, StorageError, get_content_addressed,
    put_content_addressed, register_storage_readiness,
};
