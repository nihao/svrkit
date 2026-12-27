//! Re-exports of pure zero-`jiff` AWS SigV4 signing primitives hosted in [`svrkit_http::sigv4`].

#[cfg(test)]
pub use svrkit_http::sigv4::parse_endpoint_url;
#[cfg(feature = "s3")]
pub use svrkit_http::sigv4::redact_endpoint_for_debug;
pub use svrkit_http::sigv4::{
    EMPTY_PAYLOAD_SHA256_HEX, MAX_PRESIGN_EXPIRES_SECS, PresignError, PresignRequestUnixParams,
    PresignedUrl, S3AddressingStyle, SigV4Method, SigV4Payload, SigV4Target, SignHeadersUnixParams,
    SignedRequest, format_amz_timestamps_unix, presign_url_unix, sign_headers_unix,
    uri_encode_component, uri_encode_path,
};
