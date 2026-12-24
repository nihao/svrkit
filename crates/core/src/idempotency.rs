//! Pure, database-agnostic idempotency key/scope parsing, payload hashing, and replay/conflict/
//! corruption evaluation.

use core::borrow::Borrow;
use core::fmt;
use core::ops::Deref;
use std::borrow::Cow;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de::DeserializeOwned};

use crate::crypto::{constant_time_eq, sha256, sha256_hex};
use crate::error::{ApplicationError, CorruptFact};

/// Maximum length for printable-ASCII optional idempotency keys (`128` bytes).
pub const MAX_PRINTABLE_IDEMPOTENCY_KEY_LEN: usize = 128;

/// Maximum length for strict ASCII-safe required idempotency keys (`160` bytes).
pub const MAX_SAFE_IDEMPOTENCY_KEY_LEN: usize = 160;

/// Reserved global idempotency scope kind (must always pair with an empty scope key).
pub const GLOBAL_SCOPE_KIND: &str = "GLOBAL";

/// Maximum byte length of a non-empty idempotency scope kind.
pub const MAX_SCOPE_KIND_LEN: usize = 64;

/// Maximum byte length of a non-GLOBAL idempotency scope key.
pub const MAX_SCOPE_KEY_LEN: usize = 160;

/// Allowed character set for validating an [`IdempotencyKey`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IdempotencyKeyCharset {
    /// Printable ASCII bytes (`0x20..=0x7e`), rejecting blank-only strings.
    PrintableAscii,
    /// Strict ASCII safe characters `[A-Za-z0-9._:/-]`.
    AsciiSafe,
}

/// Policy controlling the HTTP semantic category returned when an idempotency key is reused
/// with a different operation or request digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub enum IdempotencyMismatchPolicy {
    /// Semantic domain rejection (`422 Unprocessable Entity`, `IDEMPOTENCY_KEY_REUSED`).
    #[default]
    Rejected422,
    /// Conflict response (`409 Conflict`, `IDEMPOTENCY_KEY_REUSED`).
    Conflict409,
}

impl IdempotencyMismatchPolicy {
    /// Converts a mismatch under this policy into the corresponding [`ApplicationError`].
    #[must_use]
    pub fn to_application_error(self) -> ApplicationError {
        match self {
            Self::Rejected422 => ApplicationError::idempotency_reused(),
            Self::Conflict409 => ApplicationError::idempotency_conflict(),
        }
    }
}

/// Value-typed idempotency policy supporting global defaults and per-operation overrides.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IdempotencyPolicy {
    pub required: bool,
    pub max_len: usize,
    pub charset: IdempotencyKeyCharset,
    pub mismatch: IdempotencyMismatchPolicy,
}

impl IdempotencyPolicy {
    /// Optional key, up to `128` printable ASCII bytes, `422` on parameter mismatch.
    pub const OPTIONAL_128_PRINTABLE: Self = Self {
        required: false,
        max_len: MAX_PRINTABLE_IDEMPOTENCY_KEY_LEN,
        charset: IdempotencyKeyCharset::PrintableAscii,
        mismatch: IdempotencyMismatchPolicy::Rejected422,
    };

    /// Required key, up to `160` `[A-Za-z0-9._:/-]` bytes, `409` on parameter mismatch.
    pub const REQUIRED_160_SAFE: Self = Self {
        required: true,
        max_len: MAX_SAFE_IDEMPOTENCY_KEY_LEN,
        charset: IdempotencyKeyCharset::AsciiSafe,
        mismatch: IdempotencyMismatchPolicy::Conflict409,
    };

    /// Overrides whether the idempotency key is required for a specific operation.
    #[must_use]
    pub const fn with_required(mut self, required: bool) -> Self {
        self.required = required;
        self
    }

    /// Overrides the maximum permitted key length in bytes for a specific operation.
    #[must_use]
    pub const fn with_max_len(mut self, max_len: usize) -> Self {
        self.max_len = max_len;
        self
    }

    /// Overrides the allowed character set for a specific operation.
    #[must_use]
    pub const fn with_charset(mut self, charset: IdempotencyKeyCharset) -> Self {
        self.charset = charset;
        self
    }

    /// Overrides the conflict status policy (`422` vs `409`) for a specific operation.
    #[must_use]
    pub const fn with_mismatch(mut self, mismatch: IdempotencyMismatchPolicy) -> Self {
        self.mismatch = mismatch;
        self
    }

    /// Parses a raw key string under this policy.
    pub fn parse_key(self, raw: &str) -> Result<IdempotencyKey, IdempotencyKeyError> {
        IdempotencyKey::parse(raw, self)
    }

    /// Parses an optional raw key header under this policy.
    pub fn parse_optional_key(
        self,
        raw: Option<&str>,
    ) -> Result<Option<IdempotencyKey>, IdempotencyKeyError> {
        IdempotencyKey::parse_optional(raw, self)
    }

    /// Re-validates an already constructed [`IdempotencyKey`] against this operation's policy.
    pub fn validate_key(self, key: &IdempotencyKey) -> Result<(), IdempotencyKeyError> {
        validate_idempotency_key_str(key.as_str(), self)
    }

    /// Evaluates a stored idempotency record using this policy's mismatch rule (`422` vs `409`).
    pub fn evaluate_replay<T: DeserializeOwned>(
        self,
        operation: &str,
        request_digest: &str,
        stored: Option<StoredIdempotencyRecord<'_>>,
    ) -> Result<IdempotencyOutcome<T>, ApplicationError> {
        evaluate_idempotency_replay(operation, request_digest, stored, self.mismatch)
    }

    /// Evaluates a stored 32-byte digest binding using this policy's mismatch rule (`422` vs `409`).
    pub fn evaluate_digest_binding(
        self,
        operation: &str,
        request_digest: &[u8; 32],
        stored_operation: &str,
        stored_digest: &[u8],
    ) -> Result<(), ApplicationError> {
        evaluate_digest_binding(
            operation,
            request_digest,
            stored_operation,
            stored_digest,
            self.mismatch,
        )
    }
}

/// Validation error returned when parsing an [`IdempotencyKey`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IdempotencyKeyError {
    #[error("required idempotency key is missing")]
    Missing,
    #[error("idempotency key must not be empty")]
    Empty,
    #[error("idempotency key length {len} exceeds maximum {max} bytes")]
    TooLong { len: usize, max: usize },
    #[error("idempotency key contains an invalid character")]
    InvalidCharacter,
}

impl From<IdempotencyKeyError> for ApplicationError {
    fn from(err: IdempotencyKeyError) -> Self {
        match err {
            IdempotencyKeyError::Missing => Self::bad_request(
                "IDEMPOTENCY_KEY_REQUIRED",
                "Idempotency-Key header is required",
            ),
            other => Self::bad_request("INVALID_IDEMPOTENCY_KEY", "Invalid Idempotency-Key")
                .with_detail(other.to_string()),
        }
    }
}

/// Validated idempotency key parsed according to an [`IdempotencyPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdempotencyKey(String);

impl IdempotencyKey {
    /// Parses a raw key string according to `policy`.
    pub fn parse(raw: &str, policy: IdempotencyPolicy) -> Result<Self, IdempotencyKeyError> {
        validate_idempotency_key_str(raw, policy)?;
        Ok(Self(raw.to_owned()))
    }

    /// Parses an optional raw key header according to `policy`, rejecting `None` when
    /// `policy.required` is `true`.
    pub fn parse_optional(
        raw: Option<&str>,
        policy: IdempotencyPolicy,
    ) -> Result<Option<Self>, IdempotencyKeyError> {
        match raw {
            None if policy.required => Err(IdempotencyKeyError::Missing),
            None => Ok(None),
            Some(value) => Self::parse(value, policy).map(Some),
        }
    }

    /// Convenience helper enforcing [`IdempotencyPolicy::OPTIONAL_128_PRINTABLE`].
    pub fn parse_printable_128(raw: &str) -> Result<Self, IdempotencyKeyError> {
        Self::parse(raw, IdempotencyPolicy::OPTIONAL_128_PRINTABLE)
    }

    /// Convenience helper enforcing [`IdempotencyPolicy::REQUIRED_160_SAFE`].
    pub fn parse_safe_160(raw: &str) -> Result<Self, IdempotencyKeyError> {
        Self::parse(raw, IdempotencyPolicy::REQUIRED_160_SAFE)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn into_inner(self) -> String {
        self.0
    }
}

fn validate_idempotency_key_str(
    value: &str,
    policy: IdempotencyPolicy,
) -> Result<(), IdempotencyKeyError> {
    let bytes = value.as_bytes();
    if bytes.is_empty() {
        return Err(IdempotencyKeyError::Empty);
    }
    if bytes.len() > policy.max_len {
        return Err(IdempotencyKeyError::TooLong {
            len: bytes.len(),
            max: policy.max_len,
        });
    }
    match policy.charset {
        IdempotencyKeyCharset::PrintableAscii => {
            if value.trim().is_empty() {
                return Err(IdempotencyKeyError::Empty);
            }
            if !bytes.iter().all(|b| (0x20..=0x7e).contains(b)) {
                return Err(IdempotencyKeyError::InvalidCharacter);
            }
        }
        IdempotencyKeyCharset::AsciiSafe => {
            if !bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-'))
            {
                return Err(IdempotencyKeyError::InvalidCharacter);
            }
        }
    }
    Ok(())
}

impl fmt::Display for IdempotencyKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Deref for IdempotencyKey {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<str> for IdempotencyKey {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Borrow<str> for IdempotencyKey {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl Serialize for IdempotencyKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for IdempotencyKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(
            &raw,
            IdempotencyPolicy {
                required: true,
                max_len: MAX_SAFE_IDEMPOTENCY_KEY_LEN,
                charset: IdempotencyKeyCharset::PrintableAscii,
                mismatch: IdempotencyMismatchPolicy::Rejected422,
            },
        )
        .map_err(serde::de::Error::custom)
    }
}

/// Validation error returned when constructing an [`IdempotencyScope`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdempotencyScopeError {
    #[error("idempotency scope kind must trim to 1..={MAX_SCOPE_KIND_LEN} non-control bytes")]
    InvalidScopeKind,
    #[error("GLOBAL idempotency scope must use an empty scope key")]
    GlobalScopeMustHaveEmptyKey,
    #[error(
        "non-GLOBAL idempotency scope key must trim to 1..={MAX_SCOPE_KEY_LEN} non-control bytes"
    )]
    InvalidScopeKey,
}

impl From<IdempotencyScopeError> for ApplicationError {
    fn from(err: IdempotencyScopeError) -> Self {
        Self::bad_request("INVALID_IDEMPOTENCY_SCOPE", "Invalid idempotency scope")
            .with_detail(err.to_string())
    }
}

/// Validated idempotency scope enforcing the `GLOBAL` empty-key invariant and bounded
/// non-control characters for scoped kinds/keys.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdempotencyScope {
    scope_kind: Cow<'static, str>,
    scope_key: Cow<'static, str>,
}

impl IdempotencyScope {
    /// Global scope (`scope_kind = "GLOBAL"`, `scope_key = ""`).
    pub const GLOBAL: Self = Self {
        scope_kind: Cow::Borrowed(GLOBAL_SCOPE_KIND),
        scope_key: Cow::Borrowed(""),
    };

    /// Validates and constructs an [`IdempotencyScope`].
    pub fn new(scope_kind: &str, scope_key: &str) -> Result<Self, IdempotencyScopeError> {
        let is_valid = |s: &str, max: usize| {
            !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control)
        };

        let kind = scope_kind.trim();
        if !is_valid(kind, MAX_SCOPE_KIND_LEN) {
            return Err(IdempotencyScopeError::InvalidScopeKind);
        }
        if kind == GLOBAL_SCOPE_KIND {
            return if scope_key.is_empty() {
                Ok(Self::GLOBAL)
            } else {
                Err(IdempotencyScopeError::GlobalScopeMustHaveEmptyKey)
            };
        }

        let key = scope_key.trim();
        if !is_valid(key, MAX_SCOPE_KEY_LEN) {
            return Err(IdempotencyScopeError::InvalidScopeKey);
        }
        Ok(Self {
            scope_kind: Cow::Owned(kind.to_owned()),
            scope_key: Cow::Owned(key.to_owned()),
        })
    }

    #[must_use]
    pub fn scope_kind(&self) -> &str {
        self.scope_kind.as_ref()
    }

    #[must_use]
    pub fn scope_key(&self) -> &str {
        self.scope_key.as_ref()
    }

    #[must_use]
    pub fn is_global(&self) -> bool {
        self.scope_kind.as_ref() == GLOBAL_SCOPE_KIND
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawIdempotencyScope {
    scope_kind: String,
    scope_key: String,
}

impl Serialize for IdempotencyScope {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        RawIdempotencyScope {
            scope_kind: self.scope_kind.as_ref().to_owned(),
            scope_key: self.scope_key.as_ref().to_owned(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for IdempotencyScope {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawIdempotencyScope::deserialize(deserializer)?;
        Self::new(&raw.scope_kind, &raw.scope_key).map_err(serde::de::Error::custom)
    }
}

/// Result of evaluating a stored idempotency record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdempotencyOutcome<T> {
    /// No prior record exists; caller should execute the mutation and persist the result.
    Fresh,
    /// Exact `(operation, request_digest)` match found; caller should replay the cached response.
    Replay { status_code: u16, response: T },
}

/// Legacy `0.2` errors encountered when validating a previously stored idempotency record.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoredIdempotencyError {
    #[error("idempotency key reused with different request parameters")]
    Mismatch,
    #[error("corrupt stored idempotency status_code `{status}`")]
    CorruptStatusCode { status: i64 },
    #[error("corrupt stored idempotency response JSON: {reason}")]
    CorruptPayload { reason: String },
}

/// Snapshot of a persisted idempotency record retaining its historical operation and request digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredIdempotencyRecord<'a> {
    pub operation: &'a str,
    pub request_digest: &'a str,
    pub status_code: i64,
    pub response_json: &'a str,
}

/// Computes a deterministic SHA-256 hex digest over the JSON serialization of `payload`.
pub fn compute_payload_sha256<P: Serialize>(payload: &P) -> Result<String, serde_json::Error> {
    let bytes = serde_json::to_vec(payload)?;
    Ok(sha256_hex(&bytes))
}

/// Computes a deterministic 32-byte raw SHA-256 digest over the JSON serialization of `payload`.
pub fn compute_payload_sha256_bytes<P: Serialize>(
    payload: &P,
) -> Result<[u8; 32], serde_json::Error> {
    let bytes = serde_json::to_vec(payload)?;
    Ok(sha256(&bytes))
}

/// Legacy `0.2` evaluator for a stored idempotency row against `(endpoint, request_hash)`.
///
/// - Rejects endpoint or hash mismatch with [`StoredIdempotencyError::Mismatch`].
/// - Rejects HTTP status codes outside `100..=599` with [`StoredIdempotencyError::CorruptStatusCode`].
/// - Rejects invalid JSON with [`StoredIdempotencyError::CorruptPayload`].
/// - Otherwise returns [`IdempotencyOutcome::Replay`].
pub fn evaluate_stored_idempotency<T: DeserializeOwned>(
    endpoint: &str,
    request_hash: &str,
    stored_endpoint: &str,
    stored_hash: &str,
    status_i64: i64,
    response_json: &str,
) -> Result<IdempotencyOutcome<T>, StoredIdempotencyError> {
    if stored_endpoint != endpoint
        || !constant_time_eq(stored_hash.as_bytes(), request_hash.as_bytes())
    {
        return Err(StoredIdempotencyError::Mismatch);
    }

    let status_code = u16::try_from(status_i64)
        .ok()
        .filter(|&code| (100..=599).contains(&code))
        .ok_or(StoredIdempotencyError::CorruptStatusCode { status: status_i64 })?;

    let response: T = serde_json::from_str(response_json).map_err(|err| {
        StoredIdempotencyError::CorruptPayload {
            reason: err.to_string(),
        }
    })?;

    Ok(IdempotencyOutcome::Replay {
        status_code,
        response,
    })
}

/// Evaluates an optional stored idempotency record against the incoming `(operation, request_digest)`
/// under `mismatch_policy` (`422` vs `409`), converting corrupt stored rows into [`CorruptFact`].
///
/// # Examples
///
/// ```
/// use serde::{Deserialize, Serialize};
/// use svrkit_core::{
///     IdempotencyMismatchPolicy, IdempotencyOutcome, StoredIdempotencyRecord,
///     compute_payload_sha256, evaluate_idempotency_replay,
/// };
///
/// #[derive(Serialize)]
/// struct Cmd { qty: u32 }
/// #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
/// struct Receipt { id: String }
///
/// let digest = compute_payload_sha256(&Cmd { qty: 2 }).expect("hash");
/// let record = StoredIdempotencyRecord {
///     operation: "POST /orders",
///     request_digest: &digest,
///     status_code: 201,
///     response_json: r#"{"id":"ord-1"}"#,
/// };
/// let out: IdempotencyOutcome<Receipt> = evaluate_idempotency_replay(
///     "POST /orders",
///     &digest,
///     Some(record),
///     IdempotencyMismatchPolicy::Rejected422,
/// ).expect("replay");
/// assert_eq!(
///     out,
///     IdempotencyOutcome::Replay {
///         status_code: 201,
///         response: Receipt { id: "ord-1".into() },
///     }
/// );
/// ```
pub fn evaluate_idempotency_replay<T: DeserializeOwned>(
    operation: &str,
    request_digest: &str,
    stored: Option<StoredIdempotencyRecord<'_>>,
    mismatch_policy: IdempotencyMismatchPolicy,
) -> Result<IdempotencyOutcome<T>, ApplicationError> {
    let Some(record) = stored else {
        return Ok(IdempotencyOutcome::Fresh);
    };

    if record.operation.trim().is_empty() {
        return Err(CorruptFact::new(
            "idempotency_records",
            "operation",
            "stored operation is blank",
        )
        .into());
    }
    if record.request_digest.trim().is_empty() {
        return Err(CorruptFact::new(
            "idempotency_records",
            "request_digest",
            "stored request digest is blank",
        )
        .into());
    }

    if record.operation != operation
        || !constant_time_eq(record.request_digest.as_bytes(), request_digest.as_bytes())
    {
        return Err(mismatch_policy.to_application_error());
    }

    let status_code = u16::try_from(record.status_code)
        .ok()
        .filter(|&code| (100..=599).contains(&code))
        .ok_or_else(|| {
            CorruptFact::new(
                "idempotency_records",
                "status_code",
                format!("invalid HTTP status_code `{}`", record.status_code),
            )
        })?;

    let response: T = serde_json::from_str(record.response_json)
        .map_err(|err| CorruptFact::decode("idempotency_records", "response_json", err))?;

    Ok(IdempotencyOutcome::Replay {
        status_code,
        response,
    })
}

/// Validates a binary 32-byte digest + operation binding (for resource-ID / receipt stores).
///
/// - Corrupt stored operation (blank) or non-32-byte digest returns [`CorruptFact`] (`500`).
/// - Mismatched operation or digest returns `mismatch_policy.to_application_error()` (`422` or `409`).
/// - Exact match returns `Ok(())`.
pub fn evaluate_digest_binding(
    operation: &str,
    request_digest: &[u8; 32],
    stored_operation: &str,
    stored_digest: &[u8],
    mismatch_policy: IdempotencyMismatchPolicy,
) -> Result<(), ApplicationError> {
    if stored_operation.trim().is_empty() {
        return Err(CorruptFact::new(
            "idempotency_receipts",
            "operation",
            "stored operation is blank",
        )
        .into());
    }
    if stored_digest.len() != 32 {
        return Err(CorruptFact::new(
            "idempotency_receipts",
            "request_digest",
            format!(
                "stored digest must be 32 bytes, got {}",
                stored_digest.len()
            ),
        )
        .into());
    }
    if stored_operation != operation || !constant_time_eq(stored_digest, request_digest) {
        return Err(mismatch_policy.to_application_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};

    use crate::error::ErrorKind;

    use super::*;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct Req {
        id: String,
        qty: u32,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct Resp {
        order_id: String,
    }

    #[test]
    fn compute_payload_sha256_is_deterministic_and_distinct() {
        let a = Req {
            id: "item-1".into(),
            qty: 1,
        };
        let b = Req {
            id: "item-1".into(),
            qty: 2,
        };
        let h1 = compute_payload_sha256(&a).unwrap();
        let h2 = compute_payload_sha256(&a).unwrap();
        let h3 = compute_payload_sha256(&b).unwrap();
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64);
        assert_ne!(h1, h3);

        let raw1 = compute_payload_sha256_bytes(&a).unwrap();
        let raw2 = compute_payload_sha256_bytes(&b).unwrap();
        assert_ne!(raw1, raw2);
        assert_eq!(crate::crypto::hex_lower(&raw1), h1);
    }

    #[test]
    fn evaluate_stored_idempotency_preserves_02_behavior() {
        let payload = Resp {
            order_id: "ord-42".into(),
        };
        let json = serde_json::to_string(&payload).unwrap();

        let replay: IdempotencyOutcome<Resp> = evaluate_stored_idempotency(
            "POST /orders",
            "hash-a",
            "POST /orders",
            "hash-a",
            201,
            &json,
        )
        .unwrap();
        assert_eq!(
            replay,
            IdempotencyOutcome::Replay {
                status_code: 201,
                response: payload,
            }
        );

        assert_eq!(
            evaluate_stored_idempotency::<Resp>(
                "POST /orders",
                "hash-a",
                "POST /orders",
                "hash-b",
                201,
                &json,
            ),
            Err(StoredIdempotencyError::Mismatch)
        );
        assert_eq!(
            evaluate_stored_idempotency::<Resp>(
                "POST /orders",
                "hash-a",
                "POST /other",
                "hash-a",
                201,
                &json,
            ),
            Err(StoredIdempotencyError::Mismatch)
        );
        assert_eq!(
            evaluate_stored_idempotency::<Resp>(
                "POST /orders",
                "hash-a",
                "POST /orders",
                "hash-a",
                999,
                &json,
            ),
            Err(StoredIdempotencyError::CorruptStatusCode { status: 999 })
        );
        assert_eq!(
            evaluate_stored_idempotency::<Resp>(
                "POST /orders",
                "hash-a",
                "POST /orders",
                "hash-a",
                99,
                &json,
            ),
            Err(StoredIdempotencyError::CorruptStatusCode { status: 99 })
        );
        assert!(matches!(
            evaluate_stored_idempotency::<Resp>(
                "POST /orders",
                "hash-a",
                "POST /orders",
                "hash-a",
                200,
                "{not-json",
            ),
            Err(StoredIdempotencyError::CorruptPayload { .. })
        ));
    }

    #[test]
    fn idempotency_key_policies_table_driven_validation() {
        let opt_128 = IdempotencyPolicy::OPTIONAL_128_PRINTABLE;
        let req_160 = IdempotencyPolicy::REQUIRED_160_SAFE;

        // Optional vs Required on None.
        assert_eq!(IdempotencyKey::parse_optional(None, opt_128), Ok(None));
        let missing = IdempotencyKey::parse_optional(None, req_160).unwrap_err();
        assert_eq!(missing, IdempotencyKeyError::Missing);
        let missing_err = ApplicationError::from(missing);
        assert_eq!(missing_err.kind(), ErrorKind::BadRequest);
        assert_eq!(missing_err.status_code(), 400);
        assert_eq!(missing_err.code(), "IDEMPOTENCY_KEY_REQUIRED");
        assert_eq!(missing_err.title(), "Idempotency-Key header is required");

        for invalid in [
            IdempotencyKeyError::Empty,
            IdempotencyKeyError::TooLong { len: 161, max: 160 },
            IdempotencyKeyError::InvalidCharacter,
        ] {
            let err = ApplicationError::from(invalid);
            assert_eq!(err.kind(), ErrorKind::BadRequest);
            assert_eq!(err.status_code(), 400);
            assert_eq!(err.code(), "INVALID_IDEMPOTENCY_KEY");
        }

        // Printable-128 accepts printable ASCII up to 128 bytes, rejects blank/control/non-ASCII/>128.
        assert!(IdempotencyKey::parse_printable_128("key with space!@#").is_ok());
        assert!(IdempotencyKey::parse_printable_128(&"k".repeat(128)).is_ok());
        assert_eq!(
            IdempotencyKey::parse_printable_128(&"k".repeat(129)),
            Err(IdempotencyKeyError::TooLong { len: 129, max: 128 })
        );
        assert_eq!(
            IdempotencyKey::parse_printable_128(""),
            Err(IdempotencyKeyError::Empty)
        );
        assert_eq!(
            IdempotencyKey::parse_printable_128("   "),
            Err(IdempotencyKeyError::Empty)
        );
        assert_eq!(
            IdempotencyKey::parse_printable_128("bad\nkey"),
            Err(IdempotencyKeyError::InvalidCharacter)
        );
        assert_eq!(
            IdempotencyKey::parse_printable_128("bad\x7fkey"),
            Err(IdempotencyKeyError::InvalidCharacter)
        );

        // Safe-160 accepts [A-Za-z0-9._:/-] up to 160 bytes, rejects spaces/@/?/unicode/>160.
        assert!(IdempotencyKey::parse_safe_160("cmd:2026/01_v2.draft-ok:AZ09").is_ok());
        assert!(IdempotencyKey::parse_safe_160(&"a".repeat(160)).is_ok());
        assert_eq!(
            IdempotencyKey::parse_safe_160(&"a".repeat(161)),
            Err(IdempotencyKeyError::TooLong { len: 161, max: 160 })
        );
        for bad in [
            " ",
            " cmd:1",
            "cmd\n1",
            "cmd\0a",
            "cmd@1",
            "cmd?1",
            "key\u{2003}",
        ] {
            assert_eq!(
                IdempotencyKey::parse_safe_160(bad),
                Err(IdempotencyKeyError::InvalidCharacter),
                "expected InvalidCharacter for {bad:?}"
            );
        }

        // Operation-level override & policy helper methods.
        let op_policy = req_160
            .with_required(false)
            .with_max_len(32)
            .with_mismatch(IdempotencyMismatchPolicy::Rejected422);
        assert_eq!(op_policy.parse_optional_key(None), Ok(None));
        assert_eq!(
            op_policy.parse_optional_key(Some("")),
            Err(IdempotencyKeyError::Empty)
        );
        assert_eq!(
            op_policy.parse_key(&"a".repeat(33)),
            Err(IdempotencyKeyError::TooLong { len: 33, max: 32 })
        );
        let key_with_space = opt_128.parse_key("ok space").unwrap();
        assert_eq!(
            req_160.validate_key(&key_with_space),
            Err(IdempotencyKeyError::InvalidCharacter)
        );

        // Serde deserialization validates IdempotencyKey invariants.
        assert_eq!(
            serde_json::from_str::<IdempotencyKey>(r#""cmd:2026/01""#)
                .unwrap()
                .as_str(),
            "cmd:2026/01"
        );
        assert!(serde_json::from_str::<IdempotencyKey>(r#""""#).is_err());
        assert!(serde_json::from_str::<IdempotencyKey>(r#""   ""#).is_err());
        assert!(serde_json::from_str::<IdempotencyKey>(r#""bad\nkey""#).is_err());
        let over_160 = serde_json::to_string(&"a".repeat(161)).unwrap();
        assert!(serde_json::from_str::<IdempotencyKey>(&over_160).is_err());
    }

    #[test]
    fn idempotency_scope_enforces_global_empty_key_and_bounds() {
        assert_eq!(
            IdempotencyScope::new("GLOBAL", "").unwrap(),
            IdempotencyScope::GLOBAL
        );
        assert!(IdempotencyScope::GLOBAL.is_global());

        let over_kind = "K".repeat(MAX_SCOPE_KIND_LEN + 1);
        let over_key = "v".repeat(MAX_SCOPE_KEY_LEN + 1);
        let cases = [
            (
                "GLOBAL",
                "non-empty",
                IdempotencyScopeError::GlobalScopeMustHaveEmptyKey,
            ),
            (
                "GLOBAL",
                " ",
                IdempotencyScopeError::GlobalScopeMustHaveEmptyKey,
            ),
            ("", "k", IdempotencyScopeError::InvalidScopeKind),
            ("   ", "k", IdempotencyScopeError::InvalidScopeKind),
            ("KIND\x1fBAD", "k", IdempotencyScopeError::InvalidScopeKind),
            (
                over_kind.as_str(),
                "k",
                IdempotencyScopeError::InvalidScopeKind,
            ),
            ("TENANT", "", IdempotencyScopeError::InvalidScopeKey),
            ("TENANT", "   ", IdempotencyScopeError::InvalidScopeKey),
            ("TENANT", "a\x1fb", IdempotencyScopeError::InvalidScopeKey),
            (
                "TENANT",
                over_key.as_str(),
                IdempotencyScopeError::InvalidScopeKey,
            ),
        ];
        for (kind, key, expected) in cases {
            assert_eq!(IdempotencyScope::new(kind, key), Err(expected));
        }

        let max_key = "v".repeat(MAX_SCOPE_KEY_LEN);
        let scoped = IdempotencyScope::new(" TENANT ", &format!(" {max_key} ")).unwrap();
        assert_eq!(scoped.scope_kind(), "TENANT");
        assert_eq!(scoped.scope_key(), max_key);
        assert!(!scoped.is_global());

        // Serde round-trip validates on deserialize.
        let json = serde_json::to_string(&scoped).unwrap();
        assert_eq!(
            serde_json::from_str::<IdempotencyScope>(&json).unwrap(),
            scoped
        );
        assert!(
            serde_json::from_str::<IdempotencyScope>(
                r#"{"scopeKind":"GLOBAL","scopeKey":"forbidden"}"#
            )
            .is_err()
        );
    }

    #[test]
    fn evaluate_idempotency_replay_and_digest_binding_table_driven() {
        let valid_json = r#"{"order_id":"ord-7"}"#;
        let rec = StoredIdempotencyRecord {
            operation: "POST /orders",
            request_digest: "digest-a",
            status_code: 201,
            response_json: valid_json,
        };

        // 1. Fresh
        assert_eq!(
            evaluate_idempotency_replay::<Resp>(
                "POST /orders",
                "digest-a",
                None,
                IdempotencyMismatchPolicy::Rejected422,
            )
            .unwrap(),
            IdempotencyOutcome::Fresh
        );

        // 2. Exact Replay
        assert_eq!(
            evaluate_idempotency_replay::<Resp>(
                "POST /orders",
                "digest-a",
                Some(rec),
                IdempotencyMismatchPolicy::Rejected422,
            )
            .unwrap(),
            IdempotencyOutcome::Replay {
                status_code: 201,
                response: Resp {
                    order_id: "ord-7".into(),
                },
            }
        );

        // 3. Mismatch -> 422 or 409
        let err_422 = evaluate_idempotency_replay::<Resp>(
            "POST /orders",
            "digest-b",
            Some(rec),
            IdempotencyMismatchPolicy::Rejected422,
        )
        .unwrap_err();
        assert_eq!(err_422.kind(), ErrorKind::Validation);
        assert_eq!(err_422.status_code(), 422);
        assert_eq!(err_422.code(), "IDEMPOTENCY_KEY_REUSED");

        let err_409 = evaluate_idempotency_replay::<Resp>(
            "POST /other",
            "digest-a",
            Some(rec),
            IdempotencyMismatchPolicy::Conflict409,
        )
        .unwrap_err();
        assert_eq!(err_409.kind(), ErrorKind::Conflict);
        assert_eq!(err_409.status_code(), 409);
        assert_eq!(err_409.code(), "IDEMPOTENCY_KEY_REUSED");

        // 4. Corrupt stored rows -> CorruptFact (500)
        for bad_rec in [
            StoredIdempotencyRecord {
                operation: "  ",
                ..rec
            },
            StoredIdempotencyRecord {
                request_digest: "",
                ..rec
            },
            StoredIdempotencyRecord {
                status_code: 99,
                ..rec
            },
            StoredIdempotencyRecord {
                status_code: 600,
                ..rec
            },
            StoredIdempotencyRecord {
                response_json: "{corrupt",
                ..rec
            },
        ] {
            let err = evaluate_idempotency_replay::<Resp>(
                "POST /orders",
                "digest-a",
                Some(bad_rec),
                IdempotencyMismatchPolicy::Rejected422,
            )
            .unwrap_err();
            assert_eq!(err.status_code(), 500);
            assert!(err.is_corrupt_fact());
        }

        // 5. Historical request digest is retained across mismatch and subsequent valid replay.
        let policy_422 = IdempotencyPolicy::OPTIONAL_128_PRINTABLE;
        let policy_409 = IdempotencyPolicy::REQUIRED_160_SAFE;
        assert_eq!(
            policy_422
                .evaluate_replay::<Resp>("POST /orders", "digest-other", Some(rec))
                .unwrap_err()
                .status_code(),
            422
        );
        assert_eq!(
            policy_409
                .evaluate_replay::<Resp>("POST /orders", "digest-other", Some(rec))
                .unwrap_err()
                .status_code(),
            409
        );
        assert_eq!(rec.request_digest, "digest-a");
        assert_eq!(
            policy_422
                .evaluate_replay::<Resp>("POST /orders", "digest-a", Some(rec))
                .unwrap(),
            IdempotencyOutcome::Replay {
                status_code: 201,
                response: Resp {
                    order_id: "ord-7".into(),
                },
            }
        );

        // 6. Binary 32-byte digest binding evaluation.
        let dig_a = [0xAA_u8; 32];
        let dig_b = [0xBB_u8; 32];
        assert!(
            policy_409
                .evaluate_digest_binding("CREATE_ORDER", &dig_a, "CREATE_ORDER", &dig_a)
                .is_ok()
        );
        assert_eq!(
            policy_409
                .evaluate_digest_binding("CREATE_ORDER", &dig_a, "CREATE_ORDER", &dig_b)
                .unwrap_err()
                .status_code(),
            409
        );
        assert_eq!(
            policy_422
                .evaluate_digest_binding("CREATE_ORDER", &dig_a, "OTHER_OP", &dig_a)
                .unwrap_err()
                .status_code(),
            422
        );
        for bad_digest in [&[][..], &[0xAA; 31][..], &[0xAA; 33][..]] {
            assert!(
                policy_409
                    .evaluate_digest_binding("CREATE_ORDER", &dig_a, "CREATE_ORDER", bad_digest)
                    .unwrap_err()
                    .is_corrupt_fact()
            );
        }
        assert!(
            policy_409
                .evaluate_digest_binding("CREATE_ORDER", &dig_a, "  ", &dig_a)
                .unwrap_err()
                .is_corrupt_fact()
        );
    }
}
