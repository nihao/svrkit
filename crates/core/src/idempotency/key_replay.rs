//! Pure, protocol- and database-agnostic idempotency key/scope validation, payload hashing,
//! and replay/mismatch/corruption evaluation.

use core::borrow::Borrow;
use core::fmt;
use core::ops::Deref;
use std::borrow::Cow;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de::DeserializeOwned};

use crate::canonical_json::{canonical_serialize_sha256, canonical_serialize_sha256_bytes};
use crate::crypto::{Sha256Writer, constant_time_eq};
use crate::error::{ApplicationError, DataIntegrityError};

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

/// Value-typed idempotency key validation policy supporting global defaults and per-operation
/// overrides (`required`, `max_len`, and `charset`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IdempotencyPolicy {
    required: bool,
    max_len: usize,
    charset: IdempotencyKeyCharset,
}

impl IdempotencyPolicy {
    /// Optional key, up to `128` printable ASCII bytes.
    pub const OPTIONAL_128_PRINTABLE: Self = Self {
        required: false,
        max_len: MAX_PRINTABLE_IDEMPOTENCY_KEY_LEN,
        charset: IdempotencyKeyCharset::PrintableAscii,
    };

    /// Required key, up to `160` `[A-Za-z0-9._:/-]` bytes.
    pub const REQUIRED_160_SAFE: Self = Self {
        required: true,
        max_len: MAX_SAFE_IDEMPOTENCY_KEY_LEN,
        charset: IdempotencyKeyCharset::AsciiSafe,
    };

    /// Overrides whether the idempotency key is required for a specific operation.
    #[must_use]
    pub const fn with_required(mut self, required: bool) -> Self {
        self.required = required;
        self
    }

    /// Overrides the maximum permitted key length in bytes for a specific operation
    /// (clamped to `1..=MAX_SAFE_IDEMPOTENCY_KEY_LEN`).
    #[must_use]
    pub const fn with_max_len(mut self, max_len: usize) -> Self {
        self.max_len = if max_len == 0 {
            1
        } else if max_len > MAX_SAFE_IDEMPOTENCY_KEY_LEN {
            MAX_SAFE_IDEMPOTENCY_KEY_LEN
        } else {
            max_len
        };
        self
    }

    /// Overrides the allowed character set for a specific operation.
    #[must_use]
    pub const fn with_charset(mut self, charset: IdempotencyKeyCharset) -> Self {
        self.charset = charset;
        self
    }

    /// Returns whether an idempotency key is required under this policy.
    #[must_use]
    pub const fn is_required(&self) -> bool {
        self.required
    }

    /// Returns the maximum permitted key length in bytes (`1..=MAX_SAFE_IDEMPOTENCY_KEY_LEN`).
    #[must_use]
    pub const fn max_len(&self) -> usize {
        self.max_len
    }

    /// Returns the allowed character set under this policy.
    #[must_use]
    pub const fn charset(&self) -> IdempotencyKeyCharset {
        self.charset
    }

    /// Parses a raw key string under this policy.
    pub fn parse_key(self, raw: &str) -> Result<IdempotencyKey, IdempotencyKeyError> {
        IdempotencyKey::parse(raw, self)
    }

    /// Parses an optional raw key under this policy.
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
            IdempotencyKeyError::Missing => {
                Self::bad_request("IDEMPOTENCY_KEY_REQUIRED", "Idempotency key is required")
            }
            other => Self::bad_request("INVALID_IDEMPOTENCY_KEY", "Invalid idempotency key")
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

    /// Parses an optional raw key according to `policy`, rejecting `None` when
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
            if value.trim() != value || !bytes.iter().all(|b| (0x20..=0x7e).contains(b)) {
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

impl core::str::FromStr for IdempotencyKey {
    type Err = IdempotencyKeyError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(
            value,
            IdempotencyPolicy {
                required: true,
                max_len: MAX_SAFE_IDEMPOTENCY_KEY_LEN,
                charset: IdempotencyKeyCharset::PrintableAscii,
            },
        )
    }
}

impl TryFrom<&str> for IdempotencyKey {
    type Error = IdempotencyKeyError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl TryFrom<String> for IdempotencyKey {
    type Error = IdempotencyKeyError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        validate_idempotency_key_str(
            &value,
            IdempotencyPolicy {
                required: true,
                max_len: MAX_SAFE_IDEMPOTENCY_KEY_LEN,
                charset: IdempotencyKeyCharset::PrintableAscii,
            },
        )?;
        Ok(Self(value))
    }
}

#[cfg(feature = "utoipa")]
impl utoipa::PartialSchema for IdempotencyKey {
    fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
        utoipa::openapi::ObjectBuilder::new()
            .schema_type(utoipa::openapi::schema::SchemaType::Type(
                utoipa::openapi::Type::String,
            ))
            .min_length(Some(1))
            .max_length(Some(MAX_SAFE_IDEMPOTENCY_KEY_LEN))
            .into()
    }
}

#[cfg(feature = "utoipa")]
impl utoipa::ToSchema for IdempotencyKey {}

#[cfg(feature = "schemars")]
impl schemars::JsonSchema for IdempotencyKey {
    fn schema_name() -> String {
        "IdempotencyKey".to_owned()
    }

    fn json_schema(_gen: &mut schemars::r#gen::SchemaGenerator) -> schemars::schema::Schema {
        let mut obj = schemars::schema::SchemaObject {
            instance_type: Some(schemars::schema::InstanceType::String.into()),
            ..Default::default()
        };
        let string = obj.string();
        string.min_length = Some(1);
        string.max_length = Some(MAX_SAFE_IDEMPOTENCY_KEY_LEN as u32);
        schemars::schema::Schema::Object(obj)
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
        Self::try_from(raw).map_err(serde::de::Error::custom)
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

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawIdempotencyScope {
    scope_kind: String,
    scope_key: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RawIdempotencyScopeRef<'a> {
    scope_kind: &'a str,
    scope_key: &'a str,
}

impl Serialize for IdempotencyScope {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        RawIdempotencyScopeRef {
            scope_kind: self.scope_kind.as_ref(),
            scope_key: self.scope_key.as_ref(),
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

/// Pure, protocol-agnostic decision from evaluating a stored idempotency record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdempotencyOutcome<T> {
    /// No prior record exists; caller should execute the mutation and persist the receipt.
    New,
    /// Exact `(operation, request_digest)` match found; caller should replay the decoded receipt.
    Replay(T),
    /// Key was previously bound to a different operation or request digest.
    Mismatch,
}

impl<T> IdempotencyOutcome<T> {
    #[must_use]
    pub const fn is_new(&self) -> bool {
        matches!(self, Self::New)
    }

    #[must_use]
    pub const fn is_replay(&self) -> bool {
        matches!(self, Self::Replay(_))
    }

    #[must_use]
    pub const fn is_mismatch(&self) -> bool {
        matches!(self, Self::Mismatch)
    }
}

/// Default receipt code stored when callers do not specify an explicit receipt code (`200`).
pub const DEFAULT_RECEIPT_CODE: u16 = 200;

/// Minimum permitted persisted receipt code (`100`).
pub const MIN_RECEIPT_CODE: u16 = 100;

/// Maximum permitted persisted receipt code (`599`).
pub const MAX_RECEIPT_CODE: u16 = 599;

/// Persisted protocol-agnostic idempotency receipt carrying a serialized payload and an opaque
/// storage-constrained receipt code (`100..=599`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdempotencyReceipt<T> {
    pub code: u16,
    pub payload: T,
}

impl<T> IdempotencyReceipt<T> {
    /// Creates a receipt with [`DEFAULT_RECEIPT_CODE`] (`200`).
    #[must_use]
    pub const fn new(payload: T) -> Self {
        Self {
            code: DEFAULT_RECEIPT_CODE,
            payload,
        }
    }

    /// Creates a receipt with an explicit storage-constrained receipt `code` (`100..=599`).
    #[must_use]
    pub const fn with_code(code: u16, payload: T) -> Self {
        Self { code, payload }
    }
}

/// Pure, protocol-agnostic outcome of executing a transactional idempotent operation.
///
/// Shared across storage adapters (`SqliteIdempotencyStore`, `PgIdempotencyStore`) so callers
/// match on a single canonical three-branch outcome without turning business mismatch into `Err`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdempotentExecution<R> {
    /// Fresh mutation ran and its receipt was persisted in the active transaction.
    Executed(R),
    /// Stored receipt matched `(operation/resource_kind, digest)`; work was not executed.
    Replayed(R),
    /// Stored receipt bound the key to a different operation or digest; work was not executed.
    Mismatch,
}

impl<R> IdempotentExecution<R> {
    #[must_use]
    pub const fn is_executed(&self) -> bool {
        matches!(self, Self::Executed(_))
    }

    #[must_use]
    pub const fn is_replayed(&self) -> bool {
        matches!(self, Self::Replayed(_))
    }

    #[must_use]
    pub const fn is_mismatch(&self) -> bool {
        matches!(self, Self::Mismatch)
    }

    #[must_use]
    pub const fn receipt(&self) -> Option<&R> {
        match self {
            Self::Executed(receipt) | Self::Replayed(receipt) => Some(receipt),
            Self::Mismatch => None,
        }
    }

    #[must_use]
    pub fn into_receipt(self) -> Option<R> {
        match self {
            Self::Executed(receipt) | Self::Replayed(receipt) => Some(receipt),
            Self::Mismatch => None,
        }
    }
}

/// Pure, protocol-agnostic decision from validating a stored binary 32-byte digest binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DigestBindingOutcome {
    /// Stored `(operation, request_digest)` matches the incoming request.
    Matched,
    /// Stored record binds the key to a different operation or request digest.
    Mismatch,
}

impl DigestBindingOutcome {
    #[must_use]
    pub const fn is_matched(self) -> bool {
        matches!(self, Self::Matched)
    }

    #[must_use]
    pub const fn is_mismatch(self) -> bool {
        matches!(self, Self::Mismatch)
    }
}

/// Snapshot of a persisted idempotency record retaining its historical operation, request digest,
/// and opaque serialized receipt payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredIdempotencyRecord<'a> {
    pub operation: &'a str,
    pub request_digest: &'a str,
    pub payload_json: &'a str,
}

/// Computes a deterministic 64-character lowercase SHA-256 hex digest over the canonical JSON
/// serialization of `payload` (recursively lexicographically sorted object keys).
pub fn compute_payload_sha256<P: Serialize>(payload: &P) -> Result<String, serde_json::Error> {
    canonical_serialize_sha256(payload)
}

/// Computes a deterministic 32-byte raw SHA-256 digest over the canonical JSON serialization of
/// `payload` (recursively lexicographically sorted object keys).
pub fn compute_payload_sha256_bytes<P: Serialize>(
    payload: &P,
) -> Result<[u8; 32], serde_json::Error> {
    canonical_serialize_sha256_bytes(payload)
}

/// Computes the pre-0.9.0 non-canonical JSON SHA-256 hex digest (`serde_json` declaration order)
/// by streaming directly into SHA-256 without intermediate buffer allocation.
///
/// Intended solely for the dual-accept compatibility window during a 0.8 -> 0.9 rollout (one
/// receipt TTL cycle) so in-flight retries against receipts persisted before 0.9.0 continue to
/// replay cleanly. New writes must always persist [`compute_payload_sha256`].
pub fn compute_legacy_payload_sha256<P: Serialize>(
    payload: &P,
) -> Result<String, serde_json::Error> {
    let mut writer = Sha256Writer::new();
    serde_json::to_writer(&mut writer, payload)?;
    Ok(writer.finalize_hex())
}

/// Computes the pre-0.9.0 non-canonical raw 32-byte JSON SHA-256 digest (`serde_json` declaration
/// order) by streaming directly into SHA-256 without intermediate buffer allocation.
///
/// Intended solely for the dual-accept compatibility window during a 0.8 -> 0.9 rollout (one
/// receipt TTL cycle). New writes must always persist [`compute_payload_sha256_bytes`].
pub fn compute_legacy_payload_sha256_bytes<P: Serialize>(
    payload: &P,
) -> Result<[u8; 32], serde_json::Error> {
    let mut writer = Sha256Writer::new();
    serde_json::to_writer(&mut writer, payload)?;
    Ok(writer.finalize_bytes())
}

/// Evaluates an optional stored idempotency record against the incoming `(operation, request_digest)`.
///
/// - Missing record -> `Ok(IdempotencyOutcome::New)`.
/// - Blank stored `operation`, `request_digest`, or `payload_json` -> `Err(DataIntegrityError)`.
/// - Different `operation` or `request_digest` -> `Ok(IdempotencyOutcome::Mismatch)`.
/// - Matching record with invalid JSON payload -> `Err(DataIntegrityError)`.
/// - Matching record with valid JSON payload -> `Ok(IdempotencyOutcome::Replay(receipt))`.
///
/// # Examples
///
/// ```
/// use serde::{Deserialize, Serialize};
/// use svrkit_core::{
///     IdempotencyOutcome, StoredIdempotencyRecord, compute_payload_sha256,
///     evaluate_idempotency_replay,
/// };
///
/// #[derive(Serialize)]
/// struct Cmd { qty: u32 }
/// #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
/// struct Receipt { id: String }
///
/// let digest = compute_payload_sha256(&Cmd { qty: 2 }).expect("hash");
/// let record = StoredIdempotencyRecord {
///     operation: "create_order",
///     request_digest: &digest,
///     payload_json: r#"{"id":"ord-1"}"#,
/// };
/// let out: IdempotencyOutcome<Receipt> =
///     evaluate_idempotency_replay("create_order", &digest, Some(record)).expect("valid record");
/// assert_eq!(out, IdempotencyOutcome::Replay(Receipt { id: "ord-1".into() }));
/// ```
pub fn evaluate_idempotency_replay<T: DeserializeOwned>(
    operation: &str,
    request_digest: &str,
    stored: Option<StoredIdempotencyRecord<'_>>,
) -> Result<IdempotencyOutcome<T>, DataIntegrityError> {
    evaluate_idempotency_replay_with_legacy(operation, request_digest, None, stored)
}

/// Evaluates an optional stored idempotency record against `(operation, request_digest)` while
/// optionally accepting a pre-0.9.0 `legacy_request_digest` during a rollout TTL window.
///
/// All fail-closed corruption checks (blank stored fields, invalid stored JSON) remain identical
/// to [`evaluate_idempotency_replay`].
pub fn evaluate_idempotency_replay_with_legacy<T: DeserializeOwned>(
    operation: &str,
    request_digest: &str,
    legacy_request_digest: Option<&str>,
    stored: Option<StoredIdempotencyRecord<'_>>,
) -> Result<IdempotencyOutcome<T>, DataIntegrityError> {
    let Some(record) = stored else {
        return Ok(IdempotencyOutcome::New);
    };

    if record.operation.trim().is_empty() {
        return Err(DataIntegrityError::new(
            "idempotency_receipts",
            "operation",
            "stored operation is blank",
        ));
    }
    if record.request_digest.trim().is_empty() {
        return Err(DataIntegrityError::new(
            "idempotency_receipts",
            "request_digest",
            "stored request digest is blank",
        ));
    }
    if record.payload_json.trim().is_empty() {
        return Err(DataIntegrityError::new(
            "idempotency_receipts",
            "payload_json",
            "stored payload is blank",
        ));
    }

    let digest_matched =
        constant_time_eq(record.request_digest.as_bytes(), request_digest.as_bytes())
            || legacy_request_digest.is_some_and(|legacy| {
                constant_time_eq(record.request_digest.as_bytes(), legacy.as_bytes())
            });
    if record.operation != operation || !digest_matched {
        return Ok(IdempotencyOutcome::Mismatch);
    }

    let receipt: T = serde_json::from_str(record.payload_json)
        .map_err(|err| DataIntegrityError::decode("idempotency_receipts", "payload_json", err))?;

    Ok(IdempotencyOutcome::Replay(receipt))
}

/// Validates a binary 32-byte digest + operation binding (for resource-ID / receipt stores).
///
/// - Corrupt stored operation (blank) or non-32-byte digest -> `Err(DataIntegrityError)`.
/// - Mismatched operation or digest -> `Ok(DigestBindingOutcome::Mismatch)`.
/// - Exact match -> `Ok(DigestBindingOutcome::Matched)`.
pub fn evaluate_digest_binding(
    operation: &str,
    request_digest: &[u8; 32],
    stored_operation: &str,
    stored_digest: &[u8],
) -> Result<DigestBindingOutcome, DataIntegrityError> {
    evaluate_digest_binding_with_legacy(
        operation,
        request_digest,
        None,
        stored_operation,
        stored_digest,
    )
}

/// Validates a binary 32-byte digest + operation binding while optionally accepting a pre-0.9.0
/// `legacy_request_digest` during a rollout TTL window.
pub fn evaluate_digest_binding_with_legacy(
    operation: &str,
    request_digest: &[u8; 32],
    legacy_request_digest: Option<&[u8; 32]>,
    stored_operation: &str,
    stored_digest: &[u8],
) -> Result<DigestBindingOutcome, DataIntegrityError> {
    if stored_operation.trim().is_empty() {
        return Err(DataIntegrityError::new(
            "idempotency_receipts",
            "operation",
            "stored operation is blank",
        ));
    }
    if stored_digest.len() != 32 {
        return Err(DataIntegrityError::new(
            "idempotency_receipts",
            "request_digest",
            format!(
                "stored digest must be 32 bytes, got {}",
                stored_digest.len()
            ),
        ));
    }
    let digest_matched = constant_time_eq(stored_digest, request_digest)
        || legacy_request_digest.is_some_and(|legacy| constant_time_eq(stored_digest, legacy));
    if stored_operation != operation || !digest_matched {
        return Ok(DigestBindingOutcome::Mismatch);
    }
    Ok(DigestBindingOutcome::Matched)
}

#[cfg(test)]
#[path = "key_replay_tests.rs"]
mod tests;
