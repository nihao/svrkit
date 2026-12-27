//! Pure, zero-Tokio inbound webhook signature verification and replay-window primitives.
//!
//! Supports arbitrary multi-header signature schemes (such as HMAC-SHA256 `t=...,v1=...`,
//! RSA/ECDSA payment gateway callbacks, etc.) through the synchronous [`WebhookVerifier`]
//! contract without pulling heavy asymmetric crypto dependencies into `svrkit-http`.

use std::fmt::Write as _;

use http::HeaderMap;
use svrkit_core::crypto::{constant_time_eq, hex_lower, hmac_sha256_slices};
use svrkit_core::{EpochMs, EpochSecs, SecretString};

/// Default HTTP signature header inspected by [`HmacSha256WebhookVerifier`].
pub const DEFAULT_WEBHOOK_SIGNATURE_HEADER: &str = "x-webhook-signature";

/// Default webhook replay tolerance (`5` minutes in milliseconds).
pub const DEFAULT_WEBHOOK_REPLAY_WINDOW_MS: i64 = 300_000;

/// Fail-closed verification errors returned by [`WebhookVerifier`] and replay checks.
///
/// Error variants intentionally omit raw header values, secrets, and expected digests.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WebhookVerificationError {
    #[error("missing required webhook header `{header}`")]
    MissingHeader { header: &'static str },
    #[error("duplicate webhook header `{header}`")]
    DuplicateHeader { header: &'static str },
    #[error("malformed webhook header `{header}`")]
    MalformedHeader { header: &'static str },
    #[error("webhook timestamp is outside the allowed replay window")]
    TimestampOutOfWindow,
    #[error("webhook signing key identifier is unknown")]
    UnknownKeyId,
    #[error("webhook signature verification failed")]
    InvalidSignature,
    #[error("webhook payload exceeds configured byte limit")]
    PayloadTooLarge,
    #[error("webhook verification failed: {0}")]
    VerificationFailed(&'static str),
}

#[derive(Debug, Clone, Copy)]
enum WebhookHeadersInner<'a> {
    Pairs(&'a [(String, String)]),
    HeaderMap(&'a HeaderMap),
}

/// ASCII case-insensitive multi-header view over inbound HTTP headers (backed by either owned
/// `(name, value)` pairs or a borrowed [`http::HeaderMap`]).
#[derive(Debug, Clone, Copy)]
pub struct WebhookHeaders<'a> {
    inner: WebhookHeadersInner<'a>,
}

impl<'a> WebhookHeaders<'a> {
    /// Creates a view over a slice of `(name, value)` pairs.
    #[must_use]
    pub const fn from_pairs(pairs: &'a [(String, String)]) -> Self {
        Self {
            inner: WebhookHeadersInner::Pairs(pairs),
        }
    }

    /// Creates a zero-allocation view over an [`http::HeaderMap`].
    #[must_use]
    pub const fn from_header_map(headers: &'a HeaderMap) -> Self {
        Self {
            inner: WebhookHeadersInner::HeaderMap(headers),
        }
    }

    /// Returns the first UTF-8 header value matching `name` (ASCII case-insensitive).
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&'a str> {
        match self.inner {
            WebhookHeadersInner::Pairs(pairs) => pairs
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str()),
            WebhookHeadersInner::HeaderMap(map) => map.get(name).and_then(|v| v.to_str().ok()),
        }
    }

    /// Returns all UTF-8 header values matching `name` (ASCII case-insensitive) in arrival order.
    #[must_use]
    pub fn get_all(&self, name: &str) -> Vec<&'a str> {
        match self.inner {
            WebhookHeadersInner::Pairs(pairs) => pairs
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
                .collect(),
            WebhookHeadersInner::HeaderMap(map) => map
                .get_all(name)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .collect(),
        }
    }

    /// Requires exactly one non-empty UTF-8 header matching `name`, rejecting missing, non-UTF-8,
    /// or duplicate headers fail-closed.
    pub fn require_single(&self, name: &'static str) -> Result<&'a str, WebhookVerificationError> {
        match self.inner {
            WebhookHeadersInner::Pairs(pairs) => {
                let mut found: Option<&'a str> = None;
                for (k, v) in pairs {
                    if k.eq_ignore_ascii_case(name) {
                        if found.is_some() {
                            return Err(WebhookVerificationError::DuplicateHeader { header: name });
                        }
                        found = Some(v.as_str());
                    }
                }
                match found {
                    Some(v) if !v.trim().is_empty() => Ok(v),
                    Some(_) => Err(WebhookVerificationError::MalformedHeader { header: name }),
                    None => Err(WebhookVerificationError::MissingHeader { header: name }),
                }
            }
            WebhookHeadersInner::HeaderMap(map) => {
                let mut found: Option<&'a str> = None;
                for val in map.get_all(name) {
                    if found.is_some() {
                        return Err(WebhookVerificationError::DuplicateHeader { header: name });
                    }
                    let text = val
                        .to_str()
                        .map_err(|_| WebhookVerificationError::MalformedHeader { header: name })?;
                    found = Some(text);
                }
                match found {
                    Some(v) if !v.trim().is_empty() => Ok(v),
                    Some(_) => Err(WebhookVerificationError::MalformedHeader { header: name }),
                    None => Err(WebhookVerificationError::MissingHeader { header: name }),
                }
            }
        }
    }

    /// Iterates over all valid UTF-8 `(name, value)` header pairs.
    pub fn iter(&self) -> Vec<(&'a str, &'a str)> {
        match self.inner {
            WebhookHeadersInner::Pairs(pairs) => pairs
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect(),
            WebhookHeadersInner::HeaderMap(map) => map
                .iter()
                .filter_map(|(k, v)| v.to_str().ok().map(|s| (k.as_str(), s)))
                .collect(),
        }
    }
}

/// Explicit symmetric replay skew tolerance evaluated against an injected [`EpochMs`] clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayWindow {
    max_skew_ms: i64,
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self {
            max_skew_ms: DEFAULT_WEBHOOK_REPLAY_WINDOW_MS,
        }
    }
}

impl ReplayWindow {
    /// Creates a replay window accepting timestamps within `±max_skew_ms` of `now`.
    #[must_use]
    pub fn from_millis(max_skew_ms: u64) -> Self {
        Self {
            max_skew_ms: i64::try_from(max_skew_ms).unwrap_or(i64::MAX),
        }
    }

    /// Creates a replay window accepting timestamps within `±max_skew_secs` of `now`.
    #[must_use]
    pub fn from_secs(max_skew_secs: u64) -> Self {
        Self::from_millis(max_skew_secs.saturating_mul(1_000))
    }

    #[must_use]
    pub const fn max_skew_ms(self) -> i64 {
        self.max_skew_ms
    }

    /// Verifies that `|now - timestamp| <= max_skew_ms`.
    pub fn check_epoch_ms(
        self,
        timestamp: EpochMs,
        now: EpochMs,
    ) -> Result<(), WebhookVerificationError> {
        let skew = now
            .as_millis()
            .saturating_sub(timestamp.as_millis())
            .saturating_abs();
        if skew > self.max_skew_ms.max(0) {
            return Err(WebhookVerificationError::TimestampOutOfWindow);
        }
        Ok(())
    }

    /// Verifies that a second-resolution timestamp falls within `±max_skew_ms` of `now`.
    pub fn check_epoch_secs(
        self,
        timestamp: EpochSecs,
        now: EpochMs,
    ) -> Result<(), WebhookVerificationError> {
        self.check_epoch_ms(timestamp.to_ms(), now)
    }
}

/// Metadata extracted during successful webhook verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedWebhookMeta {
    pub provider: String,
    pub event_id: Option<String>,
    pub timestamp: Option<EpochMs>,
    pub key_id: Option<String>,
}

impl VerifiedWebhookMeta {
    #[must_use]
    pub fn new(provider: impl Into<String>) -> Self {
        Self {
            provider: provider.into(),
            event_id: None,
            timestamp: None,
            key_id: None,
        }
    }

    #[must_use]
    pub fn with_event_id(mut self, event_id: impl Into<String>) -> Self {
        self.event_id = Some(event_id.into());
        self
    }

    #[must_use]
    pub const fn with_timestamp(mut self, timestamp: EpochMs) -> Self {
        self.timestamp = Some(timestamp);
        self
    }

    #[must_use]
    pub fn with_key_id(mut self, key_id: impl Into<String>) -> Self {
        self.key_id = Some(key_id.into());
        self
    }
}

/// Pure synchronous inbound webhook verification contract.
///
/// Implementations verify raw body bytes and headers against an explicit `now: EpochMs` without
/// performing network or database I/O.
pub trait WebhookVerifier: Send + Sync {
    /// Stable provider identifier attached to [`VerifiedWebhookMeta::provider`].
    fn provider_name(&self) -> &str;

    /// Verifies authenticity and freshness of `raw_body` and `headers` at `now`.
    fn verify(
        &self,
        headers: &WebhookHeaders<'_>,
        raw_body: &[u8],
        now: EpochMs,
    ) -> Result<VerifiedWebhookMeta, WebhookVerificationError>;
}

/// Computes a standard `t=<unix_secs>,v1=<hex_hmac_sha256>` webhook signature over
/// `"{timestamp}.{payload}"`.
#[must_use]
pub fn sign_hmac_webhook_payload(
    secret: &SecretString,
    timestamp: EpochSecs,
    payload: &[u8],
) -> String {
    let ts_str = timestamp.as_secs().to_string();
    let mac = hmac_sha256_slices(
        secret.expose_secret().as_bytes(),
        &[ts_str.as_bytes(), b".", payload],
    );
    let mut out = String::with_capacity(ts_str.len() + 6 + 64);
    let _ = write!(&mut out, "t={ts_str},v1=");
    out.push_str(&hex_lower(&mac));
    out
}

/// Maximum number of `v1=` signature candidates accepted in a single header.
const MAX_HMAC_V1_CANDIDATES: usize = 16;

/// Verifies a `t=<unix_secs>,v1=<hex>` webhook signature header in constant time against one or
/// more active secrets and a [`ReplayWindow`], returning the parsed timestamp on success.
///
/// Rejects duplicate `t=` fields fail-closed and supports multiple `v1=` candidates in a single
/// header (for example during rolling secret rotation).
pub fn verify_hmac_webhook_header(
    secrets: &[SecretString],
    header_name: &'static str,
    header_value: &str,
    payload: &[u8],
    now: EpochMs,
    replay_window: ReplayWindow,
) -> Result<EpochMs, WebhookVerificationError> {
    let mut parsed_ts: Option<i64> = None;
    let mut presented_macs: Vec<[u8; 32]> = Vec::new();

    for part in header_value.split(',') {
        let part = part.trim();
        if let Some(ts) = part.strip_prefix("t=") {
            if parsed_ts.is_some() {
                return Err(WebhookVerificationError::MalformedHeader {
                    header: header_name,
                });
            }
            let ts_val =
                ts.parse::<i64>()
                    .map_err(|_| WebhookVerificationError::MalformedHeader {
                        header: header_name,
                    })?;
            parsed_ts = Some(ts_val);
        } else if let Some(sig) = part.strip_prefix("v1=") {
            if presented_macs.len() >= MAX_HMAC_V1_CANDIDATES {
                return Err(WebhookVerificationError::MalformedHeader {
                    header: header_name,
                });
            }
            let mac = decode_hex_32(sig).ok_or(WebhookVerificationError::MalformedHeader {
                header: header_name,
            })?;
            presented_macs.push(mac);
        }
    }

    let Some(ts) = parsed_ts else {
        return Err(WebhookVerificationError::MalformedHeader {
            header: header_name,
        });
    };
    if presented_macs.is_empty() {
        return Err(WebhookVerificationError::MalformedHeader {
            header: header_name,
        });
    }

    let ts_secs = EpochSecs::from_secs(ts);
    replay_window.check_epoch_secs(ts_secs, now)?;

    let ts_str = ts_secs.as_secs().to_string();
    let parts: [&[u8]; 3] = [ts_str.as_bytes(), b".", payload];
    let mut matched = false;
    for secret in secrets {
        let expected_mac = hmac_sha256_slices(secret.expose_secret().as_bytes(), &parts);
        for presented_mac in &presented_macs {
            matched |= constant_time_eq(presented_mac, &expected_mac);
        }
    }

    if matched {
        Ok(ts_secs.to_ms())
    } else {
        Err(WebhookVerificationError::InvalidSignature)
    }
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let (pairs, _) = bytes.as_chunks::<2>();
    let mut out = [0u8; 32];
    for (dst, &[hi_b, lo_b]) in out.iter_mut().zip(pairs) {
        let hi = hex_nibble(hi_b)?;
        let lo = hex_nibble(lo_b)?;
        *dst = (hi << 4) | lo;
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Built-in constant-time HMAC-SHA256 [`WebhookVerifier`] supporting secret rotation and
/// configurable header names and replay windows.
#[derive(Clone)]
pub struct HmacSha256WebhookVerifier {
    provider: String,
    signature_header: &'static str,
    event_id_header: Option<&'static str>,
    secrets: Vec<SecretString>,
    replay_window: ReplayWindow,
}

impl core::fmt::Debug for HmacSha256WebhookVerifier {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HmacSha256WebhookVerifier")
            .field("provider", &self.provider)
            .field("signature_header", &self.signature_header)
            .field("event_id_header", &self.event_id_header)
            .field("secret_count", &self.secrets.len())
            .field("replay_window", &self.replay_window)
            .finish()
    }
}

impl HmacSha256WebhookVerifier {
    #[must_use]
    pub fn new(provider: impl Into<String>, secret: SecretString) -> Self {
        Self {
            provider: provider.into(),
            signature_header: DEFAULT_WEBHOOK_SIGNATURE_HEADER,
            event_id_header: None,
            secrets: vec![secret],
            replay_window: ReplayWindow::default(),
        }
    }

    /// Adds a secondary secret to support zero-downtime secret rotation.
    #[must_use]
    pub fn with_rotation_secret(mut self, secret: SecretString) -> Self {
        self.secrets.push(secret);
        self
    }

    /// Overrides the signature header name (defaults to `x-webhook-signature`).
    #[must_use]
    pub const fn with_signature_header(mut self, header: &'static str) -> Self {
        self.signature_header = header;
        self
    }

    /// Configures an optional header whose value is extracted into
    /// [`VerifiedWebhookMeta::event_id`].
    #[must_use]
    pub const fn with_event_id_header(mut self, header: &'static str) -> Self {
        self.event_id_header = Some(header);
        self
    }

    /// Overrides the allowed replay skew window.
    #[must_use]
    pub const fn with_replay_window(mut self, replay_window: ReplayWindow) -> Self {
        self.replay_window = replay_window;
        self
    }
}

impl WebhookVerifier for HmacSha256WebhookVerifier {
    fn provider_name(&self) -> &str {
        &self.provider
    }

    fn verify(
        &self,
        headers: &WebhookHeaders<'_>,
        raw_body: &[u8],
        now: EpochMs,
    ) -> Result<VerifiedWebhookMeta, WebhookVerificationError> {
        let sig_header = headers.require_single(self.signature_header)?;
        let ts = verify_hmac_webhook_header(
            &self.secrets,
            self.signature_header,
            sig_header,
            raw_body,
            now,
            self.replay_window,
        )?;
        let mut meta = VerifiedWebhookMeta::new(&self.provider).with_timestamp(ts);
        if let Some(id_hdr) = self.event_id_header
            && let Some(event_id) = headers.get(id_hdr).map(str::trim).filter(|s| !s.is_empty())
        {
            meta = meta.with_event_id(event_id);
        }
        Ok(meta)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_verifier_validates_signature_rotation_replay_and_duplicate_headers() {
        let primary = SecretString::from_str_value("whsec_primary_key");
        let rotated = SecretString::from_str_value("whsec_old_key");
        let verifier = HmacSha256WebhookVerifier::new("demo-hook", primary)
            .with_rotation_secret(rotated.clone())
            .with_event_id_header("x-event-id")
            .with_replay_window(ReplayWindow::from_secs(300));

        let ts = EpochSecs::from_secs(1_700_000_000);
        let body = br#"{"type":"charge.succeeded"}"#;
        let sig = sign_hmac_webhook_payload(&rotated, ts, body);

        let pairs = vec![
            ("X-Webhook-Signature".to_owned(), sig.clone()),
            ("X-Event-Id".to_owned(), "evt_123".to_owned()),
        ];
        let headers = WebhookHeaders::from_pairs(&pairs);
        let meta = verifier
            .verify(&headers, body, EpochMs::from_millis(1_700_000_120_000))
            .expect("rotated secret accepted");
        assert_eq!(meta.provider, "demo-hook");
        assert_eq!(meta.event_id.as_deref(), Some("evt_123"));
        assert_eq!(
            meta.timestamp,
            Some(EpochMs::from_millis(1_700_000_000_000))
        );

        // Replay window violation fails closed.
        assert_eq!(
            verifier.verify(&headers, body, EpochMs::from_millis(1_700_000_301_000)),
            Err(WebhookVerificationError::TimestampOutOfWindow)
        );

        // Tampered payload fails closed.
        assert_eq!(
            verifier.verify(
                &headers,
                br#"{"type":"tampered"}"#,
                EpochMs::from_millis(1_700_000_010_000)
            ),
            Err(WebhookVerificationError::InvalidSignature)
        );

        // Duplicate signature headers fail closed.
        let dup_pairs = vec![
            ("x-webhook-signature".to_owned(), sig.clone()),
            ("X-WEBHOOK-SIGNATURE".to_owned(), sig),
        ];
        assert_eq!(
            verifier.verify(
                &WebhookHeaders::from_pairs(&dup_pairs),
                body,
                EpochMs::from_millis(1_700_000_010_000)
            ),
            Err(WebhookVerificationError::DuplicateHeader {
                header: DEFAULT_WEBHOOK_SIGNATURE_HEADER,
            })
        );

        // Debug never exposes secrets.
        let dbg = format!("{verifier:?}");
        assert!(!dbg.contains("whsec_primary_key"));
        assert!(!dbg.contains("whsec_old_key"));
    }

    #[test]
    fn hmac_webhook_rejects_duplicate_timestamp_and_supports_multiple_v1_signatures() {
        let primary = SecretString::from_str_value("whsec_primary_key");
        let rotated = SecretString::from_str_value("whsec_new_key");
        let other = SecretString::from_str_value("whsec_unrelated_key");
        let ts = EpochSecs::from_secs(1_700_000_000);
        let now = EpochMs::from_millis(1_700_000_010_000);
        let body = br#"{"event":"order.paid"}"#;

        let valid_sig = sign_hmac_webhook_payload(&rotated, ts, body);
        let valid_v1 = valid_sig.split("v1=").nth(1).unwrap_or_default();
        let unrelated_sig = sign_hmac_webhook_payload(&other, ts, body);
        let unrelated_v1 = unrelated_sig.split("v1=").nth(1).unwrap_or_default();

        // Multiple v1= entries: succeeds when any valid v1= matches an active secret.
        let multi_v1 = format!("t={},v1={unrelated_v1},v1={valid_v1}", ts.as_secs());
        let verified = verify_hmac_webhook_header(
            &[primary.clone(), rotated.clone()],
            DEFAULT_WEBHOOK_SIGNATURE_HEADER,
            &multi_v1,
            body,
            now,
            ReplayWindow::from_secs(300),
        );
        assert_eq!(verified, Ok(ts.to_ms()));

        // Duplicate t= fields are rejected fail-closed as MalformedHeader.
        let dup_ts = format!("t={},t={},v1={valid_v1}", ts.as_secs(), ts.as_secs());
        assert_eq!(
            verify_hmac_webhook_header(
                &[primary, rotated],
                DEFAULT_WEBHOOK_SIGNATURE_HEADER,
                &dup_ts,
                body,
                now,
                ReplayWindow::from_secs(300),
            ),
            Err(WebhookVerificationError::MalformedHeader {
                header: DEFAULT_WEBHOOK_SIGNATURE_HEADER,
            })
        );
    }
}
