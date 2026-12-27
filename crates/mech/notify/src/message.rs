//! Validated dual-body notification message types and retry-classified delivery errors.

use core::fmt;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use svrkit_core::id::MAX_ID_LEN;
use svrkit_core::{ClassifyRetry, EpochMs, RetryClass, is_valid_visible_token as is_valid_token};

/// Maximum UTF-8 byte length for a notification recipient address or target identifier.
pub const MAX_NOTIFICATION_RECIPIENT_LEN: usize = 320;

/// Maximum UTF-8 byte length for a notification subject/title.
pub const MAX_NOTIFICATION_SUBJECT_LEN: usize = 256;

/// Maximum UTF-8 byte length for each notification body variant (64 KiB).
pub const MAX_NOTIFICATION_BODY_BYTES: usize = 64 * 1024;

/// Maximum UTF-8 byte length for a notification deduplication key.
pub const MAX_DEDUP_KEY_LEN: usize = 160;

/// Maximum number of metadata entries permitted on a [`NotificationMessage`].
pub const MAX_METADATA_ENTRIES: usize = 32;

/// Maximum UTF-8 byte length for a metadata key.
pub const MAX_METADATA_KEY_LEN: usize = 64;

/// Maximum UTF-8 byte length for a metadata value.
pub const MAX_METADATA_VALUE_LEN: usize = 512;

/// Logical delivery channel category.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelKind {
    Webhook,
    Email,
    Im,
    InApp,
    Custom(String),
}

impl ChannelKind {
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Webhook => "webhook",
            Self::Email => "email",
            Self::Im => "im",
            Self::InApp => "in_app",
            Self::Custom(name) => name.as_str(),
        }
    }
}

impl fmt::Display for ChannelKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Severity tag carried on notifications for routing and visual formatting.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationSeverity {
    #[default]
    Info,
    Warning,
    Critical,
}

impl NotificationSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }
}

/// Borrowed view over a [`NotificationMessage`] body supporting plain-text and dual text+HTML.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageBody<'a> {
    /// Plain-text body only.
    Text(&'a str),
    /// Dual body carrying both a plain-text fallback and an HTML representation.
    TextAndHtml { text: &'a str, html: &'a str },
}

impl<'a> MessageBody<'a> {
    /// Always returns the plain-text body (or plain-text fallback when HTML is also present).
    #[must_use]
    pub const fn text(self) -> &'a str {
        match self {
            Self::Text(text) | Self::TextAndHtml { text, .. } => text,
        }
    }

    /// Returns the optional HTML body when present.
    #[must_use]
    pub const fn html(self) -> Option<&'a str> {
        match self {
            Self::Text(_) => None,
            Self::TextAndHtml { html, .. } => Some(html),
        }
    }
}

#[derive(Deserialize)]
struct RawNotificationMessage {
    id: String,
    #[serde(default)]
    dedup_key: Option<String>,
    recipient: String,
    subject: String,
    text_body: String,
    #[serde(default)]
    html_body: Option<String>,
    #[serde(default)]
    severity: NotificationSeverity,
    #[serde(default)]
    metadata: BTreeMap<String, String>,
    created_at: EpochMs,
}

/// Validated, protocol-agnostic notification payload with 100%-private fields and dual-body
/// (`text_body` + optional `html_body`) support.
///
/// Deserializing via `serde` re-runs full validation so untrusted payloads (such as outbox rows)
/// can never bypass size, token, or metadata entry-count invariants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawNotificationMessage")]
pub struct NotificationMessage {
    id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dedup_key: Option<String>,
    recipient: String,
    subject: String,
    text_body: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    html_body: Option<String>,
    severity: NotificationSeverity,
    #[serde(default)]
    metadata: BTreeMap<String, String>,
    created_at: EpochMs,
}

impl TryFrom<RawNotificationMessage> for NotificationMessage {
    type Error = NotificationError;

    fn try_from(raw: RawNotificationMessage) -> Result<Self, Self::Error> {
        let mut msg = Self::new(
            raw.id,
            raw.recipient,
            raw.subject,
            raw.text_body,
            raw.created_at,
        )?
        .with_severity(raw.severity);

        if let Some(dedup_key) = raw.dedup_key {
            msg = msg.with_dedup_key(dedup_key)?;
        }
        if let Some(html_body) = raw.html_body {
            msg = msg.with_html_body(html_body)?;
        }
        for (key, value) in raw.metadata {
            msg = msg.with_metadata(key, value)?;
        }
        Ok(msg)
    }
}

impl NotificationMessage {
    /// Constructs and validates a plain-text [`NotificationMessage`].
    ///
    /// Use [`Self::with_html_body`] to attach an HTML body alongside the plain-text fallback.
    pub fn new(
        id: impl Into<String>,
        recipient: impl Into<String>,
        subject: impl Into<String>,
        text_body: impl Into<String>,
        created_at: EpochMs,
    ) -> Result<Self, NotificationError> {
        let id = id.into();
        let recipient = recipient.into().trim().to_owned();
        let subject = subject.into().trim().to_owned();
        let text_body = text_body.into();

        if id.is_empty() || id.len() > MAX_ID_LEN || !is_valid_token(&id) {
            return Err(NotificationError::InvalidMessage(
                "notification id must be a non-empty token <= 128 bytes without control characters"
                    .to_owned(),
            ));
        }
        if recipient.is_empty()
            || recipient.len() > MAX_NOTIFICATION_RECIPIENT_LEN
            || recipient.chars().any(char::is_control)
        {
            return Err(NotificationError::InvalidMessage(
                "recipient must be non-empty, <= 320 bytes, and contain no control characters"
                    .to_owned(),
            ));
        }
        if subject.len() > MAX_NOTIFICATION_SUBJECT_LEN || subject.chars().any(char::is_control) {
            return Err(NotificationError::InvalidMessage(
                "subject must be <= 256 bytes and contain no control characters".to_owned(),
            ));
        }
        if text_body.len() > MAX_NOTIFICATION_BODY_BYTES {
            return Err(NotificationError::InvalidMessage(format!(
                "text_body length {} exceeds maximum {MAX_NOTIFICATION_BODY_BYTES} bytes",
                text_body.len()
            )));
        }

        Ok(Self {
            id,
            dedup_key: None,
            recipient,
            subject,
            text_body,
            html_body: None,
            severity: NotificationSeverity::Info,
            metadata: BTreeMap::new(),
            created_at,
        })
    }

    /// Attaches a non-empty bounded HTML body alongside the plain-text fallback.
    pub fn with_html_body(
        mut self,
        html_body: impl Into<String>,
    ) -> Result<Self, NotificationError> {
        let html_body = html_body.into();
        if html_body.is_empty() {
            return Err(NotificationError::InvalidMessage(
                "html_body must not be empty".to_owned(),
            ));
        }
        if html_body.len() > MAX_NOTIFICATION_BODY_BYTES {
            return Err(NotificationError::InvalidMessage(format!(
                "html_body length {} exceeds maximum {MAX_NOTIFICATION_BODY_BYTES} bytes",
                html_body.len()
            )));
        }
        self.html_body = Some(html_body);
        Ok(self)
    }

    /// Attaches a deduplication/idempotency key forwarded to providers and transactional outboxes.
    pub fn with_dedup_key(mut self, key: impl Into<String>) -> Result<Self, NotificationError> {
        let key = key.into();
        if key.is_empty() || key.len() > MAX_DEDUP_KEY_LEN || !is_valid_token(&key) {
            return Err(NotificationError::InvalidMessage(format!(
                "dedup_key must be a non-empty token <= {MAX_DEDUP_KEY_LEN} bytes without control characters"
            )));
        }
        self.dedup_key = Some(key);
        Ok(self)
    }

    #[must_use]
    pub const fn with_severity(mut self, severity: NotificationSeverity) -> Self {
        self.severity = severity;
        self
    }

    /// Inserts a validated non-control metadata key/value pair, enforcing
    /// [`MAX_METADATA_ENTRIES`], [`MAX_METADATA_KEY_LEN`], and [`MAX_METADATA_VALUE_LEN`].
    pub fn with_metadata(
        mut self,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<Self, NotificationError> {
        let key = key.into();
        let value = value.into();
        if key.is_empty() || key.len() > MAX_METADATA_KEY_LEN || !is_valid_token(&key) {
            return Err(NotificationError::InvalidMessage(format!(
                "metadata key must be a non-empty token <= {MAX_METADATA_KEY_LEN} bytes"
            )));
        }
        if value.len() > MAX_METADATA_VALUE_LEN || value.chars().any(char::is_control) {
            return Err(NotificationError::InvalidMessage(format!(
                "metadata value must be <= {MAX_METADATA_VALUE_LEN} bytes without control characters"
            )));
        }
        if !self.metadata.contains_key(&key) && self.metadata.len() >= MAX_METADATA_ENTRIES {
            return Err(NotificationError::InvalidMessage(format!(
                "metadata entry count exceeds maximum {MAX_METADATA_ENTRIES}"
            )));
        }
        self.metadata.insert(key, value);
        Ok(self)
    }

    /// Returns the notification identifier.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Returns the optional deduplication/idempotency key.
    #[must_use]
    pub fn dedup_key(&self) -> Option<&str> {
        self.dedup_key.as_deref()
    }

    /// Returns the recipient address or logical target identifier.
    #[must_use]
    pub fn recipient(&self) -> &str {
        &self.recipient
    }

    /// Returns the notification subject/title.
    #[must_use]
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// Returns the plain-text body (always present as the fallback representation).
    #[must_use]
    pub fn text_body(&self) -> &str {
        &self.text_body
    }

    /// Returns the optional HTML body.
    #[must_use]
    pub fn html_body(&self) -> Option<&str> {
        self.html_body.as_deref()
    }

    /// Returns a structured [`MessageBody`] view over the plain-text and optional HTML body.
    #[must_use]
    pub fn body(&self) -> MessageBody<'_> {
        match self.html_body.as_deref() {
            Some(html) => MessageBody::TextAndHtml {
                text: &self.text_body,
                html,
            },
            None => MessageBody::Text(&self.text_body),
        }
    }

    /// Returns the severity classification.
    #[must_use]
    pub const fn severity(&self) -> NotificationSeverity {
        self.severity
    }

    /// Returns the bounded metadata key/value map.
    #[must_use]
    pub const fn metadata(&self) -> &BTreeMap<String, String> {
        &self.metadata
    }

    /// Returns the creation timestamp in milliseconds since Unix epoch.
    #[must_use]
    pub const fn created_at(&self) -> EpochMs {
        self.created_at
    }
}

/// Successful delivery metadata returned by a notification channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationDeliveryResult {
    provider_message_id: Option<String>,
}

impl NotificationDeliveryResult {
    #[must_use]
    pub fn sent(provider_message_id: Option<String>) -> Self {
        Self {
            provider_message_id,
        }
    }

    /// Returns the upstream provider's message identifier, if reported.
    #[must_use]
    pub fn provider_message_id(&self) -> Option<&str> {
        self.provider_message_id.as_deref()
    }
}

/// Delivery and routing errors returned by notification channels.
///
/// Implementations must never embed API keys, signing secrets, or raw credentials in error strings.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NotificationError {
    #[error("invalid notification message: {0}")]
    InvalidMessage(String),
    #[error("notification target rejected by outbound policy: {0}")]
    PolicyDenied(String),
    #[error("notification channel not registered: {0}")]
    ChannelNotFound(String),
    #[error("notification provider authentication failed: {0}")]
    AuthFailed(String),
    #[error(
        "notification provider rate limited (retry_after_secs={retry_after_secs:?}): {message}"
    )]
    RateLimited {
        retry_after_secs: Option<u64>,
        message: String,
    },
    #[error("transient notification delivery failure: {0}")]
    Transient(String),
    #[error("permanent notification delivery failure: {0}")]
    Permanent(String),
}

impl From<NotificationError> for svrkit_core::ApplicationError {
    fn from(err: NotificationError) -> Self {
        use svrkit_core::ErrorKind;
        match &err {
            NotificationError::InvalidMessage(_) => {
                Self::bad_request("INVALID_NOTIFICATION", "Invalid notification message")
                    .with_detail(err.to_string())
            }
            NotificationError::ChannelNotFound(_) => Self::not_found(
                "NOTIFICATION_CHANNEL_NOT_FOUND",
                "Notification channel not found",
            )
            .with_source(err),
            NotificationError::RateLimited { .. } | NotificationError::Transient(_) => {
                Self::unavailable(
                    "NOTIFICATION_UNAVAILABLE",
                    "Notification service temporarily unavailable",
                )
                .with_source(err)
            }
            NotificationError::AuthFailed(_) | NotificationError::Permanent(_) => Self::new(
                ErrorKind::BadGateway,
                "NOTIFICATION_DELIVERY_FAILED",
                "Notification delivery failed",
            )
            .with_source(err),
            NotificationError::PolicyDenied(_) => Self::internal_with_source(err),
        }
    }
}

impl ClassifyRetry for NotificationError {
    fn retry_class(&self) -> RetryClass {
        match self {
            Self::RateLimited { .. } | Self::Transient(_) => RetryClass::Transient,
            Self::InvalidMessage(_)
            | Self::PolicyDenied(_)
            | Self::ChannelNotFound(_)
            | Self::AuthFailed(_)
            | Self::Permanent(_) => RetryClass::Permanent,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dual_body_and_getters_preserve_text_and_html() -> Result<(), Box<dyn std::error::Error>> {
        let ts = EpochMs::from_millis(1_700_000_000_000);
        let plain = NotificationMessage::new("msg-1", "alice@example.com", "Hi", "Hello", ts)?;
        assert_eq!(plain.id(), "msg-1");
        assert_eq!(plain.recipient(), "alice@example.com");
        assert_eq!(plain.subject(), "Hi");
        assert_eq!(plain.text_body(), "Hello");
        assert_eq!(plain.html_body(), None);
        assert_eq!(plain.body(), MessageBody::Text("Hello"));
        assert_eq!(plain.created_at(), ts);

        let dual = plain.with_html_body("<p>Hello</p>")?;
        assert_eq!(dual.text_body(), "Hello");
        assert_eq!(dual.html_body(), Some("<p>Hello</p>"));
        assert_eq!(
            dual.body(),
            MessageBody::TextAndHtml {
                text: "Hello",
                html: "<p>Hello</p>",
            }
        );

        let json = serde_json::to_string(&dual)?;
        let decoded: NotificationMessage = serde_json::from_str(&json)?;
        assert_eq!(decoded, dual);
        Ok(())
    }

    #[test]
    fn rejects_empty_or_oversized_html_body() -> Result<(), Box<dyn std::error::Error>> {
        let ts = EpochMs::from_millis(1_700_000_000_000);
        let msg = NotificationMessage::new("msg-1", "alice@example.com", "Hi", "Hello", ts)?;
        assert!(matches!(
            msg.clone().with_html_body(""),
            Err(NotificationError::InvalidMessage(_))
        ));
        let oversized = "a".repeat(MAX_NOTIFICATION_BODY_BYTES + 1);
        assert!(matches!(
            msg.with_html_body(oversized),
            Err(NotificationError::InvalidMessage(_))
        ));
        Ok(())
    }

    #[test]
    fn metadata_enforces_entry_count_and_size_caps() -> Result<(), Box<dyn std::error::Error>> {
        let ts = EpochMs::from_millis(1_700_000_000_000);
        let mut msg = NotificationMessage::new("msg-1", "ops", "Alert", "Body", ts)?;
        for idx in 0..MAX_METADATA_ENTRIES {
            msg = msg.with_metadata(format!("k{idx}"), format!("v{idx}"))?;
        }
        assert_eq!(msg.metadata().len(), MAX_METADATA_ENTRIES);

        // Overwriting an existing key stays within the entry cap.
        msg = msg.with_metadata("k0", "updated")?;
        assert_eq!(msg.metadata().len(), MAX_METADATA_ENTRIES);
        assert_eq!(
            msg.metadata().get("k0").map(String::as_str),
            Some("updated")
        );

        // Inserting a 33rd distinct key fails closed.
        assert!(matches!(
            msg.with_metadata("k_overflow", "val"),
            Err(NotificationError::InvalidMessage(_))
        ));

        // Deserializing JSON with 33 metadata entries also fails closed.
        let mut raw_meta = serde_json::Map::new();
        for idx in 0..=MAX_METADATA_ENTRIES {
            raw_meta.insert(format!("k{idx}"), serde_json::Value::String("v".to_owned()));
        }
        let raw_json = serde_json::json!({
            "id": "msg-2",
            "recipient": "ops",
            "subject": "Alert",
            "text_body": "Body",
            "metadata": raw_meta,
            "created_at": 1_700_000_000_000_i64,
        });
        assert!(serde_json::from_value::<NotificationMessage>(raw_json).is_err());
        Ok(())
    }
}
