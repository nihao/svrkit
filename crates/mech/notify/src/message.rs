//! Validated notification message types and retry-classified delivery errors.

use core::fmt;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use svrkit_core::id::MAX_ID_LEN;
use svrkit_core::{ClassifyRetry, EpochMs, RetryClass, is_valid_visible_token as is_valid_token};

/// Maximum UTF-8 byte length for a notification recipient address or target identifier.
pub const MAX_NOTIFICATION_RECIPIENT_LEN: usize = 320;

/// Maximum UTF-8 byte length for a notification subject/title.
pub const MAX_NOTIFICATION_SUBJECT_LEN: usize = 256;

/// Maximum UTF-8 byte length for a notification body (64 KiB).
pub const MAX_NOTIFICATION_BODY_BYTES: usize = 64 * 1024;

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

/// Validated, protocol-agnostic notification payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationMessage {
    pub id: String,
    pub dedup_key: Option<String>,
    pub recipient: String,
    pub subject: String,
    pub body: String,
    pub severity: NotificationSeverity,
    pub metadata: BTreeMap<String, String>,
    pub created_at: EpochMs,
}

impl NotificationMessage {
    /// Constructs and validates a [`NotificationMessage`].
    pub fn new(
        id: impl Into<String>,
        recipient: impl Into<String>,
        subject: impl Into<String>,
        body: impl Into<String>,
        created_at: EpochMs,
    ) -> Result<Self, NotificationError> {
        let id = id.into();
        let recipient = recipient.into().trim().to_owned();
        let subject = subject.into().trim().to_owned();
        let body = body.into();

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
        if body.len() > MAX_NOTIFICATION_BODY_BYTES {
            return Err(NotificationError::InvalidMessage(format!(
                "body length {} exceeds maximum {MAX_NOTIFICATION_BODY_BYTES} bytes",
                body.len()
            )));
        }

        Ok(Self {
            id,
            dedup_key: None,
            recipient,
            subject,
            body,
            severity: NotificationSeverity::Info,
            metadata: BTreeMap::new(),
            created_at,
        })
    }

    /// Attaches a deduplication/idempotency key forwarded to providers that support it.
    pub fn with_dedup_key(mut self, key: impl Into<String>) -> Result<Self, NotificationError> {
        let key = key.into();
        if key.is_empty() || key.len() > 160 || !is_valid_token(&key) {
            return Err(NotificationError::InvalidMessage(
                "dedup_key must be a non-empty token <= 160 bytes without control characters"
                    .to_owned(),
            ));
        }
        self.dedup_key = Some(key);
        Ok(self)
    }

    #[must_use]
    pub const fn with_severity(mut self, severity: NotificationSeverity) -> Self {
        self.severity = severity;
        self
    }

    /// Inserts a validated non-control metadata key/value pair.
    pub fn with_metadata(
        mut self,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<Self, NotificationError> {
        let key = key.into();
        let value = value.into();
        if key.is_empty() || key.len() > 64 || !is_valid_token(&key) {
            return Err(NotificationError::InvalidMessage(
                "metadata key must be a non-empty token <= 64 bytes".to_owned(),
            ));
        }
        if value.len() > 512 || value.chars().any(char::is_control) {
            return Err(NotificationError::InvalidMessage(
                "metadata value must be <= 512 bytes without control characters".to_owned(),
            ));
        }
        self.metadata.insert(key, value);
        Ok(self)
    }
}

/// Successful delivery metadata returned by a notification channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationDeliveryResult {
    pub provider_message_id: Option<String>,
}

impl NotificationDeliveryResult {
    #[must_use]
    pub fn sent(provider_message_id: Option<String>) -> Self {
        Self {
            provider_message_id,
        }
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
