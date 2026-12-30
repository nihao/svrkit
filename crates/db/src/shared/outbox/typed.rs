//! Strongly-typed transactional outbox job encoding & decoding (`SK-AR-02` pure).

use serde::Serialize;
use serde::de::DeserializeOwned;
use svrkit_core::{
    ApplicationError, CommitPhase, DataIntegrityError, EpochMs, RetryClass, SafeDiagnosticError,
};

use crate::shared::outbox::model::{
    OutboxJob, OutboxJobSpec, OutboxRetryPolicy, OutboxTopic, OutboxValidationError,
};

/// Errors produced when encoding or decoding a [`TypedOutboxJob`].
#[derive(Debug, thiserror::Error)]
pub enum TypedOutboxError {
    #[error("invalid outbox topic or dedup key: {0}")]
    Validation(#[from] OutboxValidationError),
    #[error("outbox job topic mismatch: expected `{expected}`, got `{actual}`")]
    TopicMismatch {
        expected: &'static str,
        actual: String,
    },
    #[error("failed to serialize outbox job payload: {0}")]
    EncodeJson(#[source] serde_json::Error),
    #[error("failed to decode persisted outbox job payload: {0}")]
    DecodeJson(#[source] serde_json::Error),
}

impl SafeDiagnosticError for TypedOutboxError {
    fn retry_class(&self, _phase: CommitPhase) -> RetryClass {
        RetryClass::Permanent
    }
}

impl From<TypedOutboxError> for ApplicationError {
    fn from(err: TypedOutboxError) -> Self {
        match err {
            TypedOutboxError::Validation(v) => Self::from(v),
            TypedOutboxError::EncodeJson(_) => Self::internal_with_diagnostic(err),
            TypedOutboxError::TopicMismatch { .. } => Self::corrupt_fact(DataIntegrityError::new(
                "outbox_jobs",
                "topic",
                err.to_string(),
            )),
            TypedOutboxError::DecodeJson(_) => Self::corrupt_fact(DataIntegrityError::new(
                "outbox_jobs",
                "payload",
                err.to_string(),
            )),
        }
    }
}

/// Strongly-typed outbox job bound to a compile-time `TOPIC` constant and JSON payload schema.
pub trait TypedOutboxJob: Serialize + DeserializeOwned {
    /// Stable ASCII outbox topic name (validated by [`OutboxTopic::parse`]).
    const TOPIC: &'static str;

    /// Optional per-topic deduplication key for idempotent enqueue.
    fn dedup_key(&self) -> Option<String> {
        None
    }

    /// Maximum delivery attempts before dead-lettering (defaults to [`OutboxRetryPolicy::default`]).
    fn max_attempts(&self) -> u32 {
        OutboxRetryPolicy::default().max_attempts()
    }

    /// Converts this typed job into a validated [`OutboxJobSpec`] scheduled at `available_at`.
    fn to_job_spec(&self, available_at: EpochMs) -> Result<OutboxJobSpec, TypedOutboxError> {
        let topic = OutboxTopic::parse(Self::TOPIC)?;
        let payload = serde_json::to_value(self).map_err(TypedOutboxError::EncodeJson)?;
        let mut spec =
            OutboxJobSpec::new(topic, payload, available_at).with_max_attempts(self.max_attempts());
        if let Some(key) = self.dedup_key() {
            spec = spec.with_dedup_key(key)?;
        }
        Ok(spec)
    }

    /// Decodes a claimed [`OutboxJob`] after verifying that `job.topic` matches [`Self::TOPIC`].
    fn from_outbox_job(job: &OutboxJob) -> Result<Self, TypedOutboxError> {
        if job.topic.as_str() != Self::TOPIC {
            return Err(TypedOutboxError::TopicMismatch {
                expected: Self::TOPIC,
                actual: job.topic.as_str().to_owned(),
            });
        }
        serde_json::from_value(job.payload.clone()).map_err(TypedOutboxError::DecodeJson)
    }
}

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};

    use crate::shared::outbox::model::OutboxStatus;

    use super::*;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct SendReceiptEmail {
        order_id: String,
        recipient: String,
    }

    impl TypedOutboxJob for SendReceiptEmail {
        const TOPIC: &'static str = "orders.receipt_email";

        fn dedup_key(&self) -> Option<String> {
            Some(format!("receipt:{}", self.order_id))
        }

        fn max_attempts(&self) -> u32 {
            5
        }
    }

    #[test]
    fn typed_outbox_job_roundtrips_and_rejects_topic_mismatch()
    -> Result<(), Box<dyn std::error::Error>> {
        let now = EpochMs::from_millis(1_760_000_000_000);
        let msg = SendReceiptEmail {
            order_id: "ord-1".to_owned(),
            recipient: "alice@example.com".to_owned(),
        };
        let spec = msg.to_job_spec(now)?;
        assert_eq!(spec.topic().as_str(), "orders.receipt_email");
        assert_eq!(spec.dedup_key(), Some("receipt:ord-1"));
        assert_eq!(spec.max_attempts(), 5);

        let claimed = OutboxJob {
            id: "job-1".to_owned(),
            topic: spec.topic().clone(),
            dedup_key: spec.dedup_key().map(str::to_owned),
            payload: spec.payload().clone(),
            status: OutboxStatus::Leased,
            attempts: 1,
            max_attempts: spec.max_attempts(),
            available_at: now,
            lease_until: None,
            lease_owner: Some("w1".to_owned()),
            last_error: None,
            created_at: now,
            updated_at: now,
        };
        assert_eq!(SendReceiptEmail::from_outbox_job(&claimed)?, msg);

        let mut wrong = claimed.clone();
        wrong.topic = OutboxTopic::parse("other.topic")?;
        let err = SendReceiptEmail::from_outbox_job(&wrong).expect_err("topic mismatch");
        assert!(matches!(err, TypedOutboxError::TopicMismatch { .. }));
        let mismatch_app = ApplicationError::from(err);
        assert_eq!(mismatch_app.kind(), svrkit_core::ErrorKind::Internal);
        assert!(mismatch_app.is_corrupt_fact());
        assert_eq!(
            mismatch_app.retry_class(CommitPhase::BeforeCommit),
            RetryClass::Permanent
        );

        let mut corrupt_payload = claimed;
        corrupt_payload.payload = serde_json::json!({ "wrong": 1 });
        let decode_err =
            SendReceiptEmail::from_outbox_job(&corrupt_payload).expect_err("corrupt payload");
        assert!(matches!(decode_err, TypedOutboxError::DecodeJson(_)));
        let decode_app = ApplicationError::from(decode_err);
        assert_eq!(decode_app.kind(), svrkit_core::ErrorKind::Internal);
        assert!(decode_app.is_corrupt_fact());
        assert_eq!(
            decode_app.retry_class(CommitPhase::DuringCommit),
            RetryClass::Permanent
        );

        let val_app =
            ApplicationError::from(TypedOutboxError::Validation(OutboxValidationError::Empty {
                field: "dedup_key",
            }));
        assert_eq!(val_app.kind(), svrkit_core::ErrorKind::BadRequest);
        assert_eq!(val_app.code(), "INVALID_OUTBOX_INPUT");
        assert!(!val_app.is_internal());

        let json_err = serde_json::from_str::<SendReceiptEmail>("{invalid").expect_err("bad json");
        let encode_app = ApplicationError::from(TypedOutboxError::EncodeJson(json_err));
        assert_eq!(encode_app.kind(), svrkit_core::ErrorKind::Internal);
        assert!(encode_app.is_internal());
        assert!(!encode_app.is_corrupt_fact());
        assert_eq!(
            encode_app.retry_class(CommitPhase::DuringCommit),
            RetryClass::Permanent
        );
        Ok(())
    }
}
