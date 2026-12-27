//! Transactional outbox enqueue bridges (`postgres` and `sqlite` optional features) over
//! [`svrkit_pg::PgOutboxTxExt`] and [`svrkit_sqlite::SqliteOutboxTxExt`].

#[cfg(any(feature = "postgres", feature = "sqlite"))]
use std::future::Future;

use svrkit_core::EpochMs;
use svrkit_runtime::outbox::{OutboxJobSpec, OutboxTopic};

use crate::message::{NotificationError, NotificationMessage};

#[cfg(feature = "postgres")]
use svrkit_core::DataIntegrityError;
#[cfg(feature = "postgres")]
use svrkit_pg::{OUTBOX_JOBS_TABLE as PG_OUTBOX_JOBS_TABLE, PgOutboxError, PgOutboxTxExt};
#[cfg(feature = "postgres")]
use svrkit_runtime::outbox::OutboxEnqueueOutcome as PgEnqueueOutcome;
#[cfg(feature = "postgres")]
use uuid::Uuid;

#[cfg(feature = "sqlite")]
use svrkit_core::DataIntegrityError as SqliteIntegrityError;
#[cfg(feature = "sqlite")]
use svrkit_runtime::outbox::OutboxEnqueueOutcome as SqliteEnqueueOutcome;
#[cfg(feature = "sqlite")]
use svrkit_sqlite::{
    OUTBOX_JOBS_TABLE as SQLITE_OUTBOX_JOBS_TABLE, SqliteOutboxError, SqliteOutboxTxExt,
};

/// Serializes `message` into a validated [`OutboxJobSpec`] carrying `topic`, `available_at`, and
/// `message.dedup_key()` (when present).
pub fn build_notification_outbox_spec(
    topic: OutboxTopic,
    message: &NotificationMessage,
    available_at: EpochMs,
) -> Result<OutboxJobSpec, NotificationError> {
    let payload = serde_json::to_value(message).map_err(|err| {
        NotificationError::InvalidMessage(format!(
            "failed to serialize notification message: {err}"
        ))
    })?;
    let mut spec = OutboxJobSpec::new(topic, payload, available_at);
    if let Some(dedup_key) = message.dedup_key() {
        spec = spec
            .with_dedup_key(dedup_key)
            .map_err(|err| NotificationError::InvalidMessage(err.to_string()))?;
    }
    Ok(spec)
}

/// Decodes and validates a [`NotificationMessage`] from a claimed outbox job JSON payload.
pub fn decode_notification_from_outbox_payload(
    payload: &serde_json::Value,
) -> Result<NotificationMessage, NotificationError> {
    serde_json::from_value(payload.clone()).map_err(|err| {
        NotificationError::InvalidMessage(format!("invalid notification outbox payload: {err}"))
    })
}

/// Blanket PostgreSQL transaction extension for atomically enqueuing [`NotificationMessage`]s
/// into the database transactional outbox (`"{schema}".outbox_jobs`).
#[cfg(feature = "postgres")]
pub trait PgNotifyOutboxExt: PgOutboxTxExt {
    /// Atomically enqueues `message` on `topic` scheduled for `available_at` inside the active
    /// PostgreSQL transaction, deduplicating on `(topic, message.dedup_key())` when set.
    fn enqueue_notification(
        &mut self,
        topic: OutboxTopic,
        message: &NotificationMessage,
        available_at: EpochMs,
    ) -> impl Future<Output = Result<(Uuid, PgEnqueueOutcome), PgOutboxError>> + Send;
}

#[cfg(feature = "postgres")]
impl<T: PgOutboxTxExt + ?Sized> PgNotifyOutboxExt for T {
    fn enqueue_notification(
        &mut self,
        topic: OutboxTopic,
        message: &NotificationMessage,
        available_at: EpochMs,
    ) -> impl Future<Output = Result<(Uuid, PgEnqueueOutcome), PgOutboxError>> + Send {
        let spec_result = build_notification_outbox_spec(topic, message, available_at);
        async move {
            let spec = spec_result.map_err(|err| {
                PgOutboxError::Corrupt(DataIntegrityError::new(
                    PG_OUTBOX_JOBS_TABLE,
                    "payload",
                    err.to_string(),
                ))
            })?;
            self.outbox().enqueue(&spec).await
        }
    }
}

/// Blanket SQLite transaction extension for atomically enqueuing [`NotificationMessage`]s into
/// the database transactional outbox (`outbox_jobs`).
#[cfg(feature = "sqlite")]
pub trait SqliteNotifyOutboxExt: SqliteOutboxTxExt {
    /// Atomically enqueues `message` on `topic` scheduled for `available_at` inside the active
    /// SQLite transaction, deduplicating on `(topic, message.dedup_key())` when set.
    fn enqueue_notification(
        &mut self,
        topic: OutboxTopic,
        message: &NotificationMessage,
        available_at: EpochMs,
    ) -> impl Future<Output = Result<(String, SqliteEnqueueOutcome), SqliteOutboxError>> + Send;
}

#[cfg(feature = "sqlite")]
impl<T: SqliteOutboxTxExt + ?Sized> SqliteNotifyOutboxExt for T {
    fn enqueue_notification(
        &mut self,
        topic: OutboxTopic,
        message: &NotificationMessage,
        available_at: EpochMs,
    ) -> impl Future<Output = Result<(String, SqliteEnqueueOutcome), SqliteOutboxError>> + Send
    {
        let spec_result = build_notification_outbox_spec(topic, message, available_at);
        async move {
            let spec = spec_result.map_err(|err| {
                SqliteOutboxError::Corrupt(SqliteIntegrityError::new(
                    SQLITE_OUTBOX_JOBS_TABLE,
                    "payload_json",
                    err.to_string(),
                ))
            })?;
            self.outbox().enqueue(&spec).await
        }
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use std::time::Duration;

    use svrkit_core::EpochMs;
    use svrkit_runtime::outbox::{OutboxEnqueueOutcome, OutboxStore as _, OutboxTopic};
    use svrkit_sqlite::{
        SqliteOutboxStore, SqlitePoolConfig, SqlitePoolHandle, apply_migrations, outbox_migration,
    };

    use super::*;

    #[tokio::test]
    async fn sqlite_outbox_bridge_enqueues_deduplicates_and_roundtrips_dual_body()
    -> Result<(), Box<dyn std::error::Error>> {
        let pool = SqlitePoolHandle::connect(SqlitePoolConfig::new(":memory:")).await?;
        let migrations = [outbox_migration(1)];
        apply_migrations(&pool, &migrations).await?;

        let now = EpochMs::from_millis(1_700_000_000_000);
        let topic = OutboxTopic::parse("notify.email")?;
        let msg = NotificationMessage::new(
            "notif-1",
            "alice@example.com",
            "Welcome",
            "Plain welcome",
            now,
        )?
        .with_html_body("<p>HTML welcome</p>")?
        .with_dedup_key("welcome:alice")?
        .with_metadata("tenant", "acme")?;

        let mut tx = pool.begin().await?;
        let (job_id, outcome) = tx.enqueue_notification(topic.clone(), &msg, now).await?;
        assert_eq!(outcome, OutboxEnqueueOutcome::Enqueued);

        // Duplicate within same/later transaction deduplicates to the same job_id.
        let (dup_id, dup_outcome) = tx.enqueue_notification(topic.clone(), &msg, now).await?;
        assert_eq!(dup_id, job_id);
        assert_eq!(
            dup_outcome,
            OutboxEnqueueOutcome::Deduplicated {
                existing_job_id: job_id.clone(),
            }
        );
        tx.commit().await?;

        // Rolled-back transaction must NOT persist notification job.
        let msg2 = NotificationMessage::new(
            "notif-2",
            "bob@example.com",
            "Dropped",
            "Should roll back",
            now,
        )?;
        let mut rolled_tx = pool.begin().await?;
        let _ = rolled_tx.enqueue_notification(topic, &msg2, now).await?;
        rolled_tx.rollback().await?;

        let store = SqliteOutboxStore::new(pool);
        let claimed = store
            .claim_batch("worker-1", 10, Duration::from_secs(30), now)
            .await?;
        assert_eq!(claimed.len(), 1);
        let first = claimed.first().ok_or("expected claimed job")?;
        assert_eq!(first.id, job_id);
        let decoded = decode_notification_from_outbox_payload(&first.payload)?;
        assert_eq!(decoded, msg);
        assert_eq!(decoded.html_body(), Some("<p>HTML welcome</p>"));
        Ok(())
    }
}
