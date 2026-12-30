//! Tamper-evident hash-chained PostgreSQL audit ledger (`"{schema}".audit_log_entries`) with
//! deterministic canonical-JSON SHA-256 sealing, chain-tip serialization, bounded segmented
//! loading, and blanket [`PgAuditTxExt`] over [`PgTxEnv`].
//!
//! Pure offline hash-chain primitives live in [`crate::pg::audit_chain`].

use sqlx::types::Json as SqlxJson;
use svrkit_core::crypto::sha256_slices;
use svrkit_core::{DataIntegrityError, NamespacedMigration};
use uuid::Uuid;

use crate::pg::audit_chain::{
    AUDIT_GENESIS_PREV_HASH, AuditLogEntry, MAX_AUDIT_ID_LEN, MAX_AUDIT_TOKEN_LEN,
    compute_audit_entry_hash, validate_audit_token_pure, verify_audit_chain,
};
use crate::pg::error::PgError;
use crate::pg::schema::PgSchema;
use crate::pg::timestamp::PgTimestamptz;
use crate::pg::tx::PgTxEnv;

/// Canonical infrastructure table name for the sealed append-only audit ledger.
pub const AUDIT_LOG_ENTRIES_TABLE: &str = "audit_log_entries";

/// Maximum entries loaded in a single [`PgAuditRepo::load_chain_segment`] query.
pub const MAX_AUDIT_SEGMENT_LIMIT: u32 = 10_000;

/// Validated draft input passed to [`PgAuditRepo::append`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntryDraft {
    chain_key: String,
    action: String,
    resource_kind: String,
    resource_id: String,
    actor_id: Option<String>,
    correlation_id: Option<String>,
    payload: serde_json::Value,
}

impl AuditEntryDraft {
    /// Creates a validated [`AuditEntryDraft`].
    pub fn try_new(
        chain_key: impl Into<String>,
        action: impl Into<String>,
        resource_kind: impl Into<String>,
        resource_id: impl Into<String>,
        payload: serde_json::Value,
    ) -> Result<Self, PgError> {
        let chain_key = chain_key.into();
        let action = action.into();
        let resource_kind = resource_kind.into();
        let resource_id = resource_id.into();

        validate_audit_token("chain_key", &chain_key, MAX_AUDIT_TOKEN_LEN)?;
        validate_audit_token("action", &action, MAX_AUDIT_TOKEN_LEN)?;
        validate_audit_token("resource_kind", &resource_kind, MAX_AUDIT_TOKEN_LEN)?;
        validate_audit_token("resource_id", &resource_id, MAX_AUDIT_ID_LEN)?;

        Ok(Self {
            chain_key,
            action,
            resource_kind,
            resource_id,
            actor_id: None,
            correlation_id: None,
            payload,
        })
    }

    /// Explicitly overrides the actor ID (otherwise inherited from [`PgTxEnv::principal`]).
    pub fn with_actor_id(mut self, actor_id: impl Into<String>) -> Result<Self, PgError> {
        let actor_id = actor_id.into();
        validate_audit_token("actor_id", &actor_id, MAX_AUDIT_ID_LEN)?;
        self.actor_id = Some(actor_id);
        Ok(self)
    }

    /// Explicitly overrides the correlation ID (otherwise inherited from
    /// [`PgTxEnv::correlation_id`]).
    pub fn with_correlation_id(
        mut self,
        correlation_id: impl Into<String>,
    ) -> Result<Self, PgError> {
        let correlation_id = correlation_id.into();
        validate_audit_token("correlation_id", &correlation_id, MAX_AUDIT_ID_LEN)?;
        self.correlation_id = Some(correlation_id);
        Ok(self)
    }

    #[must_use]
    pub fn chain_key(&self) -> &str {
        &self.chain_key
    }

    #[must_use]
    pub fn action(&self) -> &str {
        &self.action
    }

    #[must_use]
    pub fn resource_kind(&self) -> &str {
        &self.resource_kind
    }

    #[must_use]
    pub fn resource_id(&self) -> &str {
        &self.resource_id
    }

    #[must_use]
    pub fn actor_id(&self) -> Option<&str> {
        self.actor_id.as_deref()
    }

    #[must_use]
    pub fn correlation_id(&self) -> Option<&str> {
        self.correlation_id.as_deref()
    }

    #[must_use]
    pub const fn payload(&self) -> &serde_json::Value {
        &self.payload
    }
}

fn validate_audit_token(field: &'static str, raw: &str, max_len: usize) -> Result<(), PgError> {
    validate_audit_token_pure(field, raw, max_len).map_err(PgError::InvalidInput)
}

/// Generates the schema-qualified native PostgreSQL DDL for `"{schema}".audit_log_entries`.
pub fn audit_log_entries_ddl(schema: &PgSchema) -> Result<String, PgError> {
    let table = schema.qualify_table(AUDIT_LOG_ENTRIES_TABLE)?;
    Ok(format!(
        "CREATE TABLE IF NOT EXISTS {table} (\
            entry_id UUID PRIMARY KEY, \
            chain_key TEXT NOT NULL, \
            seq BIGINT NOT NULL CHECK (seq >= 1), \
            actor_id TEXT, \
            action TEXT NOT NULL, \
            resource_kind TEXT NOT NULL, \
            resource_id TEXT NOT NULL, \
            correlation_id TEXT, \
            payload JSONB NOT NULL, \
            prev_hash TEXT NOT NULL CHECK (pg_catalog.char_length(prev_hash) = 64), \
            entry_hash TEXT NOT NULL CHECK (pg_catalog.char_length(entry_hash) = 64), \
            occurred_at TIMESTAMPTZ NOT NULL, \
            UNIQUE (chain_key, seq)\
        );\n\
        CREATE INDEX IF NOT EXISTS idx_audit_log_entries_resource \
            ON {table} (resource_kind, resource_id, occurred_at DESC);"
    ))
}

/// Returns the infrastructure [`NamespacedMigration`] creating `"{schema}".audit_log_entries`.
pub fn audit_migration(schema: &PgSchema, version: i64) -> Result<NamespacedMigration, PgError> {
    let ddl = audit_log_entries_ddl(schema)?;
    Ok(NamespacedMigration::namespaced(
        "svrkit_pg_audit",
        version,
        "svrkit_pg_audit_log_entries",
        ddl,
    ))
}

fn audit_chain_lock_key(schema: &PgSchema, chain_key: &str) -> i64 {
    // Wire-protocol advisory lock domain separator: never rename across releases, or rolling
    // upgrades sharing a PostgreSQL database will acquire disjoint advisory locks.
    let digest = sha256_slices(&[
        b"svrkit-pg:audit:",
        schema.as_str().as_bytes(),
        b":",
        chain_key.as_bytes(),
    ]);
    let mut buf = [0_u8; 8];
    if let Some(prefix) = digest.get(..8) {
        buf.copy_from_slice(prefix);
    }
    i64::from_be_bytes(buf)
}

/// Blanket PostgreSQL extension trait adding `tx.audit()` to every [`PgTxEnv`] implementation
/// so tamper-evident audit entries append atomically inside the same ACID transaction as domain
/// mutations.
pub trait PgAuditTxExt: PgTxEnv {
    /// Returns a transaction-scoped sealed audit repository borrowing this environment.
    fn audit(&mut self) -> PgAuditRepo<'_, Self> {
        PgAuditRepo { env: self }
    }
}

impl<T: PgTxEnv + ?Sized> PgAuditTxExt for T {}

/// Transaction-scoped PostgreSQL sealed audit ledger repository created via [`PgAuditTxExt::audit`].
pub struct PgAuditRepo<'a, E: PgTxEnv + ?Sized> {
    env: &'a mut E,
}

type AuditRow = (
    Uuid,
    String,
    i64,
    Option<String>,
    String,
    String,
    String,
    Option<String>,
    SqlxJson<serde_json::Value>,
    String,
    String,
    PgTimestamptz,
);

impl<E: PgTxEnv + ?Sized> PgAuditRepo<'_, E> {
    /// Appends a sealed hash-chained audit entry to `"{schema}".audit_log_entries`.
    ///
    /// Acquires a chain-scoped transaction advisory lock (`pg_catalog.pg_advisory_xact_lock`)
    /// and locks the current chain tip row (`FOR UPDATE`) so concurrent appends to the same
    /// `chain_key` serialize deterministically without sequence gaps or conflicts.
    pub async fn append(&mut self, draft: &AuditEntryDraft) -> Result<AuditLogEntry, PgError> {
        let schema = self.env.default_schema().clone();
        let table = schema
            .qualify_table(AUDIT_LOG_ENTRIES_TABLE)
            .map_err(PgError::from)?;
        let occurred_at = self.env.clock().now_ms();
        let entry_id = self.env.id_generator().next_uuid_v7(occurred_at);
        let actor_id = draft
            .actor_id
            .clone()
            .or_else(|| self.env.principal().map(|p| p.as_str().to_owned()));
        let correlation_id = draft
            .correlation_id
            .clone()
            .or_else(|| self.env.correlation_id().map(str::to_owned));

        let lock_key = audit_chain_lock_key(&schema, draft.chain_key());
        sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
            .bind(lock_key)
            .execute(self.env.conn())
            .await
            .map_err(PgError::Database)?;

        let tip_sql = format!(
            "SELECT seq, entry_hash \
             FROM {table} \
             WHERE chain_key = $1 \
             ORDER BY seq DESC \
             LIMIT 1 \
             FOR UPDATE"
        );
        let tip: Option<(i64, String)> = sqlx::query_as(&tip_sql)
            .bind(draft.chain_key())
            .fetch_optional(self.env.conn())
            .await
            .map_err(PgError::Database)?;

        let (seq, prev_hash) = match tip {
            Some((last_seq, last_hash)) => {
                let next_seq = last_seq.checked_add(1).ok_or_else(|| {
                    PgError::DataIntegrity(DataIntegrityError::new(
                        AUDIT_LOG_ENTRIES_TABLE,
                        "seq",
                        "audit chain sequence overflowed i64::MAX",
                    ))
                })?;
                (next_seq, last_hash)
            }
            None => (1_i64, AUDIT_GENESIS_PREV_HASH.to_owned()),
        };

        let mut entry = AuditLogEntry {
            entry_id,
            chain_key: draft.chain_key.clone(),
            seq,
            actor_id,
            action: draft.action.clone(),
            resource_kind: draft.resource_kind.clone(),
            resource_id: draft.resource_id.clone(),
            correlation_id,
            payload: draft.payload.clone(),
            prev_hash,
            entry_hash: String::new(),
            occurred_at,
        };
        entry.entry_hash = compute_audit_entry_hash(&entry).map_err(PgError::Serialization)?;

        let insert_sql = format!(
            "INSERT INTO {table} (\
                entry_id, chain_key, seq, actor_id, action, resource_kind, resource_id, \
                correlation_id, payload, prev_hash, entry_hash, occurred_at\
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)"
        );
        sqlx::query(&insert_sql)
            .bind(entry.entry_id)
            .bind(&entry.chain_key)
            .bind(entry.seq)
            .bind(&entry.actor_id)
            .bind(&entry.action)
            .bind(&entry.resource_kind)
            .bind(&entry.resource_id)
            .bind(&entry.correlation_id)
            .bind(SqlxJson(&entry.payload))
            .bind(&entry.prev_hash)
            .bind(&entry.entry_hash)
            .bind(PgTimestamptz::from_epoch_ms(entry.occurred_at))
            .execute(self.env.conn())
            .await
            .map_err(PgError::Database)?;

        Ok(entry)
    }

    /// Loads all entries for `chain_key` ordered by `seq ASC`.
    pub async fn load_chain(&mut self, chain_key: &str) -> Result<Vec<AuditLogEntry>, PgError> {
        validate_audit_token("chain_key", chain_key, MAX_AUDIT_TOKEN_LEN)?;
        let table = self
            .env
            .default_schema()
            .qualify_table(AUDIT_LOG_ENTRIES_TABLE)
            .map_err(PgError::from)?;
        let select_sql = format!(
            "SELECT entry_id, chain_key, seq, actor_id, action, resource_kind, resource_id, \
                    correlation_id, payload, prev_hash, entry_hash, occurred_at \
             FROM {table} \
             WHERE chain_key = $1 \
             ORDER BY seq ASC"
        );
        let rows: Vec<AuditRow> = sqlx::query_as(&select_sql)
            .bind(chain_key)
            .fetch_all(self.env.conn())
            .await
            .map_err(PgError::Database)?;

        Ok(rows.into_iter().map(decode_audit_row).collect())
    }

    /// Loads a bounded contiguous segment of entries for `chain_key` with `seq > after_seq`,
    /// ordered by `seq ASC` and capped at `1..=MAX_AUDIT_SEGMENT_LIMIT`.
    ///
    /// Pairs with [`crate::pg::verify_audit_chain_segment`] for constant-memory verification of
    /// long audit chains.
    pub async fn load_chain_segment(
        &mut self,
        chain_key: &str,
        after_seq: i64,
        limit: u32,
    ) -> Result<Vec<AuditLogEntry>, PgError> {
        validate_audit_token("chain_key", chain_key, MAX_AUDIT_TOKEN_LEN)?;
        if after_seq < 0 {
            return Err(PgError::InvalidInput(
                "after_seq must be non-negative".to_owned(),
            ));
        }
        if limit == 0 || limit > MAX_AUDIT_SEGMENT_LIMIT {
            return Err(PgError::InvalidInput(format!(
                "audit segment limit must be in 1..={MAX_AUDIT_SEGMENT_LIMIT}"
            )));
        }
        let table = self
            .env
            .default_schema()
            .qualify_table(AUDIT_LOG_ENTRIES_TABLE)
            .map_err(PgError::from)?;
        let select_sql = format!(
            "SELECT entry_id, chain_key, seq, actor_id, action, resource_kind, resource_id, \
                    correlation_id, payload, prev_hash, entry_hash, occurred_at \
             FROM {table} \
             WHERE chain_key = $1 AND seq > $2 \
             ORDER BY seq ASC \
             LIMIT $3"
        );
        let rows: Vec<AuditRow> = sqlx::query_as(&select_sql)
            .bind(chain_key)
            .bind(after_seq)
            .bind(i64::from(limit))
            .fetch_all(self.env.conn())
            .await
            .map_err(PgError::Database)?;

        Ok(rows.into_iter().map(decode_audit_row).collect())
    }

    /// Loads and verifies the full hash chain for `chain_key`, returning the verified entry count.
    pub async fn verify_chain(&mut self, chain_key: &str) -> Result<usize, PgError> {
        let entries = self.load_chain(chain_key).await?;
        verify_audit_chain(&entries)?;
        Ok(entries.len())
    }
}

fn decode_audit_row(row: AuditRow) -> AuditLogEntry {
    let (
        entry_id,
        chain_key,
        seq,
        actor_id,
        action,
        resource_kind,
        resource_id,
        correlation_id,
        SqlxJson(payload),
        prev_hash,
        entry_hash,
        occurred_at,
    ) = row;
    AuditLogEntry {
        entry_id,
        chain_key,
        seq,
        actor_id,
        action,
        resource_kind,
        resource_id,
        correlation_id,
        payload,
        prev_hash,
        entry_hash,
        occurred_at: occurred_at.as_epoch_ms(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_ddl_and_draft_validation_enforce_schema_and_bounds()
    -> Result<(), Box<dyn std::error::Error>> {
        let schema = PgSchema::parse("app")?;
        let ddl = audit_log_entries_ddl(&schema)?;
        assert!(ddl.contains("\"app\".\"audit_log_entries\""));
        assert!(ddl.contains("entry_id UUID PRIMARY KEY"));
        assert!(ddl.contains("seq BIGINT NOT NULL CHECK (seq >= 1)"));
        assert!(ddl.contains("payload JSONB NOT NULL"));
        assert!(ddl.contains("UNIQUE (chain_key, seq)"));

        let draft = AuditEntryDraft::try_new(
            "tenant:acme",
            "order.approved",
            "order",
            "ord-1",
            serde_json::json!({ "ok": true }),
        )?
        .with_actor_id("user-42")?
        .with_correlation_id("corr-1")?;
        assert_eq!(draft.actor_id(), Some("user-42"));
        assert_eq!(draft.correlation_id(), Some("corr-1"));
        assert!(AuditEntryDraft::try_new("", "a", "k", "id", serde_json::json!({})).is_err());
        Ok(())
    }

    #[test]
    fn audit_chain_lock_key_pins_wire_domain_separator() -> Result<(), Box<dyn std::error::Error>> {
        let schema = PgSchema::parse("app")?;
        assert_eq!(
            audit_chain_lock_key(&schema, "tenant:1"),
            5_886_468_294_009_662_667
        );
        Ok(())
    }
}
