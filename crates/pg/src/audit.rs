//! Tamper-evident hash-chained PostgreSQL audit ledger (`"{schema}".audit_log_entries`) with
//! deterministic canonical-JSON SHA-256 sealing, chain-tip serialization, pure offline
//! [`verify_audit_chain`] verification, and blanket [`PgAuditTxExt`] over [`PgTxEnv`].

use serde::{Deserialize, Serialize};
use sqlx::types::Json as SqlxJson;
use svrkit_core::crypto::{constant_time_eq, hex_lower, sha256_slices};
use svrkit_core::{
    ApplicationError, CommitPhase, DataIntegrityError, EpochMs, RetryClass, SafeDiagnosticError,
    contains_corrupt_fact, is_valid_visible_token, to_canonical_json,
};
use uuid::Uuid;

use crate::error::PgError;
use crate::migrations::PgMigration;
use crate::schema::PgSchema;
use crate::timestamp::PgTimestamptz;
use crate::tx::PgTxEnv;

/// Canonical infrastructure table name for the sealed append-only audit ledger.
pub const AUDIT_LOG_ENTRIES_TABLE: &str = "audit_log_entries";

/// Canonical 64-character lowercase hex SHA-256 genesis `prev_hash` for `seq == 1`.
pub const AUDIT_GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Maximum UTF-8 byte length for `chain_key`, `action`, and `resource_kind`.
pub const MAX_AUDIT_TOKEN_LEN: usize = 128;

/// Maximum UTF-8 byte length for `resource_id`, `actor_id`, and `correlation_id`.
pub const MAX_AUDIT_ID_LEN: usize = 256;

const AUDIT_HASH_DOMAIN_SEP: &[u8] = b"svrkit.audit.v1";

/// Tamper or structural integrity error returned by [`verify_audit_chain`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuditChainTamperError {
    #[error("audit chain key mismatch at index {index}: expected `{expected}`, got `{actual}`")]
    ChainKeyMismatch {
        index: usize,
        expected: String,
        actual: String,
    },
    #[error(
        "audit chain sequence gap or reordering at index {index}: expected seq {expected}, got {actual}"
    )]
    SequenceGap {
        index: usize,
        expected: i64,
        actual: i64,
    },
    #[error("audit chain prev_hash mismatch at seq {seq}: expected `{expected}`, got `{actual}`")]
    PrevHashMismatch {
        seq: i64,
        expected: String,
        actual: String,
    },
    #[error("audit chain entry_hash mismatch at seq {seq}: expected `{expected}`, got `{actual}`")]
    EntryHashMismatch {
        seq: i64,
        expected: String,
        actual: String,
    },
    #[error("audit chain payload serialization failed at seq {seq}: {message}")]
    InvalidPayload { seq: i64, message: String },
}

/// Errors produced by PostgreSQL sealed audit ledger operations.
#[derive(Debug, thiserror::Error)]
pub enum PgAuditError {
    #[error("invalid audit entry input: {0}")]
    InvalidInput(String),
    #[error("audit chain verification failed: {0}")]
    Tampered(#[from] AuditChainTamperError),
    #[error("failed to serialize audit payload to canonical JSON: {0}")]
    PayloadSerialization(#[source] serde_json::Error),
    #[error("corrupt audit log row: {0}")]
    Corrupt(#[from] DataIntegrityError),
    #[error(transparent)]
    Pg(#[from] PgError),
}

impl SafeDiagnosticError for PgAuditError {
    fn retry_class(&self, phase: CommitPhase) -> RetryClass {
        if contains_corrupt_fact(self) {
            return RetryClass::Permanent;
        }
        match self {
            Self::InvalidInput(_)
            | Self::Tampered(_)
            | Self::PayloadSerialization(_)
            | Self::Corrupt(_) => RetryClass::Permanent,
            Self::Pg(pg) => pg.retry_class(phase),
        }
    }
}

impl From<PgAuditError> for ApplicationError {
    fn from(err: PgAuditError) -> Self {
        match err {
            PgAuditError::InvalidInput(detail) => {
                Self::bad_request("INVALID_AUDIT_ENTRY", "Invalid audit entry input")
                    .with_detail(detail)
            }
            PgAuditError::Tampered(err) => Self::corrupt_fact(DataIntegrityError::new(
                AUDIT_LOG_ENTRIES_TABLE,
                "entry_hash",
                err.to_string(),
            )),
            PgAuditError::PayloadSerialization(err) => Self::internal_with_source(err),
            PgAuditError::Corrupt(fact) => Self::corrupt_fact(fact),
            PgAuditError::Pg(pg) => pg.into(),
        }
    }
}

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
    pub fn new(
        chain_key: impl Into<String>,
        action: impl Into<String>,
        resource_kind: impl Into<String>,
        resource_id: impl Into<String>,
        payload: serde_json::Value,
    ) -> Result<Self, PgAuditError> {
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
    pub fn with_actor_id(mut self, actor_id: impl Into<String>) -> Result<Self, PgAuditError> {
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
    ) -> Result<Self, PgAuditError> {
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

fn validate_audit_token(field: &str, raw: &str, max_len: usize) -> Result<(), PgAuditError> {
    if raw.is_empty() || raw.len() > max_len || !is_valid_visible_token(raw) {
        return Err(PgAuditError::InvalidInput(format!(
            "{field} must be a non-empty visible ASCII token <= {max_len} bytes"
        )));
    }
    Ok(())
}

/// Persisted tamper-evident hash-chained audit ledger entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogEntry {
    pub entry_id: Uuid,
    pub chain_key: String,
    pub seq: i64,
    pub actor_id: Option<String>,
    pub action: String,
    pub resource_kind: String,
    pub resource_id: String,
    pub correlation_id: Option<String>,
    pub payload: serde_json::Value,
    pub prev_hash: String,
    pub entry_hash: String,
    pub occurred_at: EpochMs,
}

/// Computes the deterministic lowercase SHA-256 hex seal for an [`AuditLogEntry`] using
/// length-prefixed framing and RFC 8785-style canonical JSON serialization.
pub fn compute_audit_entry_hash(entry: &AuditLogEntry) -> Result<String, serde_json::Error> {
    let canonical_payload = to_canonical_json(&entry.payload)?;
    let entry_id_str = entry.entry_id.to_string();
    let seq_bytes = entry.seq.to_be_bytes();
    let occurred_at_bytes = entry.occurred_at.as_millis().to_be_bytes();

    let mut frame: Vec<u8> = Vec::with_capacity(256 + canonical_payload.len());
    frame.extend_from_slice(AUDIT_HASH_DOMAIN_SEP);
    push_len_prefixed(&mut frame, entry_id_str.as_bytes());
    push_len_prefixed(&mut frame, entry.chain_key.as_bytes());
    frame.extend_from_slice(&seq_bytes);
    push_len_prefixed(&mut frame, entry.prev_hash.as_bytes());
    push_opt_len_prefixed(&mut frame, entry.actor_id.as_deref());
    push_len_prefixed(&mut frame, entry.action.as_bytes());
    push_len_prefixed(&mut frame, entry.resource_kind.as_bytes());
    push_len_prefixed(&mut frame, entry.resource_id.as_bytes());
    push_opt_len_prefixed(&mut frame, entry.correlation_id.as_deref());
    push_len_prefixed(&mut frame, canonical_payload.as_bytes());
    frame.extend_from_slice(&occurred_at_bytes);

    Ok(hex_lower(&sha256_slices(&[&frame])))
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

fn push_opt_len_prefixed(out: &mut Vec<u8>, opt: Option<&str>) {
    match opt {
        None => out.push(0_u8),
        Some(val) => {
            out.push(1_u8);
            push_len_prefixed(out, val.as_bytes());
        }
    }
}

/// Pure offline verification of a complete hash-chained audit sequence starting at `seq == 1`
/// and [`AUDIT_GENESIS_PREV_HASH`].
///
/// Detects payload/metadata modification, deleted entries (sequence gaps), reordered entries,
/// cross-chain splicing, and broken hash links.
pub fn verify_audit_chain(entries: &[AuditLogEntry]) -> Result<(), AuditChainTamperError> {
    verify_audit_chain_segment(entries, 1, AUDIT_GENESIS_PREV_HASH)
}

/// Pure offline verification of a contiguous audit chain segment starting at `expected_start_seq`
/// with expected predecessor hash `expected_prev_hash`.
pub fn verify_audit_chain_segment(
    entries: &[AuditLogEntry],
    expected_start_seq: i64,
    expected_prev_hash: &str,
) -> Result<(), AuditChainTamperError> {
    let Some(first) = entries.first() else {
        return Ok(());
    };
    let expected_chain_key = first.chain_key.as_str();
    let mut expected_seq = expected_start_seq;
    let mut prev_hash = expected_prev_hash;

    for (index, entry) in entries.iter().enumerate() {
        if entry.chain_key != expected_chain_key {
            return Err(AuditChainTamperError::ChainKeyMismatch {
                index,
                expected: expected_chain_key.to_owned(),
                actual: entry.chain_key.clone(),
            });
        }
        if entry.seq != expected_seq {
            return Err(AuditChainTamperError::SequenceGap {
                index,
                expected: expected_seq,
                actual: entry.seq,
            });
        }
        if !constant_time_eq(entry.prev_hash.as_bytes(), prev_hash.as_bytes()) {
            return Err(AuditChainTamperError::PrevHashMismatch {
                seq: entry.seq,
                expected: prev_hash.to_owned(),
                actual: entry.prev_hash.clone(),
            });
        }
        let recomputed = compute_audit_entry_hash(entry).map_err(|err| {
            AuditChainTamperError::InvalidPayload {
                seq: entry.seq,
                message: err.to_string(),
            }
        })?;
        if !constant_time_eq(entry.entry_hash.as_bytes(), recomputed.as_bytes()) {
            return Err(AuditChainTamperError::EntryHashMismatch {
                seq: entry.seq,
                expected: recomputed,
                actual: entry.entry_hash.clone(),
            });
        }
        expected_seq = expected_seq.saturating_add(1);
        prev_hash = entry.entry_hash.as_str();
    }

    Ok(())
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

/// Returns the infrastructure [`PgMigration`] creating `"{schema}".audit_log_entries`.
pub fn audit_migration(schema: &PgSchema, version: i64) -> Result<PgMigration, PgError> {
    let ddl = audit_log_entries_ddl(schema)?;
    Ok(PgMigration::namespaced(
        "svrkit_pg_audit",
        version,
        "svrkit_pg_audit_log_entries",
        ddl,
    ))
}

fn audit_chain_lock_key(schema: &PgSchema, chain_key: &str) -> i64 {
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
    pub async fn append(&mut self, draft: &AuditEntryDraft) -> Result<AuditLogEntry, PgAuditError> {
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
                    PgAuditError::Corrupt(DataIntegrityError::new(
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
        entry.entry_hash =
            compute_audit_entry_hash(&entry).map_err(PgAuditError::PayloadSerialization)?;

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
    pub async fn load_chain(
        &mut self,
        chain_key: &str,
    ) -> Result<Vec<AuditLogEntry>, PgAuditError> {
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

        Ok(rows
            .into_iter()
            .map(
                |(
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
                )| AuditLogEntry {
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
                },
            )
            .collect())
    }

    /// Loads and verifies the full hash chain for `chain_key`, returning the verified entry count.
    pub async fn verify_chain(&mut self, chain_key: &str) -> Result<usize, PgAuditError> {
        let entries = self.load_chain(chain_key).await?;
        verify_audit_chain(&entries)?;
        Ok(entries.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_sealed_chain(count: usize) -> Result<Vec<AuditLogEntry>, Box<dyn std::error::Error>> {
        let mut entries = Vec::with_capacity(count);
        let mut prev_hash = AUDIT_GENESIS_PREV_HASH.to_owned();
        for idx in 1..=count {
            let seq = i64::try_from(idx)?;
            let mut entry = AuditLogEntry {
                entry_id: Uuid::from_u128(1_000 + u128::try_from(idx)?),
                chain_key: "tenant:acme".to_owned(),
                seq,
                actor_id: Some("user-42".to_owned()),
                action: "order.approved".to_owned(),
                resource_kind: "order".to_owned(),
                resource_id: format!("ord-{idx}"),
                correlation_id: Some(format!("req-{idx}")),
                payload: serde_json::json!({ "z": idx, "a": "ok" }),
                prev_hash: prev_hash.clone(),
                entry_hash: String::new(),
                occurred_at: EpochMs::from_millis(1_760_000_000_000 + seq * 1_000),
            };
            entry.entry_hash = compute_audit_entry_hash(&entry)?;
            prev_hash.clone_from(&entry.entry_hash);
            entries.push(entry);
        }
        Ok(entries)
    }

    #[test]
    fn audit_ddl_and_hash_chain_verify_and_detect_all_tampering()
    -> Result<(), Box<dyn std::error::Error>> {
        let schema = PgSchema::parse("app")?;
        let ddl = audit_log_entries_ddl(&schema)?;
        assert!(ddl.contains("\"app\".\"audit_log_entries\""));
        assert!(ddl.contains("entry_id UUID PRIMARY KEY"));
        assert!(ddl.contains("seq BIGINT NOT NULL CHECK (seq >= 1)"));
        assert!(ddl.contains("payload JSONB NOT NULL"));
        assert!(ddl.contains("UNIQUE (chain_key, seq)"));

        // Empty chain is valid.
        verify_audit_chain(&[])?;

        // Valid 3-entry chain verifies cleanly, even when JSON key insertion order differs.
        let chain = build_sealed_chain(3)?;
        verify_audit_chain(&chain)?;

        let mut reordered_json = chain.clone();
        if let Some(first) = reordered_json.first_mut() {
            first.payload = serde_json::json!({ "a": "ok", "z": 1 });
        }
        verify_audit_chain(&reordered_json)?;

        // 1. Modified payload triggers EntryHashMismatch.
        let mut tampered_payload = chain.clone();
        if let Some(second) = tampered_payload.get_mut(1) {
            second.payload = serde_json::json!({ "z": 999, "a": "ok" });
        }
        assert!(matches!(
            verify_audit_chain(&tampered_payload),
            Err(AuditChainTamperError::EntryHashMismatch { seq: 2, .. })
        ));

        // 2. Deleted middle entry triggers SequenceGap.
        let mut deleted_mid = chain.clone();
        deleted_mid.remove(1);
        assert!(matches!(
            verify_audit_chain(&deleted_mid),
            Err(AuditChainTamperError::SequenceGap {
                index: 1,
                expected: 2,
                actual: 3,
            })
        ));

        // 3. Deleted head entry triggers SequenceGap at index 0.
        let mut deleted_head = chain.clone();
        deleted_head.remove(0);
        assert!(matches!(
            verify_audit_chain(&deleted_head),
            Err(AuditChainTamperError::SequenceGap {
                index: 0,
                expected: 1,
                actual: 2,
            })
        ));

        // 4. Reordered entries trigger SequenceGap.
        let mut reordered = chain.clone();
        reordered.swap(1, 2);
        assert!(matches!(
            verify_audit_chain(&reordered),
            Err(AuditChainTamperError::SequenceGap {
                index: 1,
                expected: 2,
                actual: 3,
            })
        ));

        // 5. Broken prev_hash link triggers PrevHashMismatch.
        let mut broken_prev = chain.clone();
        if let Some(third) = broken_prev.get_mut(2) {
            third.prev_hash = AUDIT_GENESIS_PREV_HASH.to_owned();
        }
        assert!(matches!(
            verify_audit_chain(&broken_prev),
            Err(AuditChainTamperError::PrevHashMismatch { seq: 3, .. })
        ));

        // 6. Cross-chain splice triggers ChainKeyMismatch.
        let mut spliced = chain;
        if let Some(second) = spliced.get_mut(1) {
            second.chain_key = "tenant:other".to_owned();
        }
        assert!(matches!(
            verify_audit_chain(&spliced),
            Err(AuditChainTamperError::ChainKeyMismatch { index: 1, .. })
        ));

        Ok(())
    }
}
