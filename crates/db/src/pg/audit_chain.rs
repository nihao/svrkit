//! Pure offline tamper-evident audit hash-chain model, validation, and verification
//! (`SK-AR-02`: zero SQL, zero Tokio, zero I/O).

use serde::{Deserialize, Serialize};
use svrkit_core::crypto::{constant_time_eq, hex_lower, sha256_slices};
use svrkit_core::{EpochMs, is_valid_visible_token, to_canonical_json};
use uuid::Uuid;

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

/// Validates a bounded visible-ASCII audit token (`chain_key`, `action`, `resource_kind`,
/// `resource_id`, `actor_id`, or `correlation_id`).
pub(crate) fn validate_audit_token_pure(
    field: &'static str,
    raw: &str,
    max_len: usize,
) -> Result<(), String> {
    if raw.is_empty() || raw.len() > max_len || !is_valid_visible_token(raw) {
        return Err(format!(
            "{field} must be a non-empty visible ASCII token <= {max_len} bytes"
        ));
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
    fn hash_chain_verifies_full_and_segmented_and_detects_all_tampering()
    -> Result<(), Box<dyn std::error::Error>> {
        // Empty chain is valid.
        verify_audit_chain(&[])?;

        // Valid 3-entry chain verifies cleanly, even when JSON key insertion order differs.
        let chain = build_sealed_chain(3)?;
        verify_audit_chain(&chain)?;

        // Segmented verification works on contiguous sub-slices.
        let tail = chain.get(1..).ok_or("missing tail")?;
        let head = chain.first().ok_or("missing head")?;
        verify_audit_chain_segment(tail, 2, &head.entry_hash)?;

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
