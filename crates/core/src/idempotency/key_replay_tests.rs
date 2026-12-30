use serde::{Deserialize, Serialize};

use crate::error::ErrorKind;
use crate::retry::{CommitPhase, RetryClass, SafeDiagnosticError as _};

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
fn canonical_request_digest_is_deterministic_and_distinct() {
    let a = Req {
        id: "item-1".into(),
        qty: 1,
    };
    let b = Req {
        id: "item-1".into(),
        qty: 2,
    };
    let h1 = crate::canonical_serialize_sha256(&a).unwrap();
    let h2 = crate::canonical_serialize_sha256(&a).unwrap();
    let h3 = crate::canonical_serialize_sha256(&b).unwrap();
    assert_eq!(h1, h2);
    assert_eq!(h1.len(), 64);
    assert_ne!(h1, h3);

    let d1 = crate::idempotency::RequestDigest::from_canonical_json(&a).unwrap();
    let d2 = crate::idempotency::RequestDigest::from_canonical_json(&b).unwrap();
    assert_eq!(d1.as_str(), h1);
    assert_ne!(d1, d2);

    let raw1 = crate::canonical_serialize_sha256_bytes(&a).unwrap();
    let raw2 = crate::canonical_serialize_sha256_bytes(&b).unwrap();
    assert_ne!(raw1, raw2);
    assert_eq!(crate::crypto::hex_lower(&raw1), h1);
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
    assert!(!missing_err.is_internal());
    assert_eq!(missing_err.code(), "IDEMPOTENCY_KEY_REQUIRED");
    assert_eq!(missing_err.title(), "Idempotency key is required");

    for invalid in [
        IdempotencyKeyError::Empty,
        IdempotencyKeyError::TooLong { len: 161, max: 160 },
        IdempotencyKeyError::InvalidCharacter,
    ] {
        let err = ApplicationError::from(invalid);
        assert_eq!(err.kind(), ErrorKind::BadRequest);
        assert!(!err.is_internal());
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
        .with_charset(IdempotencyKeyCharset::AsciiSafe);
    assert!(!op_policy.is_required());
    assert_eq!(op_policy.max_len(), 32);
    assert_eq!(op_policy.charset(), IdempotencyKeyCharset::AsciiSafe);
    assert_eq!(op_policy.with_max_len(0).max_len(), 1);
    assert_eq!(
        op_policy.with_max_len(999).max_len(),
        MAX_SAFE_IDEMPOTENCY_KEY_LEN
    );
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
    assert!(serde_json::from_str::<IdempotencyKey>(r#"" padded""#).is_err());
    assert!(serde_json::from_str::<IdempotencyKey>(r#""padded ""#).is_err());
    assert_eq!(
        IdempotencyKey::try_from(" padded".to_owned()),
        Err(IdempotencyKeyError::InvalidCharacter)
    );
    assert_eq!(
        IdempotencyKey::try_from("padded ".to_owned()),
        Err(IdempotencyKeyError::InvalidCharacter)
    );
    assert!(serde_json::from_str::<IdempotencyKey>(r#""bad\nkey""#).is_err());
    let over_160 = serde_json::to_string(&"a".repeat(161)).unwrap();
    assert!(serde_json::from_str::<IdempotencyKey>(&over_160).is_err());
}

#[test]
fn evaluate_idempotency_replay_and_digest_binding_table_driven() {
    let valid_json = r#"{"order_id":"ord-7"}"#;
    let rec = StoredIdempotencyRecord {
        operation: "create_order",
        request_digest: "digest-a",
        payload_json: valid_json,
    };

    // 1. New (no prior record)
    let fresh = evaluate_idempotency_replay::<Resp>("create_order", "digest-a", None).unwrap();
    assert_eq!(fresh, None);

    // 2. Exact Replay
    let replay =
        evaluate_idempotency_replay::<Resp>("create_order", "digest-a", Some(rec)).unwrap();
    assert_eq!(
        replay,
        Some(IdempotentExecution::Replayed(Resp {
            order_id: "ord-7".into(),
        }))
    );
    assert!(
        replay
            .as_ref()
            .is_some_and(IdempotentExecution::is_replayed)
    );

    // 3. Mismatch (digest or operation) returns pure Mismatch without turning into HTTP status.
    let diff_digest =
        evaluate_idempotency_replay::<Resp>("create_order", "digest-b", Some(rec)).unwrap();
    assert_eq!(diff_digest, Some(IdempotentExecution::Mismatch));
    assert!(
        diff_digest
            .as_ref()
            .is_some_and(IdempotentExecution::is_mismatch)
    );

    let diff_op =
        evaluate_idempotency_replay::<Resp>("other_operation", "digest-a", Some(rec)).unwrap();
    assert_eq!(diff_op, Some(IdempotentExecution::Mismatch));

    // 4. Corrupt stored rows short-circuit to Err(DataIntegrityError) (Permanent retry class).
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
            payload_json: "   ",
            ..rec
        },
        StoredIdempotencyRecord {
            payload_json: "{corrupt",
            ..rec
        },
    ] {
        let err = evaluate_idempotency_replay::<Resp>("create_order", "digest-a", Some(bad_rec))
            .unwrap_err();
        assert_eq!(err.entity, "idempotency_receipts");
        assert_eq!(
            err.retry_class(CommitPhase::BeforeCommit),
            RetryClass::Permanent
        );
        let app = ApplicationError::from(err);
        assert!(app.is_corrupt_fact());
        assert!(app.is_internal());
    }

    // Corrupt metadata short-circuits even when incoming operation/digest would differ.
    assert!(
        evaluate_idempotency_replay::<Resp>(
            "other_op",
            "other_digest",
            Some(StoredIdempotencyRecord {
                operation: "",
                ..rec
            }),
        )
        .is_err()
    );

    // 5. Historical request digest is retained across mismatch and subsequent valid replay.
    assert_eq!(
        evaluate_idempotency_replay::<Resp>("create_order", "digest-other", Some(rec)).unwrap(),
        Some(IdempotentExecution::Mismatch)
    );
    assert_eq!(rec.request_digest, "digest-a");
    assert_eq!(
        evaluate_idempotency_replay::<Resp>("create_order", "digest-a", Some(rec)).unwrap(),
        Some(IdempotentExecution::Replayed(Resp {
            order_id: "ord-7".into(),
        }))
    );

    // 6. Binary 32-byte digest binding evaluation.
    let dig_a = [0xAA_u8; 32];
    let dig_b = [0xBB_u8; 32];
    assert_eq!(
        evaluate_digest_binding("CREATE_ORDER", &dig_a, "CREATE_ORDER", &dig_a).unwrap(),
        IdempotentExecution::Replayed(())
    );
    assert!(
        evaluate_digest_binding("CREATE_ORDER", &dig_a, "CREATE_ORDER", &dig_a)
            .unwrap()
            .is_replayed()
    );
    assert_eq!(
        evaluate_digest_binding("CREATE_ORDER", &dig_a, "CREATE_ORDER", &dig_b).unwrap(),
        IdempotentExecution::Mismatch
    );
    assert!(
        evaluate_digest_binding("CREATE_ORDER", &dig_a, "OTHER_OP", &dig_a)
            .unwrap()
            .is_mismatch()
    );
    for bad_digest in [&[][..], &[0xAA; 31][..], &[0xAA; 33][..]] {
        let err = evaluate_digest_binding("CREATE_ORDER", &dig_a, "CREATE_ORDER", bad_digest)
            .unwrap_err();
        assert_eq!(err.entity, "idempotency_receipts");
        assert_eq!(
            err.retry_class(CommitPhase::BeforeCommit),
            RetryClass::Permanent
        );
    }
    assert!(evaluate_digest_binding("CREATE_ORDER", &dig_a, "  ", &dig_a).is_err());
}

#[test]
fn receipt_code_validation_enforces_min_and_max_bounds() {
    assert!(is_valid_receipt_code(MIN_RECEIPT_CODE));
    assert!(is_valid_receipt_code(DEFAULT_RECEIPT_CODE));
    assert!(is_valid_receipt_code(MAX_RECEIPT_CODE));
    assert!(!is_valid_receipt_code(0));
    assert!(!is_valid_receipt_code(MIN_RECEIPT_CODE - 1));
    assert!(!is_valid_receipt_code(MAX_RECEIPT_CODE + 1));
    assert!(!is_valid_receipt_code(u16::MAX));

    assert_eq!(
        IdempotencyReceipt::try_with_code(100, "ok"),
        Ok(IdempotencyReceipt::with_code(100, "ok"))
    );
    assert_eq!(
        IdempotencyReceipt::try_with_code(599, "ok"),
        Ok(IdempotencyReceipt::with_code(599, "ok"))
    );
    assert_eq!(
        IdempotencyReceipt::try_with_code(99, "bad"),
        Err(IdempotencyReceiptCodeError { code: 99 })
    );
    assert_eq!(
        IdempotencyReceipt::try_with_code(600, "bad"),
        Err(IdempotencyReceiptCodeError { code: 600 })
    );
    assert!(
        IdempotencyReceipt::with_code(201, "ok")
            .validate_code()
            .is_ok()
    );
    assert_eq!(
        IdempotencyReceipt::with_code(99, "bad").validate_code(),
        Err(IdempotencyReceiptCodeError { code: 99 })
    );
    assert_eq!(
        IdempotencyReceipt::with_code(600, "bad").validate_code(),
        Err(IdempotencyReceiptCodeError { code: 600 })
    );

    let app_err = ApplicationError::from(IdempotencyReceiptCodeError { code: 600 });
    assert_eq!(app_err.kind(), ErrorKind::Internal);
    assert!(app_err.is_internal());
    assert_eq!(
        app_err.retry_class(CommitPhase::BeforeCommit),
        RetryClass::Permanent
    );
}
