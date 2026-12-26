#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "test suite assertions and helpers"
)]
//! Compatibility contracts for `sport` through the root `svrkit` facade.
//!
//! Submodules are grouped by `#[cfg(feature = ...)]` at module entry so `--no-default-features`,
//! any single feature, default features, and `--all-features` all compile cleanly.

#[cfg(feature = "http")]
use svrkit::http::{ProblemAlias, ProblemPolicy};

#[cfg(feature = "http")]
const SPORT_PROBLEM_ALIASES: &[ProblemAlias] = &[
    ProblemAlias::new("INTERNAL_ERROR", "internal_error", "Internal server error"),
    ProblemAlias::new(
        "DUPLICATE_IDEMPOTENCY_KEY",
        "DUPLICATE_HEADER",
        "duplicate HTTP header not allowed",
    ),
];

/// Single shared `sport` Problem profile used across core and HTTP compatibility contracts.
#[cfg(feature = "http")]
fn sport_problem_policy() -> ProblemPolicy {
    ProblemPolicy::new("urn:sport:problem:")
        .with_include_request_id(false)
        .with_legacy_error_mirror(true)
        .with_fallback_5xx_title("Internal server error")
        .with_aliases(SPORT_PROBLEM_ALIASES)
}

/// Pure zero-Tokio, zero-HTTP `svrkit::core` contracts (runs even under `--no-default-features`).
mod core_contracts {
    use serde::{Deserialize, Serialize};
    use svrkit::core::{
        ApplicationError, ClassifyRetry as _, DataIntegrityError, DiagnosticRedactor, ErrorKind,
        IdempotencyKey, IdempotencyOutcome, IdempotencyPolicy, RetryClass, StoredIdempotencyRecord,
        compute_payload_sha256, evaluate_idempotency_replay, format_safe_diagnostic,
    };

    const SPORT_PAYLOAD_SHA256_GOLDEN: &str =
        "4f00349c81dd9f39a4844ba0ae3655cfe0f518b1d9e05fa646ab145fcabc5842";

    #[derive(Debug, thiserror::Error)]
    #[error("sqlite secret leak: SELECT * FROM credentials WHERE token='SECRET-999'")]
    struct SecretDbError;

    #[derive(Serialize)]
    struct SyntheticBookingPayload {
        game_id: &'static str,
        seats: u8,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct StoredBookingReceipt {
        #[serde(rename = "bookingId")]
        booking_id: String,
    }

    fn redact_secret_db(err: &(dyn std::error::Error + 'static)) -> Option<String> {
        let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
        while let Some(e) = cur {
            if e.is::<SecretDbError>() {
                return Some("REDACTED_SQLITE_FAULT".to_owned());
            }
            cur = e.source();
        }
        None
    }

    #[test]
    fn sport_core_corrupt_fact_and_safe_diagnostic_redaction() {
        let fact = DataIntegrityError::with_source(
            "games",
            "sport",
            "unexpected token 'Polo-SECRET-999'",
            SecretDbError,
        );
        let corrupt_err = ApplicationError::corrupt_fact(fact);
        assert!(corrupt_err.is_corrupt_fact());
        assert_eq!(corrupt_err.kind(), ErrorKind::Internal);
        assert_eq!(corrupt_err.retry_class(), RetryClass::Permanent);
        assert_eq!(
            format_safe_diagnostic(&corrupt_err, None),
            "corrupt_fact(games.sport)"
        );

        let wrapped =
            ApplicationError::bad_request("IGNORED_4XX", "Should be overridden").with_source(
                DataIntegrityError::new("bookings", "status", "unknown enum"),
            );
        assert!(wrapped.is_corrupt_fact());
        assert!(wrapped.is_internal());

        let internal = ApplicationError::internal("SQL_CRASH", "raw sqlite crash")
            .with_detail("SELECT * FROM credentials")
            .with_hint("check disk")
            .with_source(SecretDbError);
        assert_eq!(internal.kind(), ErrorKind::Internal);
        assert_eq!(
            format_safe_diagnostic(&internal, None),
            "redacted_application_error(kind=Internal)"
        );
        assert_eq!(
            format_safe_diagnostic(&internal, Some(DiagnosticRedactor::new(redact_secret_db))),
            "REDACTED_SQLITE_FAULT"
        );
    }

    #[test]
    fn sport_core_optional_128_printable_key_policy_and_replay_outcomes() {
        let policy = IdempotencyPolicy::OPTIONAL_128_PRINTABLE;
        assert_eq!(
            policy.parse_optional_key(None).expect("optional none"),
            None
        );

        let exact_128 = "k".repeat(128);
        assert_eq!(
            policy
                .parse_optional_key(Some(&exact_128))
                .expect("128 printable ok")
                .map(IdempotencyKey::into_inner),
            Some(exact_128)
        );
        assert!(
            policy
                .parse_optional_key(Some("sport key!@# $%^&*()_+-=[]{}"))
                .is_ok()
        );

        for bad in [
            "",
            "   ",
            "\tkey",
            "bad\nkey",
            "bad\x7fkey",
            &"k".repeat(129),
        ] {
            let err = policy
                .parse_optional_key(Some(bad))
                .expect_err("invalid printable key must fail");
            let app = ApplicationError::from(err);
            assert_eq!(app.kind(), ErrorKind::BadRequest);
            assert_eq!(app.code(), "INVALID_IDEMPOTENCY_KEY");
        }

        let payload = SyntheticBookingPayload {
            game_id: "game-001",
            seats: 2,
        };
        let digest = compute_payload_sha256(&payload).expect("sha256");
        assert_eq!(digest, SPORT_PAYLOAD_SHA256_GOLDEN);

        let stored = StoredIdempotencyRecord {
            operation: "POST /api/v1/bookings",
            request_digest: &digest,
            payload_json: r#"{"bookingId":"bk-001"}"#,
        };

        assert_eq!(
            evaluate_idempotency_replay::<StoredBookingReceipt>(
                "POST /api/v1/bookings",
                &digest,
                None,
            )
            .expect("new"),
            IdempotencyOutcome::New
        );
        assert_eq!(
            evaluate_idempotency_replay::<StoredBookingReceipt>(
                "POST /api/v1/bookings",
                &digest,
                Some(stored),
            )
            .expect("replay"),
            IdempotencyOutcome::Replay(StoredBookingReceipt {
                booking_id: "bk-001".to_owned(),
            })
        );
        assert_eq!(
            evaluate_idempotency_replay::<StoredBookingReceipt>(
                "POST /api/v1/bookings",
                "0000000000000000000000000000000000000000000000000000000000000000",
                Some(stored),
            )
            .expect("digest mismatch"),
            IdempotencyOutcome::Mismatch
        );
        assert_eq!(
            evaluate_idempotency_replay::<StoredBookingReceipt>(
                "POST /api/v1/other",
                &digest,
                Some(stored),
            )
            .expect("operation mismatch"),
            IdempotencyOutcome::Mismatch
        );

        let corrupt_fact = evaluate_idempotency_replay::<StoredBookingReceipt>(
            "POST /api/v1/bookings",
            &digest,
            Some(StoredIdempotencyRecord {
                payload_json: "{not-json",
                ..stored
            }),
        )
        .expect_err("corrupt row");
        assert_eq!(corrupt_fact.retry_class(), RetryClass::Permanent);
        assert!(ApplicationError::from(corrupt_fact).is_corrupt_fact());
    }
}

/// Zero-Tokio HTTP protocol (`svrkit::http`) Problem Details and idempotency projection contracts.
#[cfg(feature = "http")]
mod problem_and_idempotency_core {
    use serde::{Deserialize, Serialize};
    use serde_json::{Value, json};
    use svrkit::core::{
        ApplicationError, ClassifyRetry as _, DataIntegrityError, DiagnosticRedactor, ErrorKind,
        IdempotencyKey, IdempotencyOutcome, IdempotencyPolicy, InvalidParameter, RetryClass,
        StoredIdempotencyRecord, compute_payload_sha256, evaluate_idempotency_replay,
        format_safe_diagnostic,
    };
    use svrkit::http::{
        IdempotencyMismatchPolicy, ProblemPolicy, ProblemRenderOptions, TraceIds, render_problem,
        render_problem_with_options, status_code,
    };

    use super::sport_problem_policy;

    const SPORT_PAYLOAD_SHA256_GOLDEN: &str =
        "4f00349c81dd9f39a4844ba0ae3655cfe0f518b1d9e05fa646ab145fcabc5842";

    #[derive(Debug, thiserror::Error)]
    #[error("sqlite secret leak: SELECT * FROM credentials WHERE token='SECRET-999'")]
    struct SecretDbError;

    #[derive(Serialize)]
    struct SyntheticBookingPayload {
        game_id: &'static str,
        seats: u8,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct StoredBookingReceipt {
        #[serde(rename = "bookingId")]
        booking_id: String,
    }

    fn redact_secret_db(err: &(dyn std::error::Error + 'static)) -> Option<String> {
        let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
        while let Some(e) = cur {
            if e.is::<SecretDbError>() {
                return Some("REDACTED_SQLITE_FAULT".to_owned());
            }
            cur = e.source();
        }
        None
    }

    #[test]
    fn sport_problem_urn_top_level_vs_legacy_lowercase_mirror_and_detail_to_title_fallback() {
        let policy = sport_problem_policy();
        let trace = TraceIds::new("corr-sport-001").with_external_request_id("ext-req-ignored");

        let reused = ApplicationError::validation(
            "IDEMPOTENCY_KEY_REUSED",
            "Idempotency key reused with different payload",
        )
        .with_detail("Request body digest differs from original booking")
        .with_hint("Generate a fresh Idempotency-Key for modified bookings")
        .with_invalid_parameters(vec![
            InvalidParameter::new("sport", "unsupported sport value")
                .with_allowed_values(["Badminton", "Tennis"]),
        ]);

        let doc = render_problem(&reused, &trace, &policy);
        let body: Value = serde_json::to_value(&doc).expect("serialize 422 problem");
        assert_eq!(
            body,
            json!({
                "type": "urn:sport:problem:idempotency_key_reused",
                "title": "Idempotency key reused with different payload",
                "status": 422,
                "detail": "Request body digest differs from original booking",
                "code": "IDEMPOTENCY_KEY_REUSED",
                "correlationId": "corr-sport-001",
                "hint": "Generate a fresh Idempotency-Key for modified bookings",
                "invalidParams": [{
                    "name": "sport",
                    "reason": "unsupported sport value",
                    "allowedValues": ["Badminton", "Tennis"],
                }],
                "error": {
                    "code": "idempotency_key_reused",
                    "message": "Request body digest differs from original booking",
                }
            })
        );
        assert!(body.get("requestId").is_none());

        // When `detail` is absent, legacy `error.message` falls back to `title`.
        let missing = ApplicationError::not_found("GAME_NOT_FOUND", "Game not found");
        let missing_body: Value =
            serde_json::to_value(render_problem(&missing, &trace, &policy)).expect("404");
        assert_eq!(missing_body["type"], "urn:sport:problem:game_not_found");
        assert_eq!(missing_body["code"], "GAME_NOT_FOUND");
        assert_eq!(missing_body["error"]["code"], "game_not_found");
        assert_eq!(missing_body["error"]["message"], "Game not found");
        assert!(missing_body.get("detail").is_none());
        assert!(missing_body.get("requestId").is_none());
    }

    #[test]
    fn sport_corrupt_fact_and_internal_error_default_vs_alias_profile_and_safe_logging() {
        let sport_policy = sport_problem_policy();
        let default_policy = ProblemPolicy::new("urn:sport:problem:")
            .with_include_request_id(false)
            .with_legacy_error_mirror(true)
            .with_fallback_5xx_title("Internal server error");
        let trace = TraceIds::new("corr-sport-500");

        let fact = DataIntegrityError::with_source(
            "games",
            "sport",
            "unexpected token 'Polo-SECRET-999'",
            SecretDbError,
        );
        let corrupt_err = ApplicationError::corrupt_fact(fact);
        assert!(corrupt_err.is_corrupt_fact());
        assert_eq!(corrupt_err.retry_class(), RetryClass::Permanent);

        let corrupt_json =
            serde_json::to_string(&render_problem(&corrupt_err, &trace, &sport_policy))
                .expect("serialize corrupt_fact");
        let corrupt_val: Value = serde_json::from_str(&corrupt_json).expect("parse");
        assert_eq!(
            corrupt_val,
            json!({
                "type": "urn:sport:problem:corrupt_fact",
                "title": "Data integrity error",
                "status": 500,
                "code": "corrupt_fact",
                "correlationId": "corr-sport-500",
                "error": {
                    "code": "corrupt_fact",
                    "message": "Data integrity error",
                }
            })
        );
        assert!(!corrupt_json.contains("games"));
        assert!(!corrupt_json.contains("Polo"));
        assert!(!corrupt_json.contains("SECRET-999"));
        assert_eq!(
            format_safe_diagnostic(&corrupt_err, None),
            "corrupt_fact(games.sport)"
        );

        // DataIntegrityError nested inside a 4xx source chain still short-circuits to 500 corrupt_fact.
        let wrapped =
            ApplicationError::bad_request("IGNORED_4XX", "Should be overridden").with_source(
                DataIntegrityError::new("bookings", "status", "unknown enum"),
            );
        assert!(wrapped.is_corrupt_fact());
        let wrapped_doc = render_problem(&wrapped, &trace, &sport_policy);
        assert_eq!(wrapped_doc.status, 500);
        assert_eq!(wrapped_doc.code, "corrupt_fact");

        // Internal 5xx: framework default keeps uppercase `INTERNAL_ERROR`; sport alias maps
        // post-sanitization to lowercase `internal_error` while keeping zero detail/secret/type leakage.
        let internal = ApplicationError::internal("SQL_CRASH", "raw sqlite crash")
            .with_detail("SELECT * FROM credentials")
            .with_hint("check disk")
            .with_source(SecretDbError);
        let leak_opts = ProblemRenderOptions::new().with_problem_type("urn:leak:internal");
        assert_eq!(internal.kind(), ErrorKind::Internal);

        let default_doc =
            render_problem_with_options(&internal, &trace, &default_policy, &leak_opts);
        assert_eq!(default_doc.code, "INTERNAL_ERROR");
        assert_eq!(
            default_doc.error.as_ref().map(|m| m.code.as_str()),
            Some("internal_error")
        );

        let sport_json = serde_json::to_string(&render_problem_with_options(
            &internal,
            &trace,
            &sport_policy,
            &leak_opts,
        ))
        .expect("serialize 500");
        let sport_val: Value = serde_json::from_str(&sport_json).expect("parse 500");
        assert_eq!(
            sport_val,
            json!({
                "type": "urn:sport:problem:internal_error",
                "title": "Internal server error",
                "status": 500,
                "code": "internal_error",
                "correlationId": "corr-sport-500",
                "error": {
                    "code": "internal_error",
                    "message": "Internal server error",
                }
            })
        );
        assert!(!sport_json.contains("SELECT"));
        assert!(!sport_json.contains("SECRET-999"));
        assert!(!sport_json.contains("urn:leak:internal"));

        // Safe diagnostic redacts raw internal errors by default, or uses registered redactor.
        assert_eq!(
            format_safe_diagnostic(&internal, None),
            "redacted_application_error(kind=Internal)"
        );
        assert_eq!(
            format_safe_diagnostic(&internal, Some(DiagnosticRedactor::new(redact_secret_db))),
            "REDACTED_SQLITE_FAULT"
        );
    }

    #[test]
    fn sport_optional_128_printable_key_policy_and_replay_422_vs_409() {
        let policy = IdempotencyPolicy::OPTIONAL_128_PRINTABLE;
        assert_eq!(
            policy.parse_optional_key(None).expect("optional none"),
            None
        );

        let exact_128 = "k".repeat(128);
        assert_eq!(
            policy
                .parse_optional_key(Some(&exact_128))
                .expect("128 printable ok")
                .map(IdempotencyKey::into_inner),
            Some(exact_128)
        );
        assert!(
            policy
                .parse_optional_key(Some("sport key!@# $%^&*()_+-=[]{}"))
                .is_ok()
        );

        for bad in [
            "",
            "   ",
            "\tkey",
            "bad\nkey",
            "bad\x7fkey",
            &"k".repeat(129),
        ] {
            let err = policy
                .parse_optional_key(Some(bad))
                .expect_err("invalid printable key must fail");
            assert_eq!(status_code(&ApplicationError::from(err)), 400);
        }

        let payload = SyntheticBookingPayload {
            game_id: "game-001",
            seats: 2,
        };
        let digest = compute_payload_sha256(&payload).expect("sha256");
        assert_eq!(digest, SPORT_PAYLOAD_SHA256_GOLDEN);

        let stored = StoredIdempotencyRecord {
            operation: "POST /api/v1/bookings",
            request_digest: &digest,
            payload_json: r#"{"bookingId":"bk-001"}"#,
        };

        let fresh = evaluate_idempotency_replay::<StoredBookingReceipt>(
            "POST /api/v1/bookings",
            &digest,
            None,
        )
        .expect("fresh");
        assert_eq!(fresh, IdempotencyOutcome::New);
        assert_eq!(
            IdempotencyMismatchPolicy::Rejected422
                .resolve_outcome(fresh)
                .expect("fresh resolved"),
            None
        );

        let replay = evaluate_idempotency_replay::<StoredBookingReceipt>(
            "POST /api/v1/bookings",
            &digest,
            Some(stored),
        )
        .expect("replay");
        assert_eq!(
            replay,
            IdempotencyOutcome::Replay(StoredBookingReceipt {
                booking_id: "bk-001".to_owned(),
            })
        );
        assert_eq!(
            IdempotencyMismatchPolicy::Rejected422
                .resolve_outcome(replay)
                .expect("replay resolved"),
            Some(StoredBookingReceipt {
                booking_id: "bk-001".to_owned(),
            })
        );

        let digest_mismatch = evaluate_idempotency_replay::<StoredBookingReceipt>(
            "POST /api/v1/bookings",
            "0000000000000000000000000000000000000000000000000000000000000000",
            Some(stored),
        )
        .expect("pure mismatch");
        assert_eq!(digest_mismatch, IdempotencyOutcome::Mismatch);
        let mismatch_422 = IdempotencyMismatchPolicy::Rejected422
            .resolve_outcome(digest_mismatch)
            .expect_err("422 mismatch");
        assert_eq!(status_code(&mismatch_422), 422);
        assert_eq!(mismatch_422.code(), "IDEMPOTENCY_KEY_REUSED");

        let op_mismatch = evaluate_idempotency_replay::<StoredBookingReceipt>(
            "POST /api/v1/other",
            &digest,
            Some(stored),
        )
        .expect("pure mismatch");
        assert_eq!(op_mismatch, IdempotencyOutcome::Mismatch);
        let mismatch_409 = IdempotencyMismatchPolicy::Conflict409
            .resolve_outcome(op_mismatch)
            .expect_err("409 mismatch");
        assert_eq!(status_code(&mismatch_409), 409);
        assert_eq!(mismatch_409.code(), "IDEMPOTENCY_KEY_REUSED");

        let corrupt_fact = evaluate_idempotency_replay::<StoredBookingReceipt>(
            "POST /api/v1/bookings",
            &digest,
            Some(StoredIdempotencyRecord {
                payload_json: "{not-json",
                ..stored
            }),
        )
        .expect_err("corrupt row");
        let corrupt_err = ApplicationError::from(corrupt_fact);
        assert!(corrupt_err.is_corrupt_fact());
        assert_eq!(status_code(&corrupt_err), 500);
    }
}

/// `sport` `SPT1` golden vector + opaque session / RFC 9700 refresh replay contracts.
#[cfg(feature = "iam-identity")]
mod auth_contracts {
    use serde::{Deserialize, Serialize};
    use svrkit::core::EpochMs;
    use svrkit::iam::credential::{
        ExpiringClaims, SignedTokenCodec, SignedTokenError, hash_opaque_token,
    };
    use svrkit::iam::identity::{
        AccessSessionRecord, RefreshDecision, RefreshRotationPolicy, RefreshSessionRecord,
        SessionRejectReason, decide_refresh_rotation, evaluate_access_session,
    };

    // Independently generated synthetic SPT1 golden vector (HMAC-SHA256 + base64url no-pad).
    const SPT1_SYNTHETIC_SECRET: &[u8] = b"synthetic-sport-hmac-key-0123456";
    const SPT1_GOLDEN_TOKEN: &str = "SPT1.eyJ1c2VyX2lkIjoidS1vcmctMDAxIiwiY2VydGlmaWVkX2NsdWJfaWRzIjpbImNsdWItMDAwMSJdLCJtYW5hZ2VkX3ZlbnVlX2lkcyI6WyJ2ZW51ZS1zei0wMSJdLCJleHBfZXBvY2hfcyI6MTkwMDAwMDAwMH0.UwRDnzZWFLP0baucZ77iAuKNMLACs4MVoWWPHtuqVjE";

    // Independently generated SHA-256 hex digests for synthetic opaque refresh tokens.
    const REFRESH_V1_PLAIN: &str = "spr1_synthetic_refresh_v1";
    const REFRESH_V1_SHA256_GOLDEN: &str =
        "f4da8ee944a6261cfa9b9b92661564279edecb31168c8fe5161ff450b1e7f5af";
    const REFRESH_V2_PLAIN: &str = "spr1_synthetic_refresh_v2";
    const REFRESH_V2_SHA256_GOLDEN: &str =
        "4e29187b505511ae6c9073e06050b6e0914d61cd88910d9bdddb1e8dac35880f";

    /// `sport` wire claims where `exp_epoch_s` denotes the **last valid second** (`exp < now` expires).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct SportPrincipalClaims {
        user_id: String,
        certified_club_ids: Vec<String>,
        managed_venue_ids: Vec<String>,
        exp_epoch_s: i64,
    }

    impl ExpiringClaims for SportPrincipalClaims {
        fn exp_epoch_secs(&self) -> i64 {
            // Checked conversion from `sport`'s inclusive last-valid second to the framework's
            // half-open first-invalid second without altering wire serialization.
            self.exp_epoch_s.saturating_add(1)
        }
    }

    /// Generic framework claims using native half-open `[start, exp)` semantics (`now >= exp` expires).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct FrameworkHalfOpenClaims {
        sub: String,
        exp: i64,
    }

    impl ExpiringClaims for FrameworkHalfOpenClaims {
        fn exp_epoch_secs(&self) -> i64 {
            self.exp
        }
    }

    #[test]
    fn sport_spt1_independent_golden_vector_and_framework_half_open_expiry() {
        let codec = SignedTokenCodec::new("SPT1", SPT1_SYNTHETIC_SECRET).expect("valid SPT1 codec");
        let expected_claims = SportPrincipalClaims {
            user_id: "u-org-001".to_owned(),
            certified_club_ids: vec!["club-0001".to_owned()],
            managed_venue_ids: vec!["venue-sz-01".to_owned()],
            exp_epoch_s: 1_900_000_000,
        };

        // Wire format & golden value remain byte-for-byte identical.
        assert_eq!(
            codec.encode(&expected_claims).expect("encode SPT1"),
            SPT1_GOLDEN_TOKEN
        );

        // Consumer projection: last valid second (`exp_epoch_s`) succeeds; next second expires.
        assert_eq!(
            codec
                .decode::<SportPrincipalClaims>(SPT1_GOLDEN_TOKEN, 1_900_000_000)
                .expect("last valid second must decode"),
            expected_claims
        );
        assert_eq!(
            codec.decode::<SportPrincipalClaims>(SPT1_GOLDEN_TOKEN, 1_900_000_001),
            Err(SignedTokenError::Expired)
        );

        // Framework generic half-open rule (`now >= exp`) stays strictly enforced.
        let generic_codec =
            SignedTokenCodec::new("TOK1", SPT1_SYNTHETIC_SECRET).expect("valid generic codec");
        let generic_claims = FrameworkHalfOpenClaims {
            sub: "u-generic-01".to_owned(),
            exp: 1_900_000_000,
        };
        let generic_token = generic_codec.encode(&generic_claims).expect("encode");
        assert_eq!(
            generic_codec
                .decode::<FrameworkHalfOpenClaims>(&generic_token, 1_899_999_999)
                .expect("before exp valid"),
            generic_claims
        );
        assert_eq!(
            generic_codec.decode::<FrameworkHalfOpenClaims>(&generic_token, 1_900_000_000),
            Err(SignedTokenError::Expired)
        );

        // Wrong secret, tampered MAC, non-canonical base64url trailing bits, and wrong prefix fail closed.
        let wrong_secret =
            SignedTokenCodec::new("SPT1", b"different-synthetic-key-99999999").expect("codec");
        assert_eq!(
            wrong_secret.decode::<SportPrincipalClaims>(SPT1_GOLDEN_TOKEN, 1_800_000_000),
            Err(SignedTokenError::InvalidSignature)
        );

        let mut tampered_mac = SPT1_GOLDEN_TOKEN.to_owned();
        let dot = tampered_mac.rfind('.').expect("dot") + 1;
        let replacement = if tampered_mac.as_bytes()[dot] == b'U' {
            "V"
        } else {
            "U"
        };
        tampered_mac.replace_range(dot..=dot, replacement);
        assert_eq!(
            codec.decode::<SportPrincipalClaims>(&tampered_mac, 1_800_000_000),
            Err(SignedTokenError::InvalidSignature)
        );

        let mut non_canonical = SPT1_GOLDEN_TOKEN.to_owned();
        non_canonical.pop();
        non_canonical.push('F');
        assert_eq!(
            codec.decode::<SportPrincipalClaims>(&non_canonical, 1_800_000_000),
            Err(SignedTokenError::InvalidMacEncoding)
        );

        let wrong_prefix = SPT1_GOLDEN_TOKEN.replacen("SPT1.", "SPT2.", 1);
        assert_eq!(
            codec.decode::<SportPrincipalClaims>(&wrong_prefix, 1_800_000_000),
            Err(SignedTokenError::PrefixMismatch)
        );
    }

    #[test]
    fn sport_opaque_session_access_and_rfc9700_refresh_replay_revocation() {
        let hash_v1 = hash_opaque_token(REFRESH_V1_PLAIN);
        let hash_v2 = hash_opaque_token(REFRESH_V2_PLAIN);
        assert_eq!(hash_v1, REFRESH_V1_SHA256_GOLDEN);
        assert_eq!(hash_v2, REFRESH_V2_SHA256_GOLDEN);

        let ms = EpochMs::from_millis;
        let base_access = AccessSessionRecord::try_new(
            "sess-sport-01",
            "u-org-001",
            ms(1_760_000_000_000),
            ms(1_760_007_200_000),
        )
        .expect("valid access")
        .with_min_issued_at(Some(ms(1_759_999_000_000)))
        .with_absolute_expires_at(Some(ms(1_762_592_000_000)))
        .expect("valid abs");
        let active = evaluate_access_session(Some(&base_access), ms(1_760_007_199_999))
            .expect("active session");
        assert_eq!(active.session_id(), "sess-sport-01");
        assert_eq!(active.subject_id(), "u-org-001");
        assert_eq!(active.effective_expires_at(), ms(1_760_007_200_000));
        assert_eq!(
            evaluate_access_session(Some(&base_access), ms(1_760_007_200_000)),
            Err(SessionRejectReason::Expired)
        );
        assert_eq!(
            evaluate_access_session(
                Some(
                    &base_access
                        .clone()
                        .with_min_issued_at(Some(ms(1_760_000_000_001)))
                ),
                ms(1_760_000_001_000),
            ),
            Err(SessionRejectReason::Revoked)
        );
        assert_eq!(
            evaluate_access_session(
                Some(&base_access.with_subject_active(false)),
                ms(1_760_000_001_000),
            ),
            Err(SessionRejectReason::SubjectDisabled)
        );
        assert_eq!(
            evaluate_access_session(None, ms(1_760_000_001_000)),
            Err(SessionRejectReason::Unrecognized)
        );

        let access_ttl_ms = 2 * 60 * 60 * 1_000;
        let refresh_ttl_ms = 30 * 24 * 60 * 60 * 1_000;
        let policy = RefreshRotationPolicy::new(access_ttl_ms, refresh_ttl_ms).expect("policy");
        let now_ms = 1_760_001_000_000;

        let session = RefreshSessionRecord::try_new(
            "sess-sport-01",
            "u-org-001",
            hash_v1.clone(),
            ms(1_760_000_000_000),
            ms(1_760_000_000_000 + refresh_ttl_ms),
        )
        .expect("valid refresh");

        assert_eq!(
            decide_refresh_rotation(Some(&session), &hash_v1, ms(now_ms), &policy),
            RefreshDecision::Rotated {
                session_id: "sess-sport-01".to_owned(),
                subject_id: "u-org-001".to_owned(),
                next_access_expires_at: ms(now_ms + access_ttl_ms),
                next_refresh_expires_at: ms(now_ms + refresh_ttl_ms),
            }
        );

        let rotated = RefreshSessionRecord::try_new(
            "sess-sport-01",
            "u-org-001",
            hash_v2.clone(),
            ms(1_760_000_000_000),
            ms(now_ms + refresh_ttl_ms),
        )
        .expect("rotated refresh")
        .with_previous_refresh_hash(Some(hash_v1.clone()));

        let replay_ts = now_ms + 5_000;
        assert_eq!(
            decide_refresh_rotation(Some(&rotated), &hash_v1, ms(replay_ts), &policy),
            RefreshDecision::RevokeFamilyAndReject {
                session_id: "sess-sport-01".to_owned(),
                subject_id: "u-org-001".to_owned(),
                revoked_at: ms(replay_ts),
                reason: SessionRejectReason::ReplayDetected,
            }
        );

        let revoked = rotated.with_revoked(true);
        assert_eq!(
            decide_refresh_rotation(Some(&revoked), &hash_v2, ms(now_ms + 6_000), &policy),
            RefreshDecision::RejectUnauthorized {
                reason: SessionRejectReason::Revoked,
            }
        );
        assert_eq!(
            decide_refresh_rotation(None, &hash_v2, ms(now_ms + 6_000), &policy),
            RefreshDecision::RejectUnauthorized {
                reason: SessionRejectReason::Unrecognized,
            }
        );
    }
}

/// HTTP end-to-end `sport` contracts driven via `TestContext` / `TestClient`.
#[cfg(feature = "testing")]
mod http_contracts {
    use std::sync::{Arc, Mutex};

    use axum::Json;
    use axum::http::StatusCode;
    use axum::response::Response;
    use axum::routing::{get, post};
    use serde_json::{Value, json};
    use svrkit::axum::headers::HEADER_IDEMPOTENCY_KEY;
    use svrkit::axum::observation::{ObservationHook, ObservedContext, ResponseMetaSlot};
    use svrkit::axum::request::OptionalIdempotencyKey;
    use svrkit::axum::response::{ApiError, ProblemObservation};
    use svrkit::core::{
        ApplicationError, DataIntegrityError, DiagnosticRedactor, IdempotencyPolicy,
    };
    use svrkit::http::ProblemPolicy;
    use svrkit::testing::TestContext;

    use super::sport_problem_policy;

    #[derive(Debug, thiserror::Error)]
    #[error("sqlite backend failure token=SUPER-SECRET-TOKEN")]
    struct SyntheticSqliteFault;

    #[derive(Debug, thiserror::Error)]
    #[error("raw decode failure token=SUPER-SECRET-CORRUPT")]
    struct UnmatchedSecretFault;

    fn redact_synthetic_sqlite(err: &(dyn std::error::Error + 'static)) -> Option<String> {
        let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
        while let Some(e) = cur {
            if e.is::<SyntheticSqliteFault>() {
                return Some("REDACTED_SYNTHETIC_SQLITE".to_owned());
            }
            cur = e.source();
        }
        None
    }

    struct ProblemCaptureHook(Mutex<Vec<ProblemObservation>>);

    impl ObservationHook for ProblemCaptureHook {
        fn on_response(
            &self,
            _ctx: &ObservedContext,
            response: &mut Response,
            _meta: &mut ResponseMetaSlot,
        ) {
            if let Some(obs) = response.extensions().get::<ProblemObservation>() {
                self.0.lock().expect("lock").push(obs.clone());
            }
        }
    }

    #[tokio::test]
    async fn sport_http_problem_envelope_corrupt_fact_and_safe_diagnostic_observation() {
        let capture = Arc::new(ProblemCaptureHook(Mutex::new(Vec::new())));
        let ctx = TestContext::new(1_760_000_000_000);
        let obs_cfg = ctx
            .observation_config()
            .with_hook(Arc::clone(&capture) as Arc<dyn ObservationHook>);

        let host = ctx.build_stateless_app(|_, app| {
            app.with_observation(obs_cfg)
                .with_problem_policy(sport_problem_policy())
                .with_diagnostic_redactor(DiagnosticRedactor::new(redact_synthetic_sqlite))
                .route(
                    "/detail-422",
                    get(|| async {
                        Err::<(), ApiError>(ApiError::new(
                            ApplicationError::validation("BAD_INPUT", "Invalid booking")
                                .with_detail("seats must be between 1 and 4"),
                        ))
                    }),
                )
                .route(
                    "/title-404",
                    get(|| async {
                        Err::<(), ApiError>(ApiError::new(ApplicationError::not_found(
                            "CLUB_NOT_FOUND",
                            "Club does not exist",
                        )))
                    }),
                )
                .route(
                    "/corrupt",
                    get(|| async {
                        Err::<(), ApiError>(ApiError::new(ApplicationError::corrupt_fact(
                            DataIntegrityError::with_source(
                                "games",
                                "sport",
                                "bad enum 'Polo-SECRET'",
                                UnmatchedSecretFault,
                            ),
                        )))
                    }),
                )
                .route(
                    "/internal-redacted",
                    get(|| async {
                        Err::<(), ApiError>(ApiError::new(
                            ApplicationError::internal("DB_FAIL", "raw sql error")
                                .with_detail("SELECT * FROM users")
                                .with_source(SyntheticSqliteFault),
                        ))
                    }),
                )
                .route(
                    "/internal-unmatched",
                    get(|| async {
                        Err::<(), ApiError>(ApiError::new(
                            ApplicationError::internal("UNKNOWN_BOOM", "raw crash")
                                .with_detail("SECRET-DETAIL-XYZ"),
                        ))
                    }),
                )
        });

        let r422 = host.get("/detail-422").request_id("req-ext-1").send().await;
        r422.assert_status(StatusCode::UNPROCESSABLE_ENTITY);
        let j422: Value = r422.json().expect("json");
        assert_eq!(j422["type"], "urn:sport:problem:bad_input");
        assert_eq!(j422["code"], "BAD_INPUT");
        assert_eq!(j422["error"]["code"], "bad_input");
        assert_eq!(j422["error"]["message"], "seats must be between 1 and 4");
        assert!(j422.get("requestId").is_none());

        let r404 = host.get("/title-404").send().await;
        r404.assert_status(StatusCode::NOT_FOUND);
        let j404: Value = r404.json().expect("json");
        assert_eq!(j404["error"]["code"], "club_not_found");
        assert_eq!(j404["error"]["message"], "Club does not exist");

        let r_corrupt = host.get("/corrupt").send().await;
        r_corrupt.assert_status(StatusCode::INTERNAL_SERVER_ERROR);
        let corrupt_text = r_corrupt.text().expect("text");
        let j_corrupt: Value = serde_json::from_str(corrupt_text).expect("json");
        assert_eq!(j_corrupt["code"], "corrupt_fact");
        assert_eq!(j_corrupt["error"]["message"], "Data integrity error");
        assert!(!corrupt_text.contains("Polo"));
        assert!(!corrupt_text.contains("SUPER-SECRET-CORRUPT"));

        // Internal 500 via sport alias profile outputs lowercase top-level `code: "internal_error"`.
        let r_int = host.get("/internal-redacted").send().await;
        let int_doc = r_int.assert_problem(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
        assert_eq!(int_doc.title, "Internal server error");
        assert_eq!(int_doc.problem_type, "urn:sport:problem:internal_error");
        assert_eq!(
            int_doc.error.as_ref().map(|m| m.code.as_str()),
            Some("internal_error")
        );
        let int_text = r_int.text().expect("text");
        assert!(!int_text.contains("SELECT"));
        assert!(!int_text.contains("SUPER-SECRET-TOKEN"));

        let r_unmatched = host.get("/internal-unmatched").send().await;
        r_unmatched.assert_problem(StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
        assert!(
            !r_unmatched
                .text()
                .expect("text")
                .contains("SECRET-DETAIL-XYZ")
        );

        let observations = capture.0.lock().expect("lock").clone();
        assert_eq!(observations.len(), 5);
        assert_eq!(
            observations[2].safe_diagnostic.as_deref(),
            Some("corrupt_fact(games.sport)")
        );
        assert!(observations[2].is_corrupt_fact);
        assert_eq!(
            observations[3].safe_diagnostic.as_deref(),
            Some("REDACTED_SYNTHETIC_SQLITE")
        );
        assert_eq!(
            observations[4].safe_diagnostic.as_deref(),
            Some("redacted_application_error(kind=Internal)")
        );
    }

    #[tokio::test]
    async fn sport_http_optional_128_printable_header_ows_trim_blank_and_duplicate_alias() {
        let build_host = |policy: ProblemPolicy| {
            let ctx = TestContext::new(1_760_000_000_000);
            ctx.build_stateless_app(|_, app| {
                app.with_problem_policy(policy)
                    .with_idempotency_policy(IdempotencyPolicy::OPTIONAL_128_PRINTABLE)
                    .route(
                        "/bookings",
                        post(
                            |OptionalIdempotencyKey(key): OptionalIdempotencyKey| async move {
                                Json(json!({ "key": key.map(|k| k.into_inner()) }))
                            },
                        ),
                    )
            })
        };

        let sport_host = build_host(sport_problem_policy());
        let default_host = build_host(ProblemPolicy::new("urn:sport:problem:"));

        // Missing header accepted for optional policy.
        let missing = sport_host.post("/bookings").send().await;
        missing.assert_status(StatusCode::OK);
        assert_eq!(
            missing.json::<Value>().expect("json"),
            json!({ "key": null })
        );

        // OWS (SP/HTAB) around valid key is trimmed at HTTP entry, including exact 128-byte boundary.
        let ows = sport_host
            .post("/bookings")
            .idempotency_key(" \t sport key:v1!@# \t ")
            .send()
            .await;
        ows.assert_status(StatusCode::OK);
        assert_eq!(
            ows.json::<Value>().expect("json"),
            json!({ "key": "sport key:v1!@#" })
        );

        let exact_128 = "a".repeat(128);
        let ok_128 = sport_host
            .post("/bookings")
            .idempotency_key(&format!("  {exact_128}\t"))
            .send()
            .await;
        ok_128.assert_status(StatusCode::OK);
        assert_eq!(
            ok_128.json::<Value>().expect("json"),
            json!({ "key": exact_128 })
        );

        // Empty, whitespace-only (even OWS), and 129-byte keys are rejected fail-closed.
        for bad in ["", "   ", " \t ", &"b".repeat(129)] {
            let doc = sport_host
                .post("/bookings")
                .idempotency_key(bad)
                .send()
                .await
                .assert_problem(StatusCode::BAD_REQUEST, "INVALID_IDEMPOTENCY_KEY");
            assert_eq!(
                doc.problem_type,
                "urn:sport:problem:invalid_idempotency_key"
            );
            assert_eq!(
                doc.error.as_ref().map(|m| m.code.as_str()),
                Some("invalid_idempotency_key")
            );
        }

        // Duplicate `Idempotency-Key`: framework default emits `DUPLICATE_IDEMPOTENCY_KEY`,
        // while `sport` alias profile maps to `DUPLICATE_HEADER` + legacy lowercase mirror.
        default_host
            .post("/bookings")
            .append_header(HEADER_IDEMPOTENCY_KEY, "dup-1")
            .append_header(HEADER_IDEMPOTENCY_KEY, "dup-2")
            .send()
            .await
            .assert_problem(StatusCode::BAD_REQUEST, "DUPLICATE_IDEMPOTENCY_KEY");

        let dup_doc = sport_host
            .post("/bookings")
            .append_header(HEADER_IDEMPOTENCY_KEY, "dup-1")
            .append_header(HEADER_IDEMPOTENCY_KEY, "dup-2")
            .send()
            .await
            .assert_problem(StatusCode::BAD_REQUEST, "DUPLICATE_HEADER");
        assert_eq!(dup_doc.problem_type, "urn:sport:problem:duplicate_header");
        assert_eq!(dup_doc.title, "duplicate HTTP header not allowed");
        assert_eq!(
            dup_doc.error.as_ref().map(|m| m.code.as_str()),
            Some("duplicate_header")
        );
    }
}

/// Real file-backed SQLite WAL scoped idempotency replay contracts (`201` + mismatch/corrupt).
#[cfg(feature = "sqlite")]
mod sqlite_contracts {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use serde::{Deserialize, Serialize};
    use svrkit::core::{
        ApplicationError, EpochMs, ErrorKind, IdempotencyKey, IdempotencyReceipt, IdempotencyScope,
        IdempotentExecution, compute_payload_sha256_bytes,
    };
    use svrkit::db::{Db, DbIdempotencyStore, DbQuery, Migration, SqlitePoolConfig};
    use tempfile::TempDir;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct BookingReceipt {
        booking_id: String,
        seats: u8,
    }

    #[tokio::test]
    async fn sport_sqlite_wal_real_file_scoped_replay_preserves_201_and_422_409_conflicts() {
        let dir = TempDir::new().expect("tempdir");
        let db_path = dir.path().join("sport.db");
        let db = Db::open_sqlite_file(&db_path, SqlitePoolConfig::default())
            .await
            .expect("open wal file");

        let mode: String = {
            let mut tx = db.begin_read().await.expect("begin read");
            tx.fetch_one(DbQuery::new("PRAGMA journal_mode"))
                .await
                .expect("query journal_mode")
                .try_get_at(0)
                .expect("journal_mode string")
        };
        assert_eq!(mode.to_ascii_lowercase(), "wal");

        let store = DbIdempotencyStore::new();
        db.migrate(&[
            store.migration(1),
            Migration::new(
                2,
                "bookings",
                "CREATE TABLE bookings (id TEXT PRIMARY KEY, scope_key TEXT NOT NULL, seats BIGINT NOT NULL);",
            ),
        ])
        .await
        .expect("migrate sqlite wal db");

        // Read pool enforces PRAGMA query_only = ON.
        {
            let mut rtx = db.begin_read().await.expect("begin read");
            assert!(
                rtx.execute(DbQuery::new(
                    "INSERT INTO bookings (id, scope_key, seats) VALUES ('ro-fail', 'u1', 1)",
                ))
                .await
                .is_err()
            );
        }

        let key = IdempotencyKey::parse_printable_128("booking-key-001").expect("valid key");
        let digest_a = compute_payload_sha256_bytes(&("game-001", 2_u8)).expect("digest a");
        let digest_b = compute_payload_sha256_bytes(&("game-001", 4_u8)).expect("digest b");
        let scope_u1 = IdempotencyScope::new("USER", "u-001").expect("scope u1");
        let scope_u2 = IdempotencyScope::new("USER", "u-002").expect("scope u2");
        let endpoint = "POST /api/v1/bookings";
        let calls = AtomicUsize::new(0);

        let first = {
            let mut tx = db.begin().await.expect("begin tx");
            let out = store
                .execute(
                    &mut tx,
                    &scope_u1,
                    endpoint,
                    &key,
                    &digest_a,
                    EpochMs::from_millis(1_760_000_000_000),
                    |tx| {
                        let calls = &calls;
                        Box::pin(async move {
                            let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
                            let booking_id = format!("bk-{n:03}");
                            tx.execute(
                                DbQuery::new(
                                    "INSERT INTO bookings (id, scope_key, seats) VALUES ($1, $2, $3)",
                                )
                                .bind(booking_id.as_str())
                                .bind("user:u-001")
                                .bind(2_i64),
                            )
                            .await?;
                            Ok::<_, ApplicationError>(IdempotencyReceipt::with_code(
                                201,
                                BookingReceipt {
                                    booking_id,
                                    seats: 2,
                                },
                            ))
                        })
                    },
                )
                .await
                .expect("fresh create");
            tx.commit().await.expect("commit");
            out
        };
        let IdempotentExecution::Executed(first_receipt) = first else {
            panic!("expected Executed receipt");
        };
        assert_eq!(first_receipt.code, 201);
        assert_eq!(first_receipt.payload.booking_id, "bk-001");

        let replayed = {
            let mut tx = db.begin().await.expect("begin tx");
            let out = store
                .execute(
                    &mut tx,
                    &scope_u1,
                    endpoint,
                    &key,
                    &digest_a,
                    EpochMs::from_millis(1_760_000_005_000),
                    |_tx| {
                        let calls = &calls;
                        Box::pin(async move {
                            calls.fetch_add(1, Ordering::SeqCst);
                            Ok::<_, ApplicationError>(IdempotencyReceipt::with_code(
                                201,
                                BookingReceipt {
                                    booking_id: "should-never-run".to_owned(),
                                    seats: 9,
                                },
                            ))
                        })
                    },
                )
                .await
                .expect("replay");
            tx.commit().await.expect("commit");
            out
        };
        let IdempotentExecution::Replayed(replayed_receipt) = replayed else {
            panic!("expected Replayed receipt");
        };
        assert_eq!(replayed_receipt.code, 201);
        assert_eq!(replayed_receipt.payload, first_receipt.payload);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let other_scope = {
            let mut tx = db.begin().await.expect("begin tx");
            let out = store
                .execute(
                    &mut tx,
                    &scope_u2,
                    endpoint,
                    &key,
                    &digest_b,
                    EpochMs::from_millis(1_760_000_006_000),
                    |tx| {
                        let calls = &calls;
                        Box::pin(async move {
                            let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
                            let booking_id = format!("bk-{n:03}");
                            tx.execute(
                                DbQuery::new(
                                    "INSERT INTO bookings (id, scope_key, seats) VALUES ($1, $2, $3)",
                                )
                                .bind(booking_id.as_str())
                                .bind("user:u-002")
                                .bind(4_i64),
                            )
                            .await?;
                            Ok::<_, ApplicationError>(IdempotencyReceipt::with_code(
                                201,
                                BookingReceipt {
                                    booking_id,
                                    seats: 4,
                                },
                            ))
                        })
                    },
                )
                .await
                .expect("other scope fresh");
            tx.commit().await.expect("commit");
            out
        };
        let IdempotentExecution::Executed(other_receipt) = other_scope else {
            panic!("expected Executed receipt for other scope");
        };
        assert_eq!(other_receipt.code, 201);
        assert_eq!(other_receipt.payload.booking_id, "bk-002");

        let digest_mismatch = {
            let mut tx = db.begin().await.expect("begin tx");
            store
                .execute::<BookingReceipt, ApplicationError, _>(
                    &mut tx,
                    &scope_u1,
                    endpoint,
                    &key,
                    &digest_b,
                    EpochMs::from_millis(1_760_000_007_000),
                    |_tx| Box::pin(async move { unreachable!("must not run on mismatch") }),
                )
                .await
                .expect("digest mismatch returns protocol-agnostic Mismatch")
        };
        assert_eq!(digest_mismatch, IdempotentExecution::Mismatch);

        #[cfg(feature = "http")]
        {
            use svrkit::http::{IdempotencyMismatchPolicy, status_code};

            let err_422 = IdempotencyMismatchPolicy::Rejected422.to_application_error();
            assert_eq!(status_code(&err_422), 422);
            assert_eq!(err_422.code(), "IDEMPOTENCY_KEY_REUSED");

            let err_409 = IdempotencyMismatchPolicy::Conflict409.to_application_error();
            assert_eq!(status_code(&err_409), 409);
            assert_eq!(err_409.code(), "IDEMPOTENCY_KEY_REUSED");
        }

        {
            let mut tx = db.begin().await.expect("begin corrupt tx");
            tx.execute(DbQuery::new(
                "UPDATE idempotency_receipts SET receipt_json = '{not-json' WHERE scope_key = 'u-001'",
            ))
            .await
            .expect("corrupt json");
            tx.execute(DbQuery::new(
                "UPDATE idempotency_receipts SET receipt_code = 99 WHERE scope_key = 'u-002'",
            ))
            .await
            .expect("corrupt code");
            tx.commit().await.expect("commit corrupt");
        }

        let corrupt: ApplicationError = {
            let mut tx = db.begin().await.expect("begin tx");
            store
                .execute::<BookingReceipt, ApplicationError, _>(
                    &mut tx,
                    &scope_u1,
                    endpoint,
                    &key,
                    &digest_a,
                    EpochMs::from_millis(1_760_000_009_000),
                    |_tx| Box::pin(async move { unreachable!("must not run on corrupt row") }),
                )
                .await
                .expect_err("corrupt json expected")
        };
        assert!(corrupt.is_corrupt_fact());
        assert_eq!(corrupt.kind(), ErrorKind::Internal);

        let corrupt_code: ApplicationError = {
            let mut tx = db.begin().await.expect("begin tx");
            store
                .execute::<BookingReceipt, ApplicationError, _>(
                    &mut tx,
                    &scope_u2,
                    endpoint,
                    &key,
                    &digest_b,
                    EpochMs::from_millis(1_760_000_010_000),
                    |_tx| {
                        Box::pin(
                            async move { unreachable!("must not run on corrupt receipt code") },
                        )
                    },
                )
                .await
                .expect_err("corrupt receipt code expected")
        };
        assert!(corrupt_code.is_corrupt_fact());
        assert_eq!(corrupt_code.kind(), ErrorKind::Internal);

        #[cfg(feature = "http")]
        {
            assert_eq!(svrkit::http::status_code(&corrupt), 500);
            assert_eq!(svrkit::http::status_code(&corrupt_code), 500);
        }
        db.close().await;
    }
}

/// Full HTTP + real SQLite WAL end-to-end `sport` compatibility contract.
#[cfg(all(feature = "testing", feature = "sqlite"))]
mod http_sqlite_e2e {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::Json;
    use axum::extract::State;
    use axum::http::{HeaderName, HeaderValue, StatusCode};
    use axum::response::{IntoResponse as _, Response};
    use axum::routing::post;
    use serde::{Deserialize, Serialize};
    use svrkit::axum::request::OptionalIdempotencyKey;
    use svrkit::axum::response::{ApiError, IntoApiResult as _};
    use svrkit::core::{
        ApplicationError, EpochMs, IdempotencyPolicy, IdempotencyReceipt, IdempotencyScope,
        IdempotentExecution, compute_payload_sha256_bytes,
    };
    use svrkit::db::{Db, DbIdempotencyStore, DbQuery, Migration, SqlitePoolConfig};
    use svrkit::http::IdempotencyMismatchPolicy;
    use svrkit::testing::TestContext;
    use tempfile::TempDir;

    use super::sport_problem_policy;

    #[derive(Clone)]
    struct SportState {
        db: Db,
        seq: Arc<AtomicUsize>,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    struct CreateBookingReq {
        game_id: String,
        seats: u8,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct CreateBookingResp {
        booking_id: String,
        game_id: String,
        seats: u8,
    }

    async fn handle_booking(
        state: SportState,
        key: OptionalIdempotencyKey,
        req: CreateBookingReq,
        endpoint: &'static str,
        mismatch_policy: IdempotencyMismatchPolicy,
    ) -> Result<Response, ApiError> {
        let digest =
            compute_payload_sha256_bytes(&req).map_err(ApplicationError::internal_with_source)?;
        let scope = IdempotencyScope::new("USER", "u-org-001")
            .map_err(ApplicationError::internal_with_source)?;
        let seq = Arc::clone(&state.seq);

        let mut tx = state.db.begin().await.into_api()?;
        let outcome = DbIdempotencyStore::new()
            .execute_optional(
                &mut tx,
                &scope,
                endpoint,
                key.0.as_ref(),
                &digest,
                EpochMs::from_millis(1_760_000_000_000),
                |tx| {
                    Box::pin(async move {
                        let n = seq.fetch_add(1, Ordering::SeqCst) + 1;
                        let booking_id = format!("bk-{n:03}");
                        tx.execute(
                            DbQuery::new(
                                "INSERT INTO bookings (id, game_id, seats) VALUES ($1, $2, $3)",
                            )
                            .bind(booking_id.as_str())
                            .bind(req.game_id.as_str())
                            .bind(i64::from(req.seats)),
                        )
                        .await?;
                        Ok::<_, ApplicationError>(IdempotencyReceipt::with_code(
                            201,
                            CreateBookingResp {
                                booking_id,
                                game_id: req.game_id,
                                seats: req.seats,
                            },
                        ))
                    })
                },
            )
            .await
            .into_api()?;
        tx.commit().await.into_api()?;

        let (receipt, replayed) = match outcome {
            IdempotentExecution::Executed(receipt) => (receipt, false),
            IdempotentExecution::Replayed(receipt) => (receipt, true),
            IdempotentExecution::Mismatch => {
                return Err(ApiError::new(mismatch_policy.to_application_error()));
            }
        };

        let status = StatusCode::from_u16(receipt.code).unwrap_or(StatusCode::CREATED);
        let mut resp = (status, Json(receipt.payload)).into_response();
        resp.headers_mut().insert(
            HeaderName::from_static("idempotency-replayed"),
            HeaderValue::from_static(if replayed { "true" } else { "false" }),
        );
        Ok(resp)
    }

    #[tokio::test]
    async fn sport_http_end_to_end_sqlite_wal_201_replay_and_422_409_conflicts() {
        let dir = TempDir::new().expect("tempdir");
        let db_path = dir.path().join("sport-e2e.db");
        let db = Db::open_sqlite_file(&db_path, SqlitePoolConfig::default())
            .await
            .expect("wal");
        db.migrate(&[
            DbIdempotencyStore::new().migration(1),
            Migration::new(
                2,
                "bookings",
                "CREATE TABLE bookings (id TEXT PRIMARY KEY, game_id TEXT NOT NULL, seats BIGINT NOT NULL);",
            ),
        ])
        .await
        .expect("migrate");

        let state_db = db.clone();
        let ctx = TestContext::new(1_760_000_000_000);
        let host = ctx.build_app(|_, app| {
            let state = SportState {
                db: state_db,
                seq: Arc::new(AtomicUsize::new(0)),
            };
            let app = app
                .with_problem_policy(sport_problem_policy())
                .with_idempotency_policy(IdempotencyPolicy::OPTIONAL_128_PRINTABLE)
                .route(
                    "/api/v1/bookings",
                    post(
                        |State(s): State<SportState>,
                         key: OptionalIdempotencyKey,
                         Json(body): Json<CreateBookingReq>| async move {
                            handle_booking(
                                s,
                                key,
                                body,
                                "POST /api/v1/bookings",
                                IdempotencyMismatchPolicy::Rejected422,
                            )
                            .await
                        },
                    ),
                )
                .route(
                    "/api/v1/legacy-bookings",
                    post(
                        |State(s): State<SportState>,
                         key: OptionalIdempotencyKey,
                         Json(body): Json<CreateBookingReq>| async move {
                            handle_booking(
                                s,
                                key,
                                body,
                                "POST /api/v1/bookings",
                                IdempotencyMismatchPolicy::Conflict409,
                            )
                            .await
                        },
                    ),
                );
            (state, app)
        });

        let payload = CreateBookingReq {
            game_id: "game-001".to_owned(),
            seats: 2,
        };

        let r1 = host
            .post("/api/v1/bookings")
            .idempotency_key("http-key-001")
            .json(&payload)
            .expect("json")
            .send()
            .await;
        r1.assert_status(StatusCode::CREATED);
        assert!(!r1.is_idempotency_replayed());
        let b1: CreateBookingResp = r1.json().expect("json");
        assert_eq!(b1.booking_id, "bk-001");

        let r2 = host
            .post("/api/v1/bookings")
            .idempotency_key("  http-key-001\t")
            .json(&payload)
            .expect("json")
            .send()
            .await;
        r2.assert_status(StatusCode::CREATED);
        assert!(r2.is_idempotency_replayed());
        assert_eq!(r2.json::<CreateBookingResp>().expect("json"), b1);

        let altered = CreateBookingReq {
            game_id: "game-001".to_owned(),
            seats: 3,
        };
        let doc_422 = host
            .post("/api/v1/bookings")
            .idempotency_key("http-key-001")
            .json(&altered)
            .expect("json")
            .send()
            .await
            .assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "IDEMPOTENCY_KEY_REUSED");
        assert_eq!(
            doc_422.problem_type,
            "urn:sport:problem:idempotency_key_reused"
        );
        assert_eq!(
            doc_422.error.as_ref().map(|m| m.code.as_str()),
            Some("idempotency_key_reused")
        );

        let doc_409 = host
            .post("/api/v1/legacy-bookings")
            .idempotency_key("http-key-001")
            .json(&altered)
            .expect("json")
            .send()
            .await
            .assert_problem(StatusCode::CONFLICT, "IDEMPOTENCY_KEY_REUSED");
        assert_eq!(
            doc_409.problem_type,
            "urn:sport:problem:idempotency_key_reused"
        );

        let r_unkeyed = host
            .post("/api/v1/bookings")
            .json(&payload)
            .expect("json")
            .send()
            .await;
        r_unkeyed.assert_status(StatusCode::CREATED);
        assert_eq!(
            r_unkeyed
                .json::<CreateBookingResp>()
                .expect("json")
                .booking_id,
            "bk-002"
        );

        let count: i64 = {
            let mut tx = db.begin_read().await.expect("begin read");
            tx.fetch_one(DbQuery::new("SELECT COUNT(*) FROM bookings"))
                .await
                .expect("count bookings")
                .try_get_at(0)
                .expect("count")
        };
        assert_eq!(count, 2);
        db.close().await;
    }
}
