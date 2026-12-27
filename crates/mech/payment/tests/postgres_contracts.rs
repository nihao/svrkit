//! Real-PostgreSQL `CatalogOnly` (`SET search_path = pg_catalog`) contract tests for
//! `svrkit-payment`'s `PgPaymentTxExt` blanket extension.

#![cfg(feature = "postgres")]

use sqlx::Executor as _;
use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};
use svrkit_core::{Clock as _, EpochMs};
use svrkit_payment::{
    PaymentError, PaymentStatus, PgPaymentError, PgPaymentTxExt as _, ProviderChargePayload,
    ProviderChargeStatus, ProviderEventReceipt, ProviderRefundPayload, ProviderRefundStatus,
    ProviderWebhookPayload, RefundStatus, payment_migration,
};
use svrkit_pg::{PgPoolConfig, PgPoolHandle, PgSchema, apply_migrations};
use svrkit_runtime::EpochClock;

#[tokio::test]
#[ignore = "requires SVRKIT_TEST_PG_URL pointing to a disposable PostgreSQL database"]
async fn payment_pg_tx_ext_runs_composite_uniques_lock_order_and_single_tx_webhook_under_catalog_only()
-> Result<(), Box<dyn std::error::Error>> {
    let url = std::env::var("SVRKIT_TEST_PG_URL")?;
    let suffix = uuid::Uuid::now_v7().simple().to_string();
    let schema_name = format!("svrkit_pay_t_{}", suffix.get(..12).unwrap_or("test"));
    let schema = PgSchema::parse(&schema_name)?;
    let t0 = EpochMs::from_millis(1_760_000_000_000);
    let clock = EpochClock::fixed(t0);

    let pool = PgPoolHandle::connect(
        &url,
        PgPoolConfig::hardened(4, schema.clone()).with_clock(clock.clone()),
    )
    .await?;

    let create_schema = format!("CREATE SCHEMA {}", schema.quoted());
    pool.pool().execute(create_schema.as_str()).await?;

    let test_result: Result<(), Box<dyn std::error::Error>> = async {
        let migs = vec![payment_migration(&schema, 1)?];
        let report = apply_migrations(&pool, &schema, &migs).await?;
        assert_eq!(report.newly_applied, vec![1]);

        let mut tx = pool.begin().await?;
        let amt = NonNegativeMinorAmount::new(1_000)?;
        let p1 = tx
            .payment()
            .create_payment_intent("mtn-1", "prov_a", CurrencyCode::CNY, amt)
            .await?;
        // Idempotent replay of same merchant_trade_no succeeds.
        let p1_dup = tx
            .payment()
            .create_payment_intent("mtn-1", "prov_a", CurrencyCode::CNY, amt)
            .await?;
        assert_eq!(p1.intent_id(), p1_dup.intent_id());

        // Different provider CAN share the same provider_trade_no thanks to composite UNIQUE.
        let p2 = tx
            .payment()
            .create_payment_intent("mtn-2", "prov_b", CurrencyCode::CNY, amt)
            .await?;

        let sha1 = "a".repeat(64);
        let sha2 = "b".repeat(64);
        let charge1 = ProviderChargePayload::new(
            "mtn-1",
            Some("shared-prov-trade-1".to_owned()),
            CurrencyCode::CNY,
            amt,
            ProviderChargeStatus::Succeeded,
            clock.now_ms(),
        )?;
        let wh1 = tx
            .payment()
            .ingest_and_converge_webhook(
                "prov_a",
                "evt-1",
                &sha1,
                &ProviderWebhookPayload::Charge(charge1.clone()),
            )
            .await?;
        assert_eq!(wh1.receipt(), ProviderEventReceipt::FirstSeen);
        assert_eq!(
            wh1.payment_transition().map(|t| t.next().status()),
            Some(PaymentStatus::Succeeded)
        );

        // Duplicate webhook with SAME payload_sha256 -> Duplicate NoOp.
        let wh1_dup = tx
            .payment()
            .ingest_and_converge_webhook(
                "prov_a",
                "evt-1",
                &sha1,
                &ProviderWebhookPayload::Charge(charge1.clone()),
            )
            .await?;
        assert!(wh1_dup.is_duplicate());

        // Duplicate webhook with DIFFERENT payload_sha256 -> rejected!
        let wh1_tampered = tx
            .payment()
            .ingest_and_converge_webhook(
                "prov_a",
                "evt-1",
                &sha2,
                &ProviderWebhookPayload::Charge(charge1),
            )
            .await;
        assert!(matches!(
            wh1_tampered,
            Err(PgPaymentError::Payment(
                PaymentError::WebhookPayloadHashMismatch { .. }
            ))
        ));

        // Second provider settles with identical provider_trade_no string.
        let charge2 = ProviderChargePayload::new(
            "mtn-2",
            Some("shared-prov-trade-1".to_owned()),
            CurrencyCode::CNY,
            amt,
            ProviderChargeStatus::Succeeded,
            clock.now_ms(),
        )?;
        let wh2 = tx
            .payment()
            .ingest_and_converge_webhook(
                "prov_b",
                "evt-1",
                &sha1,
                &ProviderWebhookPayload::Charge(charge2),
            )
            .await?;
        assert_eq!(wh2.receipt(), ProviderEventReceipt::FirstSeen);
        assert_eq!(
            wh2.payment_transition().map(|t| t.next().intent_id()),
            Some(p2.intent_id())
        );

        // Reserve partial refund, record OutcomeUnknown preserving provider_refund_no, then settle.
        let (p1_after_res, rf1) = tx
            .payment()
            .reserve_refund(p1.intent_id(), "mrn-1", NonNegativeMinorAmount::new(600)?)
            .await?;
        assert_eq!(p1_after_res.pending_refund_minor(), 600);

        let unk = tx
            .payment()
            .record_refund_submission("mrn-1", Some("prf-1".to_owned()), None)
            .await?;
        assert_eq!(unk.next_refund().status(), RefundStatus::OutcomeUnknown);
        assert_eq!(unk.next_refund().provider_refund_no(), Some("prf-1"));

        let rf_payload = ProviderRefundPayload::new(
            rf1.merchant_refund_no(),
            "mtn-1",
            Some("prf-1".to_owned()),
            CurrencyCode::CNY,
            NonNegativeMinorAmount::new(600)?,
            ProviderRefundStatus::Succeeded,
            clock.now_ms(),
        )?;
        let wh_rf = tx
            .payment()
            .ingest_and_converge_webhook(
                "prov_a",
                "evt-rf-1",
                &sha2,
                &ProviderWebhookPayload::Refund(rf_payload),
            )
            .await?;
        assert_eq!(
            wh_rf.refund_transition().map(|t| t.next_refund().status()),
            Some(RefundStatus::Succeeded)
        );
        assert_eq!(
            wh_rf
                .refund_transition()
                .map(|t| t.next_payment().refunded_minor()),
            Some(600)
        );

        tx.commit().await?;
        Ok(())
    }
    .await;

    let drop_schema = format!("DROP SCHEMA IF EXISTS {} CASCADE", schema.quoted());
    let _ = pool.pool().execute(drop_schema.as_str()).await;
    pool.close().await;
    test_result
}
