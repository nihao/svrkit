//! Real-PostgreSQL `CatalogOnly` (`SET search_path = pg_catalog`) contract tests for
//! `svrkit-ledger`'s `PgLedgerTxExt` blanket extension.

#![cfg(feature = "postgres")]

use rust_decimal::Decimal;
use sqlx::Executor as _;
use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};
use svrkit_core::{Clock as _, EpochMs};
use svrkit_ledger::{
    AccountBalancePolicy, HoldError, HoldStatus, JournalDraft, JournalError, LedgerAmount,
    NormalBalance, PgLedgerError, PgLedgerTxExt as _, PostingLine, ledger_migration,
};
use svrkit_pg::{PgPoolConfig, PgPoolHandle, PgSchema, apply_migrations};
use svrkit_runtime::EpochClock;

#[tokio::test]
#[ignore = "requires SVRKIT_TEST_PG_URL pointing to a disposable PostgreSQL database"]
async fn ledger_pg_tx_ext_runs_double_entry_holds_expiry_and_idempotency_under_catalog_only()
-> Result<(), Box<dyn std::error::Error>> {
    let url = std::env::var("SVRKIT_TEST_PG_URL")?;
    let suffix = uuid::Uuid::now_v7().simple().to_string();
    let schema_name = format!("svrkit_ldg_t_{}", suffix.get(..12).unwrap_or("test"));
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
        let migs = vec![ledger_migration(&schema, 1)?];
        let report = apply_migrations(&pool, &schema, &migs).await?;
        assert_eq!(report.newly_applied, vec![1]);

        let mut tx = pool.begin().await?;
        let cash = tx
            .ledger()
            .open_account(
                CurrencyCode::USD,
                NormalBalance::Debit,
                AccountBalancePolicy::Unrestricted,
            )
            .await?;
        let wallet = tx
            .ledger()
            .open_account(
                CurrencyCode::USD,
                NormalBalance::Credit,
                AccountBalancePolicy::NonNegativeAvailable,
            )
            .await?;
        let revenue = tx
            .ledger()
            .open_account(
                CurrencyCode::USD,
                NormalBalance::Credit,
                AccountBalancePolicy::Unrestricted,
            )
            .await?;

        // Fund wallet with Decimal 100.00.
        let fund_id = uuid::Uuid::now_v7();
        let fund = JournalDraft::new(
            fund_id,
            "jk-fund-1",
            CurrencyCode::USD,
            vec![
                PostingLine::debit(cash.account_id(), Decimal::new(10_000, 2))?,
                PostingLine::credit(wallet.account_id(), Decimal::new(10_000, 2))?,
            ],
            clock.now_ms(),
        )?;
        let posted = tx.ledger().post_journal(&fund).await?;
        assert!(!posted.is_replayed());

        // Idempotent replay on same journal_key.
        let replayed = tx.ledger().post_journal(&fund).await?;
        assert!(replayed.is_replayed());
        assert_eq!(replayed.journal().journal_id(), fund_id);

        // Place hold with expiry and capture partial amount; replay capture idempotently.
        let exp_future = EpochMs::from_millis(t0.as_millis() + 60_000);
        let hold = tx
            .ledger()
            .place_hold(
                wallet.account_id(),
                "hk-1",
                Decimal::new(4_000, 2),
                Some(exp_future),
            )
            .await?;
        let (cap_hold, cap_journal) = tx
            .ledger()
            .capture_hold(
                hold.hold_id(),
                Decimal::new(2_500, 2),
                revenue.account_id(),
                "jk-cap-1",
            )
            .await?;
        assert_eq!(cap_hold.status(), HoldStatus::Captured);
        assert_eq!(
            cap_hold.released_amount(),
            LedgerAmount::from_decimal(Decimal::new(1_500, 2))
        );

        let (cap_replay, cap_j_replay) = tx
            .ledger()
            .capture_hold(
                hold.hold_id(),
                Decimal::new(2_500, 2),
                revenue.account_id(),
                "jk-cap-1",
            )
            .await?;
        assert_eq!(cap_replay.hold_id(), cap_hold.hold_id());
        assert_eq!(cap_j_replay.journal_id(), cap_journal.journal_id());

        // Reverse capture journal; forbid reversal-of-reversal.
        let rev = tx
            .ledger()
            .reverse_journal(cap_journal.journal_id(), "jk-rev-1")
            .await?;
        assert!(!rev.is_replayed());
        let rev2 = tx
            .ledger()
            .reverse_journal(rev.journal().journal_id(), "jk-rev-2")
            .await;
        assert!(matches!(
            rev2,
            Err(PgLedgerError::Journal(
                JournalError::CannotReverseReversal { .. }
            ))
        ));

        // Place expiring hold, advance clock, verify capture rejects Expired and expire_due_holds
        // restores available balance.
        let exp_hold = tx
            .ledger()
            .place_hold(
                wallet.account_id(),
                "hk-exp",
                NonNegativeMinorAmount::new(10)?,
                Some(EpochMs::from_millis(t0.as_millis() + 1_000)),
            )
            .await?;
        tx.commit().await?;

        clock.set(EpochMs::from_millis(t0.as_millis() + 5_000));
        let mut tx2 = pool.begin().await?;
        let expired_cap = tx2
            .ledger()
            .capture_hold(
                exp_hold.hold_id(),
                NonNegativeMinorAmount::new(5)?,
                revenue.account_id(),
                "jk-cap-expired",
            )
            .await;
        assert!(matches!(
            expired_cap,
            Err(PgLedgerError::Hold(HoldError::Expired { .. }))
        ));

        let expired = tx2.ledger().expire_due_holds(10).await?;
        assert_eq!(expired.len(), 1);
        assert_eq!(
            expired.first().map(svrkit_ledger::LedgerHold::status),
            Some(HoldStatus::Expired)
        );
        let reloaded_wallet = tx2
            .ledger()
            .load_account(wallet.account_id())
            .await?
            .ok_or("missing wallet")?;
        assert_eq!(reloaded_wallet.held(), LedgerAmount::ZERO);
        tx2.commit().await?;
        Ok(())
    }
    .await;

    let drop_schema = format!("DROP SCHEMA IF EXISTS {} CASCADE", schema.quoted());
    let _ = pool.pool().execute(drop_schema.as_str()).await;
    pool.close().await;
    test_result
}
