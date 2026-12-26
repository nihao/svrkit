//! SQLite ledger adapter unit and contract tests.

use svrkit_core::EpochMs;
use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};
use svrkit_sqlite::SqlitePool;

use crate::LedgerError;
use crate::hold::HoldStatus;
use crate::journal::{
    AccountBalancePolicy, JournalDraft, NewLedgerAccount, NormalBalance, PostingLine,
};

use super::*;

#[test]
fn sqlite_ledger_roundtrips_post_idempotency_reversal_and_hold_lifecycle() {
    let pool = SqlitePool::open_in_memory().expect("open");
    pool.migrate(&[SqliteLedgerStore::new().migration(1)])
        .expect("migrate");

    let t0 = EpochMs::from_millis(1_700_000_000_000);
    let clearing = NewLedgerAccount::new(
        "clearing:cny",
        CurrencyCode::CNY,
        NormalBalance::Debit,
        AccountBalancePolicy::Unrestricted,
    )
    .expect("clearing");
    let wallet = NewLedgerAccount::new(
        "wallet:u1",
        CurrencyCode::CNY,
        NormalBalance::Credit,
        AccountBalancePolicy::NonNegativeAvailable,
    )
    .expect("wallet");
    let revenue = NewLedgerAccount::new(
        "rev:platform",
        CurrencyCode::CNY,
        NormalBalance::Credit,
        AccountBalancePolicy::Unrestricted,
    )
    .expect("rev");

    pool.write_tx::<_, SqliteLedgerError, _>(|tx| {
        SqliteLedgerStore::create_account(tx, &clearing, t0)?;
        SqliteLedgerStore::create_account(tx, &wallet, t0)?;
        SqliteLedgerStore::create_account(tx, &revenue, t0)?;

        // Top up wallet:u1 by 1000 minor units (debit clearing, credit wallet).
        let topup = JournalDraft::new(
            "j-topup-1",
            "jk-topup-1",
            CurrencyCode::CNY,
            vec![
                PostingLine::debit(
                    "clearing:cny",
                    NonNegativeMinorAmount::new(1000).expect("1000"),
                )?,
                PostingLine::credit(
                    "wallet:u1",
                    NonNegativeMinorAmount::new(1000).expect("1000"),
                )?,
            ],
            t0,
        );
        let first = SqliteLedgerStore::post_journal(tx, &topup)?;
        assert!(!first.is_replayed());
        let replay = SqliteLedgerStore::post_journal(tx, &topup)?;
        assert!(replay.is_replayed());

        // Conflicting payload on same journal_key fails closed.
        let conflict = JournalDraft::new(
            "j-topup-2",
            "jk-topup-1",
            CurrencyCode::CNY,
            vec![
                PostingLine::debit(
                    "clearing:cny",
                    NonNegativeMinorAmount::new(900).expect("900"),
                )?,
                PostingLine::credit("wallet:u1", NonNegativeMinorAmount::new(900).expect("900"))?,
            ],
            t0,
        );
        assert!(matches!(
            SqliteLedgerStore::post_journal(tx, &conflict),
            Err(SqliteLedgerError::Ledger(
                LedgerError::IdempotencyConflict { .. }
            ))
        ));

        // Hold 600, partially capture 400 -> wallet balance 600, held 0, revenue 400.
        let hold = SqliteLedgerStore::place_hold(
            tx,
            "wallet:u1",
            "h-1",
            "hk-1",
            NonNegativeMinorAmount::new(600).expect("600"),
            None,
            t0,
        )?;
        assert_eq!(hold.status(), HoldStatus::Active);

        let (captured, cap_journal) = SqliteLedgerStore::capture_hold(
            tx,
            "h-1",
            NonNegativeMinorAmount::new(400).expect("400"),
            "rev:platform",
            "j-cap-1",
            "jk-cap-1",
            EpochMs::from_millis(t0.as_millis() + 1_000),
        )?;
        assert_eq!(captured.status(), HoldStatus::Captured);
        assert_eq!(captured.captured_minor(), 400);
        assert_eq!(captured.released_minor(), 200);
        assert_eq!(cap_journal.journal_id(), "j-cap-1");

        // Reverse capture journal -> wallet restored to 1000, revenue back to 0.
        let rev_out = SqliteLedgerStore::reverse_journal(
            tx,
            "j-cap-1",
            "j-rev-1",
            "jk-rev-1",
            EpochMs::from_millis(t0.as_millis() + 2_000),
        )?;
        assert!(!rev_out.is_replayed());
        Ok(())
    })
    .expect("tx");

    let w = pool
        .read_tx::<_, SqliteLedgerError, _>(|tx| SqliteLedgerStore::load_account(tx, "wallet:u1"))
        .expect("read")
        .expect("exists");
    assert_eq!(w.balance_minor(), 1000);
    assert_eq!(w.held_minor(), 0);
    let r = pool
        .read_tx::<_, SqliteLedgerError, _>(|tx| {
            SqliteLedgerStore::load_account(tx, "rev:platform")
        })
        .expect("read")
        .expect("exists");
    assert_eq!(r.balance_minor(), 0);
}

#[cfg(feature = "testing")]
#[tokio::test]
async fn sqlite_ledger_pool_store_passes_shared_contract() {
    let pool = SqlitePool::open_in_memory().expect("pool");
    pool.migrate(&[SqliteLedgerStore::new().migration(1)])
        .expect("migrate");
    let store = SqliteLedgerPoolStore::new(pool);
    crate::testing::contract::run_ledger_contract(&store)
        .await
        .expect("sqlite ledger store must pass shared contract");
}
