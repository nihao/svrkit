#![forbid(unsafe_code)]
//! Zero-Tokio double-entry ledger primitives with optional SQLite/PostgreSQL persistence adapters:
//! - **Pure ledger core** ([`journal`], [`hold`]): account directions, same-currency
//!   `sum(debit) == sum(credit)` conservation, immutable reversals, `Hold -> Capture / Release`
//!   reservation invariants, and deterministic ascending `account_id` lock ordering.
//! - [`sql`] (`sqlite` or `postgres` feature): unified SQLite/PostgreSQL persistence adapter
//!   operating on caller `&mut DbTx<'_>` with ascending `FOR UPDATE` locking on PostgreSQL.

pub mod hold;
pub mod journal;
pub mod port;
#[cfg(any(feature = "sqlite", feature = "postgres"))]
pub mod sql;
#[cfg(feature = "testing")]
pub mod testing;

pub use hold::{
    CaptureHoldPlan, HoldStatus, LEDGER_HOLDS_TABLE, LedgerHold, PlaceHoldPlan, ReleaseHoldPlan,
    plan_capture_hold, plan_place_hold, plan_release_hold,
};
pub use journal::{
    AccountBalancePolicy, EntryDirection, JournalDraft, LEDGER_ACCOUNTS_TABLE,
    LEDGER_ENTRIES_TABLE, LEDGER_JOURNALS_TABLE, LedgerAccount, LedgerError, NewLedgerAccount,
    NormalBalance, PostJournalOutcome, PostedJournal, PostingLine, ValidatedJournal,
    build_reversal_draft, compute_journal_digest, validate_journal,
};
pub use port::{LedgerStore, LedgerStoreError};

#[cfg(any(feature = "sqlite", feature = "postgres"))]
pub use sql::{LEDGER_SCHEMA_DDL, SqlLedgerError, SqlLedgerPoolStore, SqlLedgerStore};
