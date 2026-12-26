#![forbid(unsafe_code)]
//! Zero-Tokio double-entry ledger primitives with optional SQLite/PostgreSQL persistence adapters:
//! - **Pure ledger core** ([`journal`], [`hold`]): account directions, same-currency
//!   `sum(debit) == sum(credit)` conservation, immutable reversals, `Hold -> Capture / Release`
//!   reservation invariants, and deterministic ascending `account_id` lock ordering.
//! - [`sqlite`] (`sqlite` feature): in-transaction SQLite persistence adapter operating on caller
//!   `&rusqlite::Transaction<'_>`.
//! - [`postgres`] (`postgres` feature): schema-qualified PostgreSQL persistence adapter operating
//!   on caller `&mut sqlx::Transaction<'_, Postgres>` with ascending `FOR UPDATE` locking.

pub mod hold;
pub mod journal;
pub mod port;
#[cfg(feature = "postgres")]
pub mod postgres;
#[cfg(feature = "sqlite")]
pub mod sqlite;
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

#[cfg(feature = "sqlite")]
pub use sqlite::{SqliteLedgerError, SqliteLedgerPoolStore, SqliteLedgerStore};

#[cfg(feature = "postgres")]
pub use postgres::{PgLedgerError, PgLedgerPoolStore, PgLedgerStore};
