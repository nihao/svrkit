#![forbid(unsafe_code)]
//! Zero-Tokio double-entry ledger primitives with optional SQLite/PostgreSQL persistence adapters:
//! - **Pure ledger core**: account directions, same-currency `sum(debit) == sum(credit)`
//!   conservation, immutable reversals, `Hold -> Capture / Release` reservation invariants, and
//!   deterministic ascending `account_id` lock ordering.
//! - [`sqlite`] (`sqlite` feature): in-transaction SQLite persistence adapter operating on caller
//!   `&rusqlite::Transaction<'_>`.
//! - [`postgres`] (`postgres` feature): schema-qualified PostgreSQL persistence adapter operating
//!   on caller `&mut sqlx::Transaction<'_, Postgres>` with ascending `FOR UPDATE` locking.

#[cfg(feature = "postgres")]
pub mod postgres;
mod pure;
#[cfg(feature = "sqlite")]
pub mod sqlite;

pub use pure::{
    AccountBalancePolicy, CaptureHoldPlan, EntryDirection, HoldStatus, JournalDraft,
    LEDGER_ACCOUNTS_TABLE, LEDGER_ENTRIES_TABLE, LEDGER_HOLDS_TABLE, LEDGER_JOURNALS_TABLE,
    LedgerAccount, LedgerError, LedgerHold, NewLedgerAccount, NormalBalance, PlaceHoldPlan,
    PostJournalOutcome, PostedJournal, PostingLine, ReleaseHoldPlan, ValidatedJournal,
    build_reversal_draft, compute_journal_digest, plan_capture_hold, plan_place_hold,
    plan_release_hold, validate_journal,
};

#[cfg(feature = "sqlite")]
#[expect(
    deprecated,
    reason = "re-export deprecated DDL/ensure helpers until 0.5"
)]
pub use sqlite::{
    LEDGER_SCHEMA_DDL, SqliteLedgerError, SqliteLedgerStore, ensure_ledger_tables,
    ledger_schema_migration,
};

#[cfg(feature = "postgres")]
pub use postgres::{PgLedgerError, PgLedgerStore};
