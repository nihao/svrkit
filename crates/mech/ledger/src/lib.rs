#![forbid(unsafe_code)]
//! Zero-Tokio double-entry ledger primitives with native PostgreSQL [`svrkit_pg::PgTxEnv`]
//! blanket extension:
//! - **Pure ledger core** ([`journal`], [`hold`]): exact [`LedgerAmount`] supporting both
//!   [`svrkit_core::money::MinorAmount`] and [`rust_decimal::Decimal`], same-currency
//!   `sum(debit) == sum(credit)` conservation, 1-account self-wash rejection, immutable
//!   single-level reversals (`JournalError::CannotReverseReversal`), `Hold -> Capture / Release /
//!   Expire` lifecycle transitions with strict `expires_at` enforcement, and deterministic
//!   ascending `account_id` lock ordering.
//! - [`pg`] (`postgres` feature): capability-inverted [`PgLedgerTxExt`] (`tx.ledger()`) using
//!   schema-qualified `"{schema}".ledger_*` tables, native `UUID`/`NUMERIC`/`TIMESTAMPTZ`,
//!   single-query ascending `FOR UPDATE` locking, `UNNEST` batch writes, and atomic
//!   `ON CONFLICT DO NOTHING` idempotency.

pub mod hold;
pub mod journal;
#[cfg(feature = "postgres")]
pub mod pg;

pub use hold::{
    CaptureHoldTransition, HoldError, HoldStatus, LEDGER_HOLDS_TABLE, LedgerHold,
    PlaceHoldTransition, ReleaseHoldTransition, plan_capture_hold, plan_expire_due_hold,
    plan_place_hold, plan_release_hold,
};
pub use journal::{
    AccountBalancePolicy, AccountBalanceTransition, EntryDirection, JournalDraft, JournalError,
    LEDGER_ACCOUNTS_TABLE, LEDGER_ENTRIES_TABLE, LEDGER_JOURNALS_TABLE, LedgerAccount,
    LedgerAmount, NewLedgerAccount, NormalBalance, PostJournalOutcome, PostedJournal, PostingLine,
    ValidatedJournal, build_reversal_draft, compute_journal_digest, validate_journal,
};

#[cfg(feature = "postgres")]
pub use pg::{PgLedgerError, PgLedgerRepo, PgLedgerTxExt, ledger_migration, ledger_schema_ddl};
