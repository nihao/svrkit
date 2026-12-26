//! Zero-Tokio, zero-I/O pure double-entry ledger core and hold reservation state machine.

pub mod hold;
pub mod model;

/// Canonical SQL table name for ledger accounts.
pub const LEDGER_ACCOUNTS_TABLE: &str = "ledger_accounts";

/// Canonical SQL table name for immutable posted journals.
pub const LEDGER_JOURNALS_TABLE: &str = "ledger_journals";

/// Canonical SQL table name for double-entry journal lines.
pub const LEDGER_ENTRIES_TABLE: &str = "ledger_entries";

/// Canonical SQL table name for balance holds.
pub const LEDGER_HOLDS_TABLE: &str = "ledger_holds";

pub use hold::{
    CaptureHoldPlan, HoldStatus, LedgerHold, PlaceHoldPlan, ReleaseHoldPlan, plan_capture_hold,
    plan_place_hold, plan_release_hold,
};
pub use model::{
    AccountBalancePolicy, EntryDirection, JournalDraft, LedgerAccount, LedgerError,
    NewLedgerAccount, NormalBalance, PostJournalOutcome, PostedJournal, PostingLine,
    ValidatedJournal, build_reversal_draft, compute_journal_digest, validate_journal,
};
