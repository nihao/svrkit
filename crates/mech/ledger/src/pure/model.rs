//! Pure double-entry ledger model, conservation checks, deterministic lock ordering, and
//! immutable reversal builders.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use svrkit_core::id::MAX_ID_LEN;
use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};
use svrkit_core::{DataIntegrityError, EpochMs, compute_payload_sha256, is_valid_token};

/// Accounting normal balance direction of a ledger account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NormalBalance {
    /// Positive balance increases on debit and decreases on credit (e.g. assets, expenses).
    Debit,
    /// Positive balance increases on credit and decreases on debit (e.g. liabilities, revenue).
    Credit,
}

impl NormalBalance {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Debit => "debit",
            Self::Credit => "credit",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "debit" => Some(Self::Debit),
            "credit" => Some(Self::Credit),
            _ => None,
        }
    }

    /// Returns the posting direction that decreases this account's balance.
    #[must_use]
    pub const fn decrease_direction(self) -> EntryDirection {
        match self {
            Self::Debit => EntryDirection::Credit,
            Self::Credit => EntryDirection::Debit,
        }
    }

    /// Returns the posting direction that increases this account's balance.
    #[must_use]
    pub const fn increase_direction(self) -> EntryDirection {
        match self {
            Self::Debit => EntryDirection::Debit,
            Self::Credit => EntryDirection::Credit,
        }
    }

    /// Computes the signed balance delta produced by posting `direction` of `amount`.
    pub const fn signed_delta(
        self,
        direction: EntryDirection,
        amount: NonNegativeMinorAmount,
    ) -> Result<i64, LedgerError> {
        let raw = amount.as_i64();
        let same_side = matches!(
            (self, direction),
            (Self::Debit, EntryDirection::Debit) | (Self::Credit, EntryDirection::Credit)
        );
        if same_side {
            Ok(raw)
        } else {
            match raw.checked_neg() {
                Some(neg) => Ok(neg),
                None => Err(LedgerError::ArithmeticOverflow),
            }
        }
    }
}

/// Debit or credit leg of a double-entry posting line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryDirection {
    Debit,
    Credit,
}

impl EntryDirection {
    #[must_use]
    pub const fn opposite(self) -> Self {
        match self {
            Self::Debit => Self::Credit,
            Self::Credit => Self::Debit,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Debit => "debit",
            Self::Credit => "credit",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "debit" => Some(Self::Debit),
            "credit" => Some(Self::Credit),
            _ => None,
        }
    }
}

/// Balance floor constraint enforced when debiting/crediting or placing holds on an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountBalancePolicy {
    /// Balance may become negative (for example clearing, receivables, or settlement pools).
    Unrestricted,
    /// Available balance (`balance_minor - held_minor`) must remain `>= 0`.
    NonNegativeAvailable,
}

impl AccountBalancePolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unrestricted => "unrestricted",
            Self::NonNegativeAvailable => "non_negative_available",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "unrestricted" => Some(Self::Unrestricted),
            "non_negative_available" => Some(Self::NonNegativeAvailable),
            _ => None,
        }
    }
}

/// Pure validation and invariant errors for ledger operations.
#[derive(Debug, thiserror::Error)]
pub enum LedgerError {
    #[error("invalid ledger identifier `{field}`")]
    InvalidIdentifier { field: &'static str },
    #[error("journal must contain at least 2 posting lines")]
    TooFewLines,
    #[error("posting line amount must be strictly positive")]
    ZeroAmount,
    #[error(
        "double-entry journal is unbalanced: debits ({debit_minor}) != credits ({credit_minor})"
    )]
    UnbalancedJournal {
        debit_minor: i128,
        credit_minor: i128,
    },
    #[error("ledger account `{account_id}` not found")]
    AccountNotFound { account_id: String },
    #[error("ledger account `{account_id}` already exists")]
    AccountAlreadyExists { account_id: String },
    #[error("currency mismatch on account `{account_id}`: expected `{expected}`, got `{actual}`")]
    CurrencyMismatch {
        account_id: String,
        expected: CurrencyCode,
        actual: CurrencyCode,
    },
    #[error("insufficient available funds on account `{account_id}`")]
    InsufficientAvailableFunds { account_id: String },
    #[error("idempotency conflict on key `{key}`: payload differs from original record")]
    IdempotencyConflict { key: String },
    #[error("journal `{journal_id}` not found")]
    JournalNotFound { journal_id: String },
    #[error("journal `{journal_id}` has already been reversed")]
    JournalAlreadyReversed { journal_id: String },
    #[error("hold `{hold_id}` not found")]
    HoldNotFound { hold_id: String },
    #[error("hold `{hold_id}` is in invalid state `{state}` for this operation")]
    InvalidHoldState {
        hold_id: String,
        state: &'static str,
    },
    #[error("capture amount ({capture_minor}) exceeds hold amount ({hold_minor})")]
    CaptureExceedsHold { capture_minor: i64, hold_minor: i64 },
    #[error("counter account `{account_id}` must differ from held account")]
    SameCounterAccount { account_id: String },
    #[error("ledger arithmetic overflow")]
    ArithmeticOverflow,
    #[error("corrupt ledger state: {0}")]
    Corrupt(#[from] DataIntegrityError),
}

impl From<LedgerError> for svrkit_core::ApplicationError {
    fn from(err: LedgerError) -> Self {
        match err {
            LedgerError::InvalidIdentifier { .. }
            | LedgerError::TooFewLines
            | LedgerError::ZeroAmount
            | LedgerError::UnbalancedJournal { .. }
            | LedgerError::CurrencyMismatch { .. }
            | LedgerError::CaptureExceedsHold { .. }
            | LedgerError::SameCounterAccount { .. } => {
                Self::bad_request("INVALID_LEDGER_OPERATION", err.to_string())
            }
            LedgerError::AccountNotFound { .. }
            | LedgerError::JournalNotFound { .. }
            | LedgerError::HoldNotFound { .. } => {
                Self::not_found("LEDGER_RESOURCE_NOT_FOUND", err.to_string())
            }
            LedgerError::AccountAlreadyExists { .. }
            | LedgerError::InsufficientAvailableFunds { .. }
            | LedgerError::IdempotencyConflict { .. }
            | LedgerError::JournalAlreadyReversed { .. }
            | LedgerError::InvalidHoldState { .. } => {
                Self::conflict("LEDGER_CONFLICT", err.to_string())
            }
            LedgerError::ArithmeticOverflow => Self::internal_with_source(err),
            LedgerError::Corrupt(fact) => Self::corrupt_fact(fact),
        }
    }
}

/// Validated specification for creating a new ledger account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewLedgerAccount {
    pub account_id: String,
    pub currency: CurrencyCode,
    pub normal_balance: NormalBalance,
    pub balance_policy: AccountBalancePolicy,
}

impl NewLedgerAccount {
    pub fn new(
        account_id: impl Into<String>,
        currency: CurrencyCode,
        normal_balance: NormalBalance,
        balance_policy: AccountBalancePolicy,
    ) -> Result<Self, LedgerError> {
        let account_id = account_id.into();
        validate_id(&account_id, "account_id")?;
        Ok(Self {
            account_id,
            currency,
            normal_balance,
            balance_policy,
        })
    }
}

/// Persisted snapshot of a ledger account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerAccount {
    pub account_id: String,
    pub currency: CurrencyCode,
    pub normal_balance: NormalBalance,
    pub balance_policy: AccountBalancePolicy,
    pub balance_minor: i64,
    pub held_minor: i64,
    pub version: u64,
    pub created_at: EpochMs,
    pub updated_at: EpochMs,
}

impl LedgerAccount {
    /// Computes available balance (`balance_minor - held_minor`), failing closed with
    /// [`DataIntegrityError`] if `held_minor < 0` or overflows.
    pub fn available_minor(&self) -> Result<i64, DataIntegrityError> {
        if self.held_minor < 0 {
            return Err(DataIntegrityError::new(
                super::LEDGER_ACCOUNTS_TABLE,
                "held_minor",
                "negative held_minor balance",
            ));
        }
        self.balance_minor
            .checked_sub(self.held_minor)
            .ok_or_else(|| {
                DataIntegrityError::new(
                    super::LEDGER_ACCOUNTS_TABLE,
                    "balance_minor",
                    "available balance subtraction overflow",
                )
            })
    }
}

/// Single debit or credit line within a double-entry journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostingLine {
    pub account_id: String,
    pub direction: EntryDirection,
    pub amount: NonNegativeMinorAmount,
    #[serde(default)]
    pub memo: Option<String>,
}

impl PostingLine {
    pub fn debit(
        account_id: impl Into<String>,
        amount: NonNegativeMinorAmount,
    ) -> Result<Self, LedgerError> {
        Self::new(account_id, EntryDirection::Debit, amount)
    }

    pub fn credit(
        account_id: impl Into<String>,
        amount: NonNegativeMinorAmount,
    ) -> Result<Self, LedgerError> {
        Self::new(account_id, EntryDirection::Credit, amount)
    }

    pub fn new(
        account_id: impl Into<String>,
        direction: EntryDirection,
        amount: NonNegativeMinorAmount,
    ) -> Result<Self, LedgerError> {
        let account_id = account_id.into();
        validate_id(&account_id, "account_id")?;
        if amount.is_zero() {
            return Err(LedgerError::ZeroAmount);
        }
        Ok(Self {
            account_id,
            direction,
            amount,
            memo: None,
        })
    }

    #[must_use]
    pub fn with_memo(mut self, memo: impl Into<String>) -> Self {
        self.memo = Some(memo.into());
        self
    }
}

/// Unvalidated journal input submitted to the ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalDraft {
    pub journal_id: String,
    pub journal_key: String,
    pub currency: CurrencyCode,
    pub lines: Vec<PostingLine>,
    #[serde(default)]
    pub reverses_journal_id: Option<String>,
    #[serde(default)]
    pub metadata: serde_json::Value,
    pub occurred_at: EpochMs,
}

impl JournalDraft {
    #[must_use]
    pub fn new(
        journal_id: impl Into<String>,
        journal_key: impl Into<String>,
        currency: CurrencyCode,
        lines: Vec<PostingLine>,
        occurred_at: EpochMs,
    ) -> Self {
        Self {
            journal_id: journal_id.into(),
            journal_key: journal_key.into(),
            currency,
            lines,
            reverses_journal_id: None,
            metadata: serde_json::Value::Null,
            occurred_at,
        }
    }

    #[must_use]
    pub fn with_metadata(mut self, metadata: serde_json::Value) -> Self {
        self.metadata = metadata;
        self
    }
}

/// Validated proof that a [`JournalDraft`] satisfies all double-entry conservation invariants
/// (`sum(debit) == sum(credit) > 0`, `lines.len() >= 2`, valid identifiers) together with its
/// deterministic sorted `account_id` lock order and idempotency digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedJournal {
    draft: JournalDraft,
    total_minor: i128,
    locked_account_ids: Vec<String>,
    payload_sha256: String,
}

impl ValidatedJournal {
    #[must_use]
    pub const fn draft(&self) -> &JournalDraft {
        &self.draft
    }

    #[must_use]
    pub const fn total_minor(&self) -> i128 {
        self.total_minor
    }

    /// Deduplicated `account_id`s in strict ascending lexicographical order for deadlock-free
    /// multi-account locking.
    #[must_use]
    pub fn locked_account_ids(&self) -> &[String] {
        &self.locked_account_ids
    }

    #[must_use]
    pub fn payload_sha256(&self) -> &str {
        &self.payload_sha256
    }

    /// Applies this validated journal against loaded accounts, enforcing currency parity,
    /// `AccountBalancePolicy::NonNegativeAvailable`, and overflow checks, returning updated
    /// `(account_id, new_balance_minor)` pairs in ascending `account_id` order.
    pub fn compute_account_updates(
        &self,
        accounts: &BTreeMap<String, LedgerAccount>,
    ) -> Result<Vec<(String, i64)>, LedgerError> {
        let mut net_deltas: BTreeMap<&str, i128> = BTreeMap::new();
        for line in &self.draft.lines {
            let Some(acct) = accounts.get(line.account_id.as_str()) else {
                return Err(LedgerError::AccountNotFound {
                    account_id: line.account_id.clone(),
                });
            };
            if acct.currency != self.draft.currency {
                return Err(LedgerError::CurrencyMismatch {
                    account_id: acct.account_id.clone(),
                    expected: acct.currency,
                    actual: self.draft.currency,
                });
            }
            let delta = acct
                .normal_balance
                .signed_delta(line.direction, line.amount)?;
            let entry = net_deltas.entry(acct.account_id.as_str()).or_insert(0);
            *entry = entry
                .checked_add(i128::from(delta))
                .ok_or(LedgerError::ArithmeticOverflow)?;
        }

        let mut updates = Vec::with_capacity(net_deltas.len());
        for (account_id, delta_i128) in net_deltas {
            let acct = &accounts[account_id];
            let new_balance_i128 = i128::from(acct.balance_minor)
                .checked_add(delta_i128)
                .ok_or(LedgerError::ArithmeticOverflow)?;
            let new_balance =
                i64::try_from(new_balance_i128).map_err(|_| LedgerError::ArithmeticOverflow)?;
            let _ = acct.available_minor()?;
            if acct.balance_policy == AccountBalancePolicy::NonNegativeAvailable {
                let new_available = new_balance_i128
                    .checked_sub(i128::from(acct.held_minor))
                    .ok_or(LedgerError::ArithmeticOverflow)?;
                if new_available < 0 {
                    return Err(LedgerError::InsufficientAvailableFunds {
                        account_id: acct.account_id.clone(),
                    });
                }
            }
            updates.push((acct.account_id.clone(), new_balance));
        }
        Ok(updates)
    }
}

/// Immutable posted journal persisted in the ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostedJournal {
    pub journal_id: String,
    pub journal_key: String,
    pub currency: CurrencyCode,
    pub lines: Vec<PostingLine>,
    pub reverses_journal_id: Option<String>,
    pub metadata: serde_json::Value,
    pub occurred_at: EpochMs,
}

/// Outcome of an idempotent journal posting operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PostJournalOutcome {
    Posted(PostedJournal),
    Replayed(PostedJournal),
}

impl PostJournalOutcome {
    #[must_use]
    pub const fn journal(&self) -> &PostedJournal {
        match self {
            Self::Posted(j) | Self::Replayed(j) => j,
        }
    }

    #[must_use]
    pub const fn is_replayed(&self) -> bool {
        matches!(self, Self::Replayed(_))
    }
}

/// Validates a [`JournalDraft`] against double-entry conservation invariants and returns a
/// [`ValidatedJournal`] with deterministic ascending `account_id` lock order.
pub fn validate_journal(draft: &JournalDraft) -> Result<ValidatedJournal, LedgerError> {
    validate_id(&draft.journal_id, "journal_id")?;
    validate_id(&draft.journal_key, "journal_key")?;
    if let Some(rev) = &draft.reverses_journal_id {
        validate_id(rev, "reverses_journal_id")?;
    }
    if draft.lines.len() < 2 {
        return Err(LedgerError::TooFewLines);
    }

    let mut debit_minor: i128 = 0;
    let mut credit_minor: i128 = 0;
    let mut unique_accounts = BTreeSet::new();

    for line in &draft.lines {
        validate_id(&line.account_id, "account_id")?;
        if line.amount.is_zero() {
            return Err(LedgerError::ZeroAmount);
        }
        let amt = i128::from(line.amount.as_i64());
        match line.direction {
            EntryDirection::Debit => {
                debit_minor = debit_minor
                    .checked_add(amt)
                    .ok_or(LedgerError::ArithmeticOverflow)?;
            }
            EntryDirection::Credit => {
                credit_minor = credit_minor
                    .checked_add(amt)
                    .ok_or(LedgerError::ArithmeticOverflow)?;
            }
        }
        unique_accounts.insert(line.account_id.clone());
    }

    if debit_minor != credit_minor || debit_minor <= 0 {
        return Err(LedgerError::UnbalancedJournal {
            debit_minor,
            credit_minor,
        });
    }

    let payload_sha256 = compute_journal_digest(draft)?;
    Ok(ValidatedJournal {
        draft: draft.clone(),
        total_minor: debit_minor,
        locked_account_ids: unique_accounts.into_iter().collect(),
        payload_sha256,
    })
}

/// Computes a deterministic SHA-256 digest of a journal's economic payload (currency, lines,
/// reversal target) for idempotent replay verification.
pub fn compute_journal_digest(draft: &JournalDraft) -> Result<String, LedgerError> {
    #[derive(Serialize)]
    struct DigestPayload<'a> {
        currency: CurrencyCode,
        reverses_journal_id: &'a Option<String>,
        lines: &'a [PostingLine],
    }

    compute_payload_sha256(&DigestPayload {
        currency: draft.currency,
        reverses_journal_id: &draft.reverses_journal_id,
        lines: &draft.lines,
    })
    .map_err(|_| {
        LedgerError::Corrupt(DataIntegrityError::new(
            super::LEDGER_JOURNALS_TABLE,
            "payload_sha256",
            "failed to hash journal payload",
        ))
    })
}

/// Constructs an immutable reversal [`JournalDraft`] that flips every line's debit/credit
/// direction while preserving exact amounts and currency.
pub fn build_reversal_draft(
    original: &PostedJournal,
    reversal_id: impl Into<String>,
    reversal_key: impl Into<String>,
    occurred_at: EpochMs,
) -> Result<JournalDraft, LedgerError> {
    let reversal_id = reversal_id.into();
    let reversal_key = reversal_key.into();
    validate_id(&reversal_id, "journal_id")?;
    validate_id(&reversal_key, "journal_key")?;
    if original.lines.len() < 2 {
        return Err(LedgerError::Corrupt(DataIntegrityError::new(
            super::LEDGER_ENTRIES_TABLE,
            "lines",
            "persisted journal has fewer than 2 lines",
        )));
    }

    let reversed_lines: Vec<PostingLine> = original
        .lines
        .iter()
        .map(|line| PostingLine {
            account_id: line.account_id.clone(),
            direction: line.direction.opposite(),
            amount: line.amount,
            memo: line.memo.clone(),
        })
        .collect();

    Ok(JournalDraft {
        journal_id: reversal_id,
        journal_key: reversal_key,
        currency: original.currency,
        lines: reversed_lines,
        reverses_journal_id: Some(original.journal_id.clone()),
        metadata: serde_json::json!({ "reverses": original.journal_id }),
        occurred_at,
    })
}

pub(crate) fn validate_id(raw: &str, field: &'static str) -> Result<(), LedgerError> {
    if raw.is_empty() || raw.len() > MAX_ID_LEN || !is_valid_token(raw) {
        return Err(LedgerError::InvalidIdentifier { field });
    }
    Ok(())
}

#[cfg(test)]
#[expect(clippy::indexing_slicing, reason = "unit test assertions")]
mod tests {
    use super::*;

    fn acct(
        id: &str,
        currency: CurrencyCode,
        normal: NormalBalance,
        policy: AccountBalancePolicy,
        balance_minor: i64,
        held_minor: i64,
    ) -> LedgerAccount {
        LedgerAccount {
            account_id: id.to_owned(),
            currency,
            normal_balance: normal,
            balance_policy: policy,
            balance_minor,
            held_minor,
            version: 1,
            created_at: EpochMs::from_millis(1_700_000_000_000),
            updated_at: EpochMs::from_millis(1_700_000_000_000),
        }
    }

    #[test]
    fn double_entry_validation_enforces_conservation_lock_order_and_balance_policy() {
        let amt_100 = NonNegativeMinorAmount::new(100).expect("100");
        let amt_60 = NonNegativeMinorAmount::new(60).expect("60");
        let amt_40 = NonNegativeMinorAmount::new(40).expect("40");

        let unbalanced = JournalDraft::new(
            "j-bad",
            "k-bad",
            CurrencyCode::CNY,
            vec![
                PostingLine::debit("acct-b", amt_100).expect("d"),
                PostingLine::credit("acct-a", amt_60).expect("c"),
            ],
            EpochMs::from_millis(1_700_000_000_000),
        );
        assert!(matches!(
            validate_journal(&unbalanced),
            Err(LedgerError::UnbalancedJournal {
                debit_minor: 100,
                credit_minor: 60,
            })
        ));

        let balanced = JournalDraft::new(
            "j-1",
            "k-1",
            CurrencyCode::CNY,
            vec![
                PostingLine::debit("acct-z", amt_100).expect("d"),
                PostingLine::credit("acct-a", amt_60).expect("c1"),
                PostingLine::credit("acct-m", amt_40).expect("c2"),
            ],
            EpochMs::from_millis(1_700_000_000_000),
        );
        let validated = validate_journal(&balanced).expect("valid");
        assert_eq!(validated.total_minor(), 100);
        // Ascending lexicographical lock order prevents deadlocks.
        assert_eq!(
            validated.locked_account_ids(),
            &["acct-a", "acct-m", "acct-z"]
        );

        let mut accounts = BTreeMap::from([
            (
                "acct-z".to_owned(),
                acct(
                    "acct-z",
                    CurrencyCode::CNY,
                    NormalBalance::Credit,
                    AccountBalancePolicy::NonNegativeAvailable,
                    120,
                    30, // available = 90 < 100
                ),
            ),
            (
                "acct-a".to_owned(),
                acct(
                    "acct-a",
                    CurrencyCode::CNY,
                    NormalBalance::Credit,
                    AccountBalancePolicy::Unrestricted,
                    0,
                    0,
                ),
            ),
            (
                "acct-m".to_owned(),
                acct(
                    "acct-m",
                    CurrencyCode::CNY,
                    NormalBalance::Credit,
                    AccountBalancePolicy::Unrestricted,
                    0,
                    0,
                ),
            ),
        ]);
        assert!(matches!(
            validated.compute_account_updates(&accounts),
            Err(LedgerError::InsufficientAvailableFunds { .. })
        ));

        accounts.get_mut("acct-z").expect("z").held_minor = 20; // available = 100
        let updates = validated
            .compute_account_updates(&accounts)
            .expect("updates");
        assert_eq!(
            updates,
            vec![
                ("acct-a".to_owned(), 60),
                ("acct-m".to_owned(), 40),
                ("acct-z".to_owned(), 20),
            ]
        );
    }

    #[test]
    fn reversal_flips_all_lines_and_conserves_zero_net_effect() {
        let amt = NonNegativeMinorAmount::new(500).expect("500");
        let posted = PostedJournal {
            journal_id: "j-orig".to_owned(),
            journal_key: "k-orig".to_owned(),
            currency: CurrencyCode::USD,
            lines: vec![
                PostingLine::debit("acct-user", amt).expect("d"),
                PostingLine::credit("acct-rev", amt).expect("c"),
            ],
            reverses_journal_id: None,
            metadata: serde_json::Value::Null,
            occurred_at: EpochMs::from_millis(1_700_000_000_000),
        };
        let rev = build_reversal_draft(
            &posted,
            "j-rev",
            "k-rev",
            EpochMs::from_millis(1_700_000_005_000),
        )
        .expect("reversal");
        assert_eq!(rev.reverses_journal_id.as_deref(), Some("j-orig"));
        assert_eq!(rev.lines[0].direction, EntryDirection::Credit);
        assert_eq!(rev.lines[1].direction, EntryDirection::Debit);
        assert!(validate_journal(&rev).is_ok());
    }
}
