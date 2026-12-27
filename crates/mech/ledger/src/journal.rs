//! Pure double-entry ledger model, conservation checks, deterministic lock ordering, and
//! immutable reversal builders supporting both [`MinorAmount`] and [`rust_decimal::Decimal`].

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use svrkit_core::id::MAX_ID_LEN;
use svrkit_core::money::{CurrencyCode, MinorAmount, MoneyError, NonNegativeMinorAmount};
use svrkit_core::{
    ApplicationError, DataIntegrityError, EpochMs, compute_payload_sha256,
    is_valid_visible_token as is_valid_token,
};
use uuid::Uuid;

/// Canonical table name for persisted ledger accounts.
pub const LEDGER_ACCOUNTS_TABLE: &str = "ledger_accounts";

/// Canonical table name for immutable posted journal headers.
pub const LEDGER_JOURNALS_TABLE: &str = "ledger_journals";

/// Canonical table name for double-entry posting lines.
pub const LEDGER_ENTRIES_TABLE: &str = "ledger_entries";

/// Exact signed monetary amount in the double-entry ledger, supporting lossless conversion
/// from both integer [`MinorAmount`] / [`NonNegativeMinorAmount`] and [`Decimal`].
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct LedgerAmount(Decimal);

impl LedgerAmount {
    pub const ZERO: Self = Self(Decimal::ZERO);

    /// Wraps an exact [`Decimal`] amount.
    #[must_use]
    pub const fn from_decimal(value: Decimal) -> Self {
        Self(value)
    }

    /// Converts an integer [`MinorAmount`] at scale `0` (raw minor units) into a [`LedgerAmount`].
    #[must_use]
    pub fn from_minor(minor: MinorAmount) -> Self {
        Self(Decimal::from(minor.as_i64()))
    }

    /// Losslessly converts an integer [`MinorAmount`] with `scale` fractional decimal digits
    /// via `svrkit-core/money-decimal` (for example `1234` at scale `2` -> `12.34`).
    pub fn from_minor_scaled(minor: MinorAmount, scale: u32) -> Result<Self, MoneyError> {
        minor.to_decimal(scale).map(Self)
    }

    /// Converts a [`NonNegativeMinorAmount`] at scale `0` into a [`LedgerAmount`].
    #[must_use]
    pub fn from_non_negative_minor(minor: NonNegativeMinorAmount) -> Self {
        Self(Decimal::from(minor.as_i64()))
    }

    /// Returns the underlying exact [`Decimal`].
    #[must_use]
    pub const fn as_decimal(self) -> Decimal {
        self.0
    }

    /// Returns the normalized [`Decimal`] with trailing fractional zeros stripped.
    #[must_use]
    pub fn normalized_decimal(self) -> Decimal {
        self.0.normalize()
    }

    /// Losslessly converts this amount back to [`MinorAmount`] at scale `0`.
    pub fn to_minor(self) -> Result<MinorAmount, MoneyError> {
        MinorAmount::try_from_decimal(self.0, 0)
    }

    /// Losslessly converts this amount back to [`MinorAmount`] at `scale` decimal places.
    pub fn to_minor_scaled(self, scale: u32) -> Result<MinorAmount, MoneyError> {
        MinorAmount::try_from_decimal(self.0, scale)
    }

    #[must_use]
    pub const fn is_zero(self) -> bool {
        self.0.is_zero()
    }

    #[must_use]
    pub fn is_positive(self) -> bool {
        self.0.is_sign_positive() && !self.0.is_zero()
    }

    #[must_use]
    pub fn is_negative(self) -> bool {
        self.0.is_sign_negative() && !self.0.is_zero()
    }

    pub fn checked_add(self, rhs: Self) -> Result<Self, JournalError> {
        self.0
            .checked_add(rhs.0)
            .map(Self)
            .ok_or(JournalError::ArithmeticOverflow)
    }

    pub fn checked_sub(self, rhs: Self) -> Result<Self, JournalError> {
        self.0
            .checked_sub(rhs.0)
            .map(Self)
            .ok_or(JournalError::ArithmeticOverflow)
    }

    pub fn checked_neg(self) -> Result<Self, JournalError> {
        let mut neg = self.0;
        neg.set_sign_negative(!neg.is_sign_negative());
        if neg.is_zero() {
            Ok(Self::ZERO)
        } else {
            Ok(Self(neg))
        }
    }
}

impl fmt::Display for LedgerAmount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<Decimal> for LedgerAmount {
    fn from(value: Decimal) -> Self {
        Self(value)
    }
}

impl From<MinorAmount> for LedgerAmount {
    fn from(value: MinorAmount) -> Self {
        Self::from_minor(value)
    }
}

impl From<NonNegativeMinorAmount> for LedgerAmount {
    fn from(value: NonNegativeMinorAmount) -> Self {
        Self::from_non_negative_minor(value)
    }
}

impl From<LedgerAmount> for Decimal {
    fn from(value: LedgerAmount) -> Self {
        value.0
    }
}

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

    /// Computes the signed balance delta produced by posting `direction` of positive `amount`.
    pub fn signed_delta(
        self,
        direction: EntryDirection,
        amount: LedgerAmount,
    ) -> Result<LedgerAmount, JournalError> {
        if !amount.is_positive() {
            return Err(JournalError::NonPositiveAmount);
        }
        let same_side = matches!(
            (self, direction),
            (Self::Debit, EntryDirection::Debit) | (Self::Credit, EntryDirection::Credit)
        );
        if same_side {
            Ok(amount)
        } else {
            amount.checked_neg()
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
    /// Available balance (`balance - held`) must remain `>= 0`.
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

/// Pure validation and invariant errors for ledger accounts and double-entry journals.
#[derive(Debug, thiserror::Error)]
pub enum JournalError {
    #[error("invalid ledger identifier `{field}`")]
    InvalidIdentifier { field: &'static str },
    #[error("journal must contain at least 2 posting lines")]
    TooFewLines,
    #[error("journal must reference at least 2 distinct accounts (self-wash journals forbidden)")]
    SelfWashNotAllowed,
    #[error("posting amount must be strictly positive")]
    NonPositiveAmount,
    #[error("double-entry journal is unbalanced: debits ({debit}) != credits ({credit})")]
    UnbalancedJournal {
        debit: LedgerAmount,
        credit: LedgerAmount,
    },
    #[error("ledger account `{account_id}` not found")]
    AccountNotFound { account_id: Uuid },
    #[error("ledger account `{account_id}` already exists")]
    AccountAlreadyExists { account_id: Uuid },
    #[error("currency mismatch on account `{account_id}`: expected `{expected}`, got `{actual}`")]
    CurrencyMismatch {
        account_id: Uuid,
        expected: CurrencyCode,
        actual: CurrencyCode,
    },
    #[error("insufficient available funds on account `{account_id}`")]
    InsufficientAvailableFunds { account_id: Uuid },
    #[error("idempotency conflict on key `{key}`: payload differs from original record")]
    IdempotencyConflict { key: String },
    #[error("journal `{journal_id}` not found")]
    JournalNotFound { journal_id: Uuid },
    #[error("journal `{journal_id}` has already been reversed")]
    JournalAlreadyReversed { journal_id: Uuid },
    #[error("cannot reverse journal `{journal_id}` because it is already a reversal")]
    CannotReverseReversal { journal_id: Uuid },
    #[error("ledger arithmetic overflow")]
    ArithmeticOverflow,
    #[error("corrupt ledger state: {0}")]
    Corrupt(#[from] DataIntegrityError),
}

impl From<JournalError> for ApplicationError {
    fn from(err: JournalError) -> Self {
        match err {
            JournalError::InvalidIdentifier { .. }
            | JournalError::TooFewLines
            | JournalError::SelfWashNotAllowed
            | JournalError::NonPositiveAmount
            | JournalError::UnbalancedJournal { .. }
            | JournalError::CurrencyMismatch { .. } => {
                Self::bad_request("INVALID_LEDGER_OPERATION", err.to_string())
            }
            JournalError::AccountNotFound { .. } | JournalError::JournalNotFound { .. } => {
                Self::not_found("LEDGER_RESOURCE_NOT_FOUND", err.to_string())
            }
            JournalError::AccountAlreadyExists { .. }
            | JournalError::InsufficientAvailableFunds { .. }
            | JournalError::IdempotencyConflict { .. }
            | JournalError::JournalAlreadyReversed { .. }
            | JournalError::CannotReverseReversal { .. } => {
                Self::conflict("LEDGER_CONFLICT", err.to_string())
            }
            JournalError::ArithmeticOverflow => Self::internal_with_source(err),
            JournalError::Corrupt(fact) => Self::corrupt_fact(fact),
        }
    }
}

/// Validated specification for creating a new ledger account (100% private fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewLedgerAccount {
    account_id: Uuid,
    currency: CurrencyCode,
    normal_balance: NormalBalance,
    balance_policy: AccountBalancePolicy,
}

impl NewLedgerAccount {
    #[must_use]
    pub const fn new(
        account_id: Uuid,
        currency: CurrencyCode,
        normal_balance: NormalBalance,
        balance_policy: AccountBalancePolicy,
    ) -> Self {
        Self {
            account_id,
            currency,
            normal_balance,
            balance_policy,
        }
    }

    #[must_use]
    pub const fn account_id(&self) -> Uuid {
        self.account_id
    }

    #[must_use]
    pub const fn currency(&self) -> CurrencyCode {
        self.currency
    }

    #[must_use]
    pub const fn normal_balance(&self) -> NormalBalance {
        self.normal_balance
    }

    #[must_use]
    pub const fn balance_policy(&self) -> AccountBalancePolicy {
        self.balance_policy
    }
}

#[derive(Deserialize)]
struct RawLedgerAccount {
    account_id: Uuid,
    currency: CurrencyCode,
    normal_balance: NormalBalance,
    balance_policy: AccountBalancePolicy,
    balance: LedgerAmount,
    held: LedgerAmount,
    version: u64,
    created_at: EpochMs,
    updated_at: EpochMs,
}

/// Persisted snapshot of a ledger account with compile-time structural invariants.
///
/// Constructed only via [`LedgerAccount::try_from_persisted`] (or validated serde
/// deserialization), guaranteeing:
/// - `held >= 0`, `version >= 1`, `updated_at >= created_at`
/// - `balance - held` does not overflow
/// - If `balance_policy == AccountBalancePolicy::NonNegativeAvailable`, `available() >= 0`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawLedgerAccount")]
pub struct LedgerAccount {
    account_id: Uuid,
    currency: CurrencyCode,
    normal_balance: NormalBalance,
    balance_policy: AccountBalancePolicy,
    balance: LedgerAmount,
    held: LedgerAmount,
    version: u64,
    created_at: EpochMs,
    updated_at: EpochMs,
}

impl TryFrom<RawLedgerAccount> for LedgerAccount {
    type Error = DataIntegrityError;

    fn try_from(raw: RawLedgerAccount) -> Result<Self, Self::Error> {
        Self::try_from_persisted(
            raw.account_id,
            raw.currency,
            raw.normal_balance,
            raw.balance_policy,
            raw.balance,
            raw.held,
            raw.version,
            raw.created_at,
            raw.updated_at,
        )
    }
}

impl LedgerAccount {
    /// Checked hydration boundary constructing a [`LedgerAccount`] from persisted fields.
    #[expect(
        clippy::too_many_arguments,
        reason = "1:1 persisted row hydration matching ledger_accounts schema"
    )]
    pub fn try_from_persisted(
        account_id: Uuid,
        currency: CurrencyCode,
        normal_balance: NormalBalance,
        balance_policy: AccountBalancePolicy,
        balance: LedgerAmount,
        held: LedgerAmount,
        version: u64,
        created_at: EpochMs,
        updated_at: EpochMs,
    ) -> Result<Self, DataIntegrityError> {
        if held.is_negative() {
            return Err(DataIntegrityError::new(
                LEDGER_ACCOUNTS_TABLE,
                "held",
                "negative held balance",
            ));
        }
        if version == 0 {
            return Err(DataIntegrityError::new(
                LEDGER_ACCOUNTS_TABLE,
                "version",
                "account version must be >= 1",
            ));
        }
        if updated_at < created_at {
            return Err(DataIntegrityError::new(
                LEDGER_ACCOUNTS_TABLE,
                "updated_at",
                "updated_at precedes created_at",
            ));
        }
        let available = balance.checked_sub(held).map_err(|_| {
            DataIntegrityError::new(
                LEDGER_ACCOUNTS_TABLE,
                "balance",
                "available balance subtraction overflow",
            )
        })?;
        if balance_policy == AccountBalancePolicy::NonNegativeAvailable && available.is_negative() {
            return Err(DataIntegrityError::new(
                LEDGER_ACCOUNTS_TABLE,
                "balance",
                "non_negative_available account has negative available balance",
            ));
        }
        Ok(Self {
            account_id,
            currency,
            normal_balance,
            balance_policy,
            balance,
            held,
            version,
            created_at,
            updated_at,
        })
    }

    /// Creates a brand-new zero-balance account from a validated [`NewLedgerAccount`].
    #[must_use]
    pub const fn new_zero(spec: &NewLedgerAccount, now: EpochMs) -> Self {
        Self {
            account_id: spec.account_id,
            currency: spec.currency,
            normal_balance: spec.normal_balance,
            balance_policy: spec.balance_policy,
            balance: LedgerAmount::ZERO,
            held: LedgerAmount::ZERO,
            version: 1,
            created_at: now,
            updated_at: now,
        }
    }

    #[must_use]
    pub const fn account_id(&self) -> Uuid {
        self.account_id
    }

    #[must_use]
    pub const fn currency(&self) -> CurrencyCode {
        self.currency
    }

    #[must_use]
    pub const fn normal_balance(&self) -> NormalBalance {
        self.normal_balance
    }

    #[must_use]
    pub const fn balance_policy(&self) -> AccountBalancePolicy {
        self.balance_policy
    }

    #[must_use]
    pub const fn balance(&self) -> LedgerAmount {
        self.balance
    }

    #[must_use]
    pub const fn held(&self) -> LedgerAmount {
        self.held
    }

    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    #[must_use]
    pub const fn created_at(&self) -> EpochMs {
        self.created_at
    }

    #[must_use]
    pub const fn updated_at(&self) -> EpochMs {
        self.updated_at
    }

    /// Returns available balance (`balance - held`), guaranteed non-overflowing by invariants.
    #[must_use]
    pub fn available(&self) -> LedgerAmount {
        self.balance
            .checked_sub(self.held)
            .unwrap_or(LedgerAmount::ZERO)
    }

    /// Returns a pure next account snapshot with updated `held` balance and monotonic `updated_at`.
    pub(crate) fn with_next_held(&self, next_held: LedgerAmount, now: EpochMs) -> Self {
        let mut next = self.clone();
        next.held = next_held;
        next.version = next.version.saturating_add(1);
        next.updated_at = self.updated_at.max(now);
        next
    }

    /// Returns a pure next account snapshot with updated `balance` and monotonic `updated_at`.
    pub(crate) fn with_next_balance(&self, next_balance: LedgerAmount, now: EpochMs) -> Self {
        let mut next = self.clone();
        next.balance = next_balance;
        next.version = next.version.saturating_add(1);
        next.updated_at = self.updated_at.max(now);
        next
    }
}

#[derive(Deserialize)]
struct RawPostingLine {
    account_id: Uuid,
    direction: EntryDirection,
    amount: LedgerAmount,
    #[serde(default)]
    memo: Option<String>,
}

/// Single debit or credit line within a double-entry journal (100% private fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawPostingLine")]
pub struct PostingLine {
    account_id: Uuid,
    direction: EntryDirection,
    amount: LedgerAmount,
    #[serde(default)]
    memo: Option<String>,
}

impl TryFrom<RawPostingLine> for PostingLine {
    type Error = JournalError;

    fn try_from(raw: RawPostingLine) -> Result<Self, Self::Error> {
        let mut line = Self::new(raw.account_id, raw.direction, raw.amount)?;
        line.memo = raw.memo;
        Ok(line)
    }
}

impl PostingLine {
    pub fn debit(account_id: Uuid, amount: impl Into<LedgerAmount>) -> Result<Self, JournalError> {
        Self::new(account_id, EntryDirection::Debit, amount)
    }

    pub fn credit(account_id: Uuid, amount: impl Into<LedgerAmount>) -> Result<Self, JournalError> {
        Self::new(account_id, EntryDirection::Credit, amount)
    }

    pub fn new(
        account_id: Uuid,
        direction: EntryDirection,
        amount: impl Into<LedgerAmount>,
    ) -> Result<Self, JournalError> {
        let amount = amount.into();
        if !amount.is_positive() {
            return Err(JournalError::NonPositiveAmount);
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

    #[must_use]
    pub const fn account_id(&self) -> Uuid {
        self.account_id
    }

    #[must_use]
    pub const fn direction(&self) -> EntryDirection {
        self.direction
    }

    #[must_use]
    pub const fn amount(&self) -> LedgerAmount {
        self.amount
    }

    #[must_use]
    pub fn memo(&self) -> Option<&str> {
        self.memo.as_deref()
    }
}

/// Journal input draft submitted to the ledger (100% private fields; `reverses_journal_id`
/// cannot be forged directly and is populated exclusively via [`build_reversal_draft`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalDraft {
    journal_id: Uuid,
    journal_key: String,
    currency: CurrencyCode,
    lines: Vec<PostingLine>,
    #[serde(default)]
    reverses_journal_id: Option<Uuid>,
    #[serde(default)]
    metadata: serde_json::Value,
    occurred_at: EpochMs,
}

impl JournalDraft {
    pub fn new(
        journal_id: Uuid,
        journal_key: impl Into<String>,
        currency: CurrencyCode,
        lines: Vec<PostingLine>,
        occurred_at: EpochMs,
    ) -> Result<Self, JournalError> {
        let journal_key = journal_key.into();
        validate_id(&journal_key, "journal_key")?;
        Ok(Self {
            journal_id,
            journal_key,
            currency,
            lines,
            reverses_journal_id: None,
            metadata: serde_json::Value::Null,
            occurred_at,
        })
    }

    #[must_use]
    pub fn with_metadata(mut self, metadata: serde_json::Value) -> Self {
        self.metadata = metadata;
        self
    }

    #[must_use]
    pub const fn journal_id(&self) -> Uuid {
        self.journal_id
    }

    #[must_use]
    pub fn journal_key(&self) -> &str {
        &self.journal_key
    }

    #[must_use]
    pub const fn currency(&self) -> CurrencyCode {
        self.currency
    }

    #[must_use]
    pub fn lines(&self) -> &[PostingLine] {
        &self.lines
    }

    #[must_use]
    pub const fn reverses_journal_id(&self) -> Option<Uuid> {
        self.reverses_journal_id
    }

    #[must_use]
    pub const fn metadata(&self) -> &serde_json::Value {
        &self.metadata
    }

    #[must_use]
    pub const fn occurred_at(&self) -> EpochMs {
        self.occurred_at
    }
}

/// Pure planned balance transition for a single account (100% private fields).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountBalanceTransition {
    account_id: Uuid,
    next_balance: LedgerAmount,
    next_updated_at: EpochMs,
    next_account: LedgerAccount,
}

impl AccountBalanceTransition {
    #[must_use]
    pub const fn account_id(&self) -> Uuid {
        self.account_id
    }

    #[must_use]
    pub const fn next_balance(&self) -> LedgerAmount {
        self.next_balance
    }

    #[must_use]
    pub const fn next_updated_at(&self) -> EpochMs {
        self.next_updated_at
    }

    #[must_use]
    pub const fn next_account(&self) -> &LedgerAccount {
        &self.next_account
    }
}

/// Validated proof that a [`JournalDraft`] satisfies all double-entry conservation invariants
/// (`sum(debit) == sum(credit) > 0`, `lines.len() >= 2`, `unique_account_ids.len() >= 2`,
/// valid identifiers) together with deterministic ascending `account_id` lock order and
/// canonical idempotency digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedJournal {
    draft: JournalDraft,
    total_amount: LedgerAmount,
    locked_account_ids: Vec<Uuid>,
    payload_sha256: String,
}

impl ValidatedJournal {
    #[must_use]
    pub const fn draft(&self) -> &JournalDraft {
        &self.draft
    }

    #[must_use]
    pub const fn total_amount(&self) -> LedgerAmount {
        self.total_amount
    }

    /// Deduplicated `account_id`s in strict ascending order for deadlock-free multi-account
    /// locking.
    #[must_use]
    pub fn locked_account_ids(&self) -> &[Uuid] {
        &self.locked_account_ids
    }

    #[must_use]
    pub fn payload_sha256(&self) -> &str {
        &self.payload_sha256
    }

    /// Applies this validated journal against loaded accounts, enforcing currency parity,
    /// `AccountBalancePolicy::NonNegativeAvailable`, monotonic `updated_at`, and overflow checks,
    /// returning deterministic ascending account transitions.
    pub fn compute_account_transitions(
        &self,
        accounts: &BTreeMap<Uuid, LedgerAccount>,
        now: EpochMs,
    ) -> Result<Vec<AccountBalanceTransition>, JournalError> {
        let mut net_deltas: BTreeMap<Uuid, LedgerAmount> = BTreeMap::new();
        for line in &self.draft.lines {
            let Some(acct) = accounts.get(&line.account_id) else {
                return Err(JournalError::AccountNotFound {
                    account_id: line.account_id,
                });
            };
            if acct.currency != self.draft.currency {
                return Err(JournalError::CurrencyMismatch {
                    account_id: acct.account_id,
                    expected: acct.currency,
                    actual: self.draft.currency,
                });
            }
            let delta = acct
                .normal_balance
                .signed_delta(line.direction, line.amount)?;
            let current = net_deltas
                .get(&acct.account_id)
                .copied()
                .unwrap_or(LedgerAmount::ZERO);
            let updated = current.checked_add(delta)?;
            net_deltas.insert(acct.account_id, updated);
        }

        let mut transitions = Vec::with_capacity(net_deltas.len());
        for (account_id, delta) in net_deltas {
            let Some(acct) = accounts.get(&account_id) else {
                return Err(JournalError::AccountNotFound { account_id });
            };
            let next_balance = acct.balance.checked_add(delta)?;
            if acct.balance_policy == AccountBalancePolicy::NonNegativeAvailable {
                let next_available = next_balance.checked_sub(acct.held)?;
                if next_available.is_negative() {
                    return Err(JournalError::InsufficientAvailableFunds {
                        account_id: acct.account_id,
                    });
                }
            }
            let next_account = acct.with_next_balance(next_balance, now);
            transitions.push(AccountBalanceTransition {
                account_id: acct.account_id,
                next_balance,
                next_updated_at: next_account.updated_at(),
                next_account,
            });
        }
        Ok(transitions)
    }
}

#[derive(Deserialize)]
struct RawPostedJournal {
    journal_id: Uuid,
    journal_key: String,
    currency: CurrencyCode,
    lines: Vec<PostingLine>,
    reverses_journal_id: Option<Uuid>,
    metadata: serde_json::Value,
    occurred_at: EpochMs,
}

/// Immutable posted journal persisted in the ledger with compile-time structural invariants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawPostedJournal")]
pub struct PostedJournal {
    journal_id: Uuid,
    journal_key: String,
    currency: CurrencyCode,
    lines: Vec<PostingLine>,
    reverses_journal_id: Option<Uuid>,
    metadata: serde_json::Value,
    occurred_at: EpochMs,
}

impl TryFrom<RawPostedJournal> for PostedJournal {
    type Error = DataIntegrityError;

    fn try_from(raw: RawPostedJournal) -> Result<Self, Self::Error> {
        Self::try_from_persisted(
            raw.journal_id,
            raw.journal_key,
            raw.currency,
            raw.lines,
            raw.reverses_journal_id,
            raw.metadata,
            raw.occurred_at,
        )
    }
}

impl PostedJournal {
    /// Checked hydration boundary constructing a [`PostedJournal`] from persisted fields.
    pub fn try_from_persisted(
        journal_id: Uuid,
        journal_key: String,
        currency: CurrencyCode,
        lines: Vec<PostingLine>,
        reverses_journal_id: Option<Uuid>,
        metadata: serde_json::Value,
        occurred_at: EpochMs,
    ) -> Result<Self, DataIntegrityError> {
        if validate_id(&journal_key, "journal_key").is_err() {
            return Err(DataIntegrityError::new(
                LEDGER_JOURNALS_TABLE,
                "journal_key",
                "invalid persisted journal_key",
            ));
        }
        if reverses_journal_id == Some(journal_id) {
            return Err(DataIntegrityError::new(
                LEDGER_JOURNALS_TABLE,
                "reverses_journal_id",
                "journal cannot reverse itself",
            ));
        }
        if lines.len() < 2 {
            return Err(DataIntegrityError::new(
                LEDGER_ENTRIES_TABLE,
                "lines",
                "persisted journal has fewer than 2 lines",
            ));
        }
        let mut debit = LedgerAmount::ZERO;
        let mut credit = LedgerAmount::ZERO;
        let mut unique_accounts = BTreeSet::new();
        for line in &lines {
            if !line.amount.is_positive() {
                return Err(DataIntegrityError::new(
                    LEDGER_ENTRIES_TABLE,
                    "amount",
                    "non-positive persisted posting line amount",
                ));
            }
            match line.direction {
                EntryDirection::Debit => {
                    debit = debit.checked_add(line.amount).map_err(|_| {
                        DataIntegrityError::new(LEDGER_ENTRIES_TABLE, "amount", "debit overflow")
                    })?;
                }
                EntryDirection::Credit => {
                    credit = credit.checked_add(line.amount).map_err(|_| {
                        DataIntegrityError::new(LEDGER_ENTRIES_TABLE, "amount", "credit overflow")
                    })?;
                }
            }
            unique_accounts.insert(line.account_id);
        }
        if unique_accounts.len() < 2 {
            return Err(DataIntegrityError::new(
                LEDGER_ENTRIES_TABLE,
                "account_id",
                "persisted journal must span at least 2 distinct accounts",
            ));
        }
        if debit != credit || !debit.is_positive() {
            return Err(DataIntegrityError::new(
                LEDGER_ENTRIES_TABLE,
                "amount",
                "persisted journal is unbalanced",
            ));
        }
        Ok(Self {
            journal_id,
            journal_key,
            currency,
            lines,
            reverses_journal_id,
            metadata,
            occurred_at,
        })
    }

    #[must_use]
    pub const fn journal_id(&self) -> Uuid {
        self.journal_id
    }

    #[must_use]
    pub fn journal_key(&self) -> &str {
        &self.journal_key
    }

    #[must_use]
    pub const fn currency(&self) -> CurrencyCode {
        self.currency
    }

    #[must_use]
    pub fn lines(&self) -> &[PostingLine] {
        &self.lines
    }

    #[must_use]
    pub const fn reverses_journal_id(&self) -> Option<Uuid> {
        self.reverses_journal_id
    }

    #[must_use]
    pub const fn metadata(&self) -> &serde_json::Value {
        &self.metadata
    }

    #[must_use]
    pub const fn occurred_at(&self) -> EpochMs {
        self.occurred_at
    }

    #[must_use]
    pub fn from_validated(validated: &ValidatedJournal) -> Self {
        let draft = validated.draft();
        Self {
            journal_id: draft.journal_id,
            journal_key: draft.journal_key.clone(),
            currency: draft.currency,
            lines: draft.lines.clone(),
            reverses_journal_id: draft.reverses_journal_id,
            metadata: draft.metadata.clone(),
            occurred_at: draft.occurred_at,
        }
    }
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

/// Validates a [`JournalDraft`] against double-entry conservation invariants (including
/// `unique_account_ids.len() >= 2` to forbid 1-account self-wash journals) and returns a
/// [`ValidatedJournal`] with deterministic ascending `account_id` lock order.
pub fn validate_journal(draft: &JournalDraft) -> Result<ValidatedJournal, JournalError> {
    validate_id(&draft.journal_key, "journal_key")?;
    if draft.reverses_journal_id == Some(draft.journal_id) {
        return Err(JournalError::InvalidIdentifier {
            field: "reverses_journal_id",
        });
    }
    if draft.lines.len() < 2 {
        return Err(JournalError::TooFewLines);
    }

    let mut debit = LedgerAmount::ZERO;
    let mut credit = LedgerAmount::ZERO;
    let mut unique_accounts = BTreeSet::new();

    for line in &draft.lines {
        if !line.amount.is_positive() {
            return Err(JournalError::NonPositiveAmount);
        }
        match line.direction {
            EntryDirection::Debit => {
                debit = debit.checked_add(line.amount)?;
            }
            EntryDirection::Credit => {
                credit = credit.checked_add(line.amount)?;
            }
        }
        unique_accounts.insert(line.account_id);
    }

    if unique_accounts.len() < 2 {
        return Err(JournalError::SelfWashNotAllowed);
    }

    if debit != credit || !debit.is_positive() {
        return Err(JournalError::UnbalancedJournal { debit, credit });
    }

    let payload_sha256 = compute_journal_digest(draft)?;
    Ok(ValidatedJournal {
        draft: draft.clone(),
        total_amount: debit,
        locked_account_ids: unique_accounts.into_iter().collect(),
        payload_sha256,
    })
}

/// Computes a deterministic SHA-256 digest of a journal's economic payload (currency, normalized
/// decimal amounts, lines, reversal target) for idempotent replay verification.
pub fn compute_journal_digest(draft: &JournalDraft) -> Result<String, JournalError> {
    #[derive(Serialize)]
    struct CanonicalLine<'a> {
        account_id: Uuid,
        direction: EntryDirection,
        amount: Decimal,
        memo: Option<&'a str>,
    }

    #[derive(Serialize)]
    struct DigestPayload<'a> {
        currency: CurrencyCode,
        reverses_journal_id: Option<Uuid>,
        lines: Vec<CanonicalLine<'a>>,
    }

    let lines = draft
        .lines
        .iter()
        .map(|l| CanonicalLine {
            account_id: l.account_id,
            direction: l.direction,
            amount: l.amount.normalized_decimal(),
            memo: l.memo.as_deref(),
        })
        .collect();

    compute_payload_sha256(&DigestPayload {
        currency: draft.currency,
        reverses_journal_id: draft.reverses_journal_id,
        lines,
    })
    .map_err(|_| {
        JournalError::Corrupt(DataIntegrityError::new(
            LEDGER_JOURNALS_TABLE,
            "payload_sha256",
            "failed to hash journal payload",
        ))
    })
}

/// Constructs an immutable reversal [`JournalDraft`] that flips every line's debit/credit
/// direction while preserving exact amounts and currency.
///
/// Reversal-of-reversal is strictly forbidden (`JournalError::CannotReverseReversal`).
pub fn build_reversal_draft(
    original: &PostedJournal,
    reversal_id: Uuid,
    reversal_key: impl Into<String>,
    occurred_at: EpochMs,
) -> Result<JournalDraft, JournalError> {
    if original.reverses_journal_id().is_some() {
        return Err(JournalError::CannotReverseReversal {
            journal_id: original.journal_id,
        });
    }
    let reversal_key = reversal_key.into();
    validate_id(&reversal_key, "journal_key")?;
    if reversal_id == original.journal_id {
        return Err(JournalError::InvalidIdentifier {
            field: "journal_id",
        });
    }

    let reversed_lines: Vec<PostingLine> = original
        .lines
        .iter()
        .map(|line| PostingLine {
            account_id: line.account_id,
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
        reverses_journal_id: Some(original.journal_id),
        metadata: serde_json::json!({ "reverses": original.journal_id }),
        occurred_at,
    })
}

pub(crate) fn validate_id(raw: &str, field: &'static str) -> Result<(), JournalError> {
    if raw.is_empty() || raw.len() > MAX_ID_LEN || !is_valid_token(raw) {
        return Err(JournalError::InvalidIdentifier { field });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn test_uuid(n: u128) -> Uuid {
        Uuid::from_u128(n)
    }

    fn acct(
        id: Uuid,
        currency: CurrencyCode,
        normal: NormalBalance,
        policy: AccountBalancePolicy,
        balance: LedgerAmount,
        held: LedgerAmount,
        updated_at: EpochMs,
    ) -> Result<LedgerAccount, DataIntegrityError> {
        LedgerAccount::try_from_persisted(
            id,
            currency,
            normal,
            policy,
            balance,
            held,
            1,
            EpochMs::from_millis(1_700_000_000_000),
            updated_at,
        )
    }

    #[test]
    fn double_entry_validation_enforces_conservation_self_wash_lock_order_and_monotonic_time()
    -> Result<(), Box<dyn std::error::Error>> {
        let a = test_uuid(1);
        let b = test_uuid(2);
        let c = test_uuid(3);
        let t0 = EpochMs::from_millis(1_700_000_000_000);

        // Self-wash (1 distinct account) is forbidden!
        let self_wash = JournalDraft::new(
            test_uuid(10),
            "k-wash",
            CurrencyCode::CNY,
            vec![
                PostingLine::debit(a, NonNegativeMinorAmount::new(100)?)?,
                PostingLine::credit(a, NonNegativeMinorAmount::new(100)?)?,
            ],
            t0,
        )?;
        assert!(matches!(
            validate_journal(&self_wash),
            Err(JournalError::SelfWashNotAllowed)
        ));

        // Unbalanced rejected.
        let unbalanced = JournalDraft::new(
            test_uuid(11),
            "k-bad",
            CurrencyCode::CNY,
            vec![
                PostingLine::debit(c, Decimal::new(10050, 2))?,
                PostingLine::credit(a, Decimal::new(6050, 2))?,
            ],
            t0,
        )?;
        assert!(matches!(
            validate_journal(&unbalanced),
            Err(JournalError::UnbalancedJournal { .. })
        ));

        // Balanced with Decimal amounts (fractional cents supported!).
        let balanced = JournalDraft::new(
            test_uuid(12),
            "k-dec",
            CurrencyCode::CNY,
            vec![
                PostingLine::debit(c, Decimal::new(10050, 2))?,
                PostingLine::credit(a, Decimal::new(6025, 2))?,
                PostingLine::credit(b, Decimal::new(4025, 2))?,
            ],
            t0,
        )?;
        let validated = validate_journal(&balanced)?;
        assert_eq!(
            validated.total_amount(),
            LedgerAmount::from_decimal(Decimal::new(10050, 2))
        );
        assert_eq!(validated.locked_account_ids(), &[a, b, c]);

        // Monotonic updated_at even when `now` goes backwards!
        let t_future = EpochMs::from_millis(1_700_000_099_000);
        let accounts = BTreeMap::from([
            (
                a,
                acct(
                    a,
                    CurrencyCode::CNY,
                    NormalBalance::Credit,
                    AccountBalancePolicy::Unrestricted,
                    LedgerAmount::ZERO,
                    LedgerAmount::ZERO,
                    t_future,
                )?,
            ),
            (
                b,
                acct(
                    b,
                    CurrencyCode::CNY,
                    NormalBalance::Credit,
                    AccountBalancePolicy::Unrestricted,
                    LedgerAmount::ZERO,
                    LedgerAmount::ZERO,
                    t0,
                )?,
            ),
            (
                c,
                acct(
                    c,
                    CurrencyCode::CNY,
                    NormalBalance::Credit,
                    AccountBalancePolicy::NonNegativeAvailable,
                    LedgerAmount::from_decimal(Decimal::new(12050, 2)),
                    LedgerAmount::from_decimal(Decimal::new(2000, 2)),
                    t0,
                )?,
            ),
        ]);
        let t_past = EpochMs::from_millis(1_699_999_000_000);
        let transitions = validated.compute_account_transitions(&accounts, t_past)?;
        assert_eq!(transitions.len(), 3);
        let tr_a = transitions.first().ok_or("missing tr_a")?;
        assert_eq!(tr_a.account_id(), a);
        assert_eq!(tr_a.next_updated_at(), t_future);
        assert_eq!(
            tr_a.next_balance(),
            LedgerAmount::from_decimal(Decimal::new(6025, 2))
        );
        Ok(())
    }

    #[test]
    fn reversal_of_reversal_is_forbidden() -> Result<(), Box<dyn std::error::Error>> {
        let t0 = EpochMs::from_millis(1_700_000_000_000);
        let orig = PostedJournal::try_from_persisted(
            test_uuid(100),
            "k-orig".to_owned(),
            CurrencyCode::USD,
            vec![
                PostingLine::debit(test_uuid(1), MinorAmount::new(500))?,
                PostingLine::credit(test_uuid(2), MinorAmount::new(500))?,
            ],
            None,
            serde_json::Value::Null,
            t0,
        )?;
        let rev_draft = build_reversal_draft(&orig, test_uuid(101), "k-rev", t0)?;
        let rev_valid = validate_journal(&rev_draft)?;
        let rev_posted = PostedJournal::from_validated(&rev_valid);
        assert_eq!(rev_posted.reverses_journal_id(), Some(test_uuid(100)));

        let second_rev = build_reversal_draft(&rev_posted, test_uuid(102), "k-rev-2", t0);
        assert!(matches!(
            second_rev,
            Err(JournalError::CannotReverseReversal { journal_id }) if journal_id == test_uuid(101)
        ));
        Ok(())
    }

    #[test]
    fn ledger_amount_supports_minor_and_decimal_losslessly()
    -> Result<(), Box<dyn std::error::Error>> {
        let minor = MinorAmount::new(12_345);
        let scaled = LedgerAmount::from_minor_scaled(minor, 2)?;
        assert_eq!(scaled.as_decimal(), Decimal::new(12_345, 2));
        assert_eq!(scaled.to_minor_scaled(2)?, minor);

        let raw = LedgerAmount::from_minor(minor);
        assert_eq!(raw.to_minor()?, minor);
        Ok(())
    }

    proptest! {
        #[test]
        fn double_entry_zero_sum_conservation_and_reversal_roundtrip(
            legs in prop::collection::vec((0usize..4, 1i64..100_000), 1..8)
        ) {
            let ids = [test_uuid(1), test_uuid(2), test_uuid(3), test_uuid(4), test_uuid(5)];
            let t0 = EpochMs::from_millis(1_700_000_000_000);
            let mut accounts: BTreeMap<Uuid, LedgerAccount> = BTreeMap::new();
            for &id in &ids {
                let a = LedgerAccount::try_from_persisted(
                    id,
                    CurrencyCode::USD,
                    NormalBalance::Debit,
                    AccountBalancePolicy::Unrestricted,
                    LedgerAmount::ZERO,
                    LedgerAmount::ZERO,
                    1,
                    t0,
                    t0,
                );
                prop_assert!(a.is_ok());
                if let Ok(a) = a {
                    accounts.insert(id, a);
                }
            }

            // Build balanced journal: each leg debits ids[idx] and credits dst (distinct account).
            let [id0, _, _, _, dst] = ids;
            let mut lines = Vec::with_capacity(legs.len() * 2);
            for (idx, amt) in &legs {
                let src = ids.get(*idx).copied().unwrap_or(id0);
                if let (Ok(d), Ok(c)) = (
                    PostingLine::debit(src, Decimal::new(*amt, 2)),
                    PostingLine::credit(dst, Decimal::new(*amt, 2)),
                ) {
                    lines.push(d);
                    lines.push(c);
                }
            }

            let draft = JournalDraft::new(test_uuid(200), "prop-k1", CurrencyCode::USD, lines, t0);
            prop_assert!(draft.is_ok());
            if let Ok(draft) = draft {
                let valid = validate_journal(&draft);
                prop_assert!(valid.is_ok());
                if let Ok(valid) = valid {
                    let transitions = valid.compute_account_transitions(&accounts, t0);
                    prop_assert!(transitions.is_ok());
                    if let Ok(transitions) = transitions {
                        for tr in transitions {
                            accounts.insert(tr.account_id(), tr.next_account().clone());
                        }
                        // Sum of all Debit-normal account balances must remain strictly 0!
                        let net: Decimal = accounts.values().map(|a| a.balance().as_decimal()).sum();
                        prop_assert_eq!(net, Decimal::ZERO);

                        // Reversing returns every account to exactly 0!
                        let posted = PostedJournal::from_validated(&valid);
                        let rev = build_reversal_draft(&posted, test_uuid(201), "prop-k1-rev", t0);
                        prop_assert!(rev.is_ok());
                        if let Ok(rev) = rev {
                            let rev_valid = validate_journal(&rev);
                            prop_assert!(rev_valid.is_ok());
                            if let Ok(rev_valid) = rev_valid {
                                let rev_tr = rev_valid.compute_account_transitions(&accounts, t0);
                                prop_assert!(rev_tr.is_ok());
                                if let Ok(rev_tr) = rev_tr {
                                    for tr in rev_tr {
                                        accounts.insert(tr.account_id(), tr.next_account().clone());
                                    }
                                    for acct in accounts.values() {
                                        prop_assert_eq!(acct.balance(), LedgerAmount::ZERO);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
