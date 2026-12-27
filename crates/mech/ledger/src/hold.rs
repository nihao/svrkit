//! Pure `Hold -> Capture / Release / Expire` reservation lifecycle transitions and invariants.

use serde::{Deserialize, Serialize};
use svrkit_core::money::CurrencyCode;
use svrkit_core::{ApplicationError, DataIntegrityError, EpochMs};
use uuid::Uuid;

use crate::journal::{
    AccountBalancePolicy, JournalDraft, JournalError, LEDGER_ACCOUNTS_TABLE, LedgerAccount,
    LedgerAmount, PostingLine, ValidatedJournal, validate_id, validate_journal,
};

/// Canonical table name for persisted funds reservation holds.
pub const LEDGER_HOLDS_TABLE: &str = "ledger_holds";

/// Lifecycle state of a funds reservation hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HoldStatus {
    Active,
    Captured,
    Released,
    Expired,
}

impl HoldStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Captured => "captured",
            Self::Released => "released",
            Self::Expired => "expired",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "active" => Some(Self::Active),
            "captured" => Some(Self::Captured),
            "released" => Some(Self::Released),
            "expired" => Some(Self::Expired),
            _ => None,
        }
    }
}

/// Pure validation and lifecycle errors for balance holds.
#[derive(Debug, thiserror::Error)]
pub enum HoldError {
    #[error("hold `{hold_id}` not found")]
    HoldNotFound { hold_id: Uuid },
    #[error("hold `{hold_id}` is in invalid state `{state}` for this operation")]
    InvalidHoldState { hold_id: Uuid, state: &'static str },
    #[error("hold `{hold_id}` expired at {expires_at} (current time {now})")]
    Expired {
        hold_id: Uuid,
        expires_at: EpochMs,
        now: EpochMs,
    },
    #[error("hold expires_at ({expires_at}) must be strictly greater than now ({now})")]
    InvalidExpiry { expires_at: EpochMs, now: EpochMs },
    #[error("hold `{hold_id}` is not due for expiry at {now}")]
    NotDueForExpiry {
        hold_id: Uuid,
        expires_at: Option<EpochMs>,
        now: EpochMs,
    },
    #[error("capture amount ({capture_amount}) exceeds hold amount ({hold_amount})")]
    CaptureExceedsHold {
        capture_amount: LedgerAmount,
        hold_amount: LedgerAmount,
    },
    #[error("counter account `{account_id}` must differ from held account")]
    SameCounterAccount { account_id: Uuid },
    #[error("idempotency conflict on key `{key}`: payload differs from original hold")]
    IdempotencyConflict { key: String },
    #[error(transparent)]
    Journal(#[from] JournalError),
    #[error("corrupt hold state: {0}")]
    Corrupt(#[from] DataIntegrityError),
}

impl From<HoldError> for ApplicationError {
    fn from(err: HoldError) -> Self {
        match err {
            HoldError::InvalidExpiry { .. }
            | HoldError::CaptureExceedsHold { .. }
            | HoldError::SameCounterAccount { .. } => {
                Self::bad_request("INVALID_HOLD_OPERATION", err.to_string())
            }
            HoldError::HoldNotFound { .. } => Self::not_found("HOLD_NOT_FOUND", err.to_string()),
            HoldError::InvalidHoldState { .. }
            | HoldError::Expired { .. }
            | HoldError::NotDueForExpiry { .. }
            | HoldError::IdempotencyConflict { .. } => {
                Self::conflict("HOLD_CONFLICT", err.to_string())
            }
            HoldError::Journal(j) => j.into(),
            HoldError::Corrupt(fact) => Self::corrupt_fact(fact),
        }
    }
}

#[derive(Deserialize)]
struct RawLedgerHold {
    hold_id: Uuid,
    hold_key: String,
    account_id: Uuid,
    currency: CurrencyCode,
    amount: LedgerAmount,
    captured_amount: LedgerAmount,
    released_amount: LedgerAmount,
    status: HoldStatus,
    #[serde(default)]
    capture_journal_key: Option<String>,
    expires_at: Option<EpochMs>,
    created_at: EpochMs,
    updated_at: EpochMs,
}

/// Persisted funds reservation hold on a single ledger account with compile-time conservation
/// invariants (100% private fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawLedgerHold")]
pub struct LedgerHold {
    hold_id: Uuid,
    hold_key: String,
    account_id: Uuid,
    currency: CurrencyCode,
    amount: LedgerAmount,
    captured_amount: LedgerAmount,
    released_amount: LedgerAmount,
    status: HoldStatus,
    capture_journal_key: Option<String>,
    expires_at: Option<EpochMs>,
    created_at: EpochMs,
    updated_at: EpochMs,
}

impl TryFrom<RawLedgerHold> for LedgerHold {
    type Error = DataIntegrityError;

    fn try_from(raw: RawLedgerHold) -> Result<Self, Self::Error> {
        Self::try_from_persisted(
            raw.hold_id,
            raw.hold_key,
            raw.account_id,
            raw.currency,
            raw.amount,
            raw.captured_amount,
            raw.released_amount,
            raw.status,
            raw.capture_journal_key,
            raw.expires_at,
            raw.created_at,
            raw.updated_at,
        )
    }
}

impl LedgerHold {
    /// Checked hydration boundary verifying all structural, expiry, and conservation invariants.
    #[expect(
        clippy::too_many_arguments,
        reason = "1:1 persisted row hydration matching ledger_holds schema"
    )]
    pub fn try_from_persisted(
        hold_id: Uuid,
        hold_key: String,
        account_id: Uuid,
        currency: CurrencyCode,
        amount: LedgerAmount,
        captured_amount: LedgerAmount,
        released_amount: LedgerAmount,
        status: HoldStatus,
        capture_journal_key: Option<String>,
        expires_at: Option<EpochMs>,
        created_at: EpochMs,
        updated_at: EpochMs,
    ) -> Result<Self, DataIntegrityError> {
        if validate_id(&hold_key, "hold_key").is_err() {
            return Err(DataIntegrityError::new(
                LEDGER_HOLDS_TABLE,
                "hold_key",
                "invalid persisted hold_key",
            ));
        }
        if let Some(ref key) = capture_journal_key
            && validate_id(key, "capture_journal_key").is_err()
        {
            return Err(DataIntegrityError::new(
                LEDGER_HOLDS_TABLE,
                "capture_journal_key",
                "invalid persisted capture_journal_key",
            ));
        }
        if !amount.is_positive() {
            return Err(DataIntegrityError::new(
                LEDGER_HOLDS_TABLE,
                "amount",
                "hold amount must be strictly positive",
            ));
        }
        if captured_amount.is_negative() || released_amount.is_negative() {
            return Err(DataIntegrityError::new(
                LEDGER_HOLDS_TABLE,
                "captured_amount",
                "negative captured_amount or released_amount",
            ));
        }
        if updated_at < created_at {
            return Err(DataIntegrityError::new(
                LEDGER_HOLDS_TABLE,
                "updated_at",
                "hold updated_at precedes created_at",
            ));
        }
        if let Some(exp) = expires_at
            && exp <= created_at
        {
            return Err(DataIntegrityError::new(
                LEDGER_HOLDS_TABLE,
                "expires_at",
                "hold expires_at must be strictly after created_at",
            ));
        }
        let settled = captured_amount.checked_add(released_amount).map_err(|_| {
            DataIntegrityError::new(
                LEDGER_HOLDS_TABLE,
                "captured_amount",
                "hold settled sum overflow",
            )
        })?;
        match status {
            HoldStatus::Active => {
                if !settled.is_zero() || capture_journal_key.is_some() {
                    return Err(DataIntegrityError::new(
                        LEDGER_HOLDS_TABLE,
                        "status",
                        "active hold has non-zero settled amounts or capture_journal_key",
                    ));
                }
            }
            HoldStatus::Captured => {
                if !captured_amount.is_positive()
                    || settled != amount
                    || capture_journal_key.is_none()
                {
                    return Err(DataIntegrityError::new(
                        LEDGER_HOLDS_TABLE,
                        "captured_amount",
                        "captured hold does not conserve amount or lacks capture_journal_key",
                    ));
                }
            }
            HoldStatus::Released | HoldStatus::Expired => {
                if !captured_amount.is_zero()
                    || released_amount != amount
                    || capture_journal_key.is_some()
                {
                    return Err(DataIntegrityError::new(
                        LEDGER_HOLDS_TABLE,
                        "released_amount",
                        "released/expired hold does not conserve amount",
                    ));
                }
            }
        }
        Ok(Self {
            hold_id,
            hold_key,
            account_id,
            currency,
            amount,
            captured_amount,
            released_amount,
            status,
            capture_journal_key,
            expires_at,
            created_at,
            updated_at,
        })
    }

    #[must_use]
    pub const fn hold_id(&self) -> Uuid {
        self.hold_id
    }

    #[must_use]
    pub fn hold_key(&self) -> &str {
        &self.hold_key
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
    pub const fn amount(&self) -> LedgerAmount {
        self.amount
    }

    #[must_use]
    pub const fn captured_amount(&self) -> LedgerAmount {
        self.captured_amount
    }

    #[must_use]
    pub const fn released_amount(&self) -> LedgerAmount {
        self.released_amount
    }

    #[must_use]
    pub const fn status(&self) -> HoldStatus {
        self.status
    }

    #[must_use]
    pub fn capture_journal_key(&self) -> Option<&str> {
        self.capture_journal_key.as_deref()
    }

    #[must_use]
    pub const fn expires_at(&self) -> Option<EpochMs> {
        self.expires_at
    }

    #[must_use]
    pub const fn created_at(&self) -> EpochMs {
        self.created_at
    }

    #[must_use]
    pub const fn updated_at(&self) -> EpochMs {
        self.updated_at
    }

    /// Returns `true` when this hold is still `Active` and `expires_at <= now`.
    #[must_use]
    pub fn is_expired_at(&self, now: EpochMs) -> bool {
        self.status == HoldStatus::Active && self.expires_at.is_some_and(|exp| now >= exp)
    }
}

/// Pure transition produced by [`plan_place_hold`] (100% private fields).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaceHoldTransition {
    hold: LedgerHold,
    next_account: LedgerAccount,
}

impl PlaceHoldTransition {
    #[must_use]
    pub const fn hold(&self) -> &LedgerHold {
        &self.hold
    }

    #[must_use]
    pub const fn next_account(&self) -> &LedgerAccount {
        &self.next_account
    }

    #[must_use]
    pub const fn next_held(&self) -> LedgerAmount {
        self.next_account.held()
    }
}

/// Pure transition produced by [`plan_capture_hold`] (100% private fields).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureHoldTransition {
    next_hold: LedgerHold,
    next_held_account: LedgerAccount,
    journal: ValidatedJournal,
    replayed: bool,
}

impl CaptureHoldTransition {
    #[must_use]
    pub const fn next_hold(&self) -> &LedgerHold {
        &self.next_hold
    }

    #[must_use]
    pub const fn next_held_account(&self) -> &LedgerAccount {
        &self.next_held_account
    }

    #[must_use]
    pub const fn next_held(&self) -> LedgerAmount {
        self.next_held_account.held()
    }

    #[must_use]
    pub const fn journal(&self) -> &ValidatedJournal {
        &self.journal
    }

    /// Returns `true` when this capture was an idempotent replay on an already-captured hold
    /// with a matching `journal_key` and `capture_amount`.
    #[must_use]
    pub const fn is_replayed(&self) -> bool {
        self.replayed
    }
}

/// Pure transition produced by [`plan_release_hold`] or [`plan_expire_due_hold`]
/// (100% private fields).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseHoldTransition {
    next_hold: LedgerHold,
    next_account: LedgerAccount,
}

impl ReleaseHoldTransition {
    #[must_use]
    pub const fn next_hold(&self) -> &LedgerHold {
        &self.next_hold
    }

    #[must_use]
    pub const fn next_account(&self) -> &LedgerAccount {
        &self.next_account
    }

    #[must_use]
    pub const fn next_held(&self) -> LedgerAmount {
        self.next_account.held()
    }
}

/// Validates and plans placing a new hold on `account`.
///
/// When `expires_at` is `Some(exp)`, strictly requires `exp > now`.
pub fn plan_place_hold(
    account: &LedgerAccount,
    hold_id: Uuid,
    hold_key: impl Into<String>,
    amount: impl Into<LedgerAmount>,
    expires_at: Option<EpochMs>,
    now: EpochMs,
) -> Result<PlaceHoldTransition, HoldError> {
    let hold_key = hold_key.into();
    validate_id(&hold_key, "hold_key")?;
    let amount = amount.into();
    if !amount.is_positive() {
        return Err(JournalError::NonPositiveAmount.into());
    }
    if let Some(exp) = expires_at
        && exp <= now
    {
        return Err(HoldError::InvalidExpiry {
            expires_at: exp,
            now,
        });
    }

    let available = account.available();
    if account.balance_policy() == AccountBalancePolicy::NonNegativeAvailable && available < amount
    {
        return Err(JournalError::InsufficientAvailableFunds {
            account_id: account.account_id(),
        }
        .into());
    }

    let next_held = account.held().checked_add(amount)?;
    let next_account = account.with_next_held(next_held, now);

    Ok(PlaceHoldTransition {
        hold: LedgerHold {
            hold_id,
            hold_key,
            account_id: account.account_id(),
            currency: account.currency(),
            amount,
            captured_amount: LedgerAmount::ZERO,
            released_amount: LedgerAmount::ZERO,
            status: HoldStatus::Active,
            capture_journal_key: None,
            expires_at,
            created_at: now,
            updated_at: now,
        },
        next_account,
    })
}

/// Validates and plans capturing `capture_amount` (`0 < capture_amount <= hold.amount`) from an
/// active hold into `counter_account`, releasing any uncaptured remainder automatically.
///
/// - Rejects capturing an expired hold (`now >= expires_at` -> [`HoldError::Expired`]).
/// - Idempotent when replayed on an already-captured hold with the matching `journal_key` and
///   `capture_amount` (`transition.is_replayed() == true`).
pub fn plan_capture_hold(
    hold: &LedgerHold,
    held_account: &LedgerAccount,
    counter_account: &LedgerAccount,
    capture_amount: impl Into<LedgerAmount>,
    journal_id: Uuid,
    journal_key: impl Into<String>,
    now: EpochMs,
) -> Result<CaptureHoldTransition, HoldError> {
    let journal_key = journal_key.into();
    validate_id(&journal_key, "journal_key")?;
    let capture_amount = capture_amount.into();

    if hold.account_id != held_account.account_id() || hold.currency != held_account.currency() {
        return Err(HoldError::Corrupt(DataIntegrityError::new(
            LEDGER_HOLDS_TABLE,
            "account_id",
            "hold does not match loaded held account",
        )));
    }
    if counter_account.account_id() == held_account.account_id() {
        return Err(HoldError::SameCounterAccount {
            account_id: counter_account.account_id(),
        });
    }
    if counter_account.currency() != hold.currency {
        return Err(JournalError::CurrencyMismatch {
            account_id: counter_account.account_id(),
            expected: hold.currency,
            actual: counter_account.currency(),
        }
        .into());
    }
    if !capture_amount.is_positive() {
        return Err(JournalError::NonPositiveAmount.into());
    }
    if capture_amount > hold.amount {
        return Err(HoldError::CaptureExceedsHold {
            capture_amount,
            hold_amount: hold.amount,
        });
    }

    let held_line_dir = held_account.normal_balance().decrease_direction();
    let counter_line_dir = held_line_dir.opposite();
    let draft = JournalDraft::new(
        journal_id,
        journal_key.clone(),
        hold.currency,
        vec![
            PostingLine::new(held_account.account_id(), held_line_dir, capture_amount)?,
            PostingLine::new(
                counter_account.account_id(),
                counter_line_dir,
                capture_amount,
            )?,
        ],
        now,
    )?
    .with_metadata(serde_json::json!({ "hold_id": hold.hold_id }));
    let journal = validate_journal(&draft)?;

    if hold.status == HoldStatus::Captured {
        if hold.capture_journal_key.as_deref() == Some(journal_key.as_str()) {
            if hold.captured_amount == capture_amount {
                return Ok(CaptureHoldTransition {
                    next_hold: hold.clone(),
                    next_held_account: held_account.clone(),
                    journal,
                    replayed: true,
                });
            }
            return Err(HoldError::IdempotencyConflict { key: journal_key });
        }
        return Err(HoldError::InvalidHoldState {
            hold_id: hold.hold_id,
            state: hold.status.as_str(),
        });
    }

    if hold.status != HoldStatus::Active {
        return Err(HoldError::InvalidHoldState {
            hold_id: hold.hold_id,
            state: hold.status.as_str(),
        });
    }
    if let Some(exp) = hold.expires_at
        && now >= exp
    {
        return Err(HoldError::Expired {
            hold_id: hold.hold_id,
            expires_at: exp,
            now,
        });
    }

    let next_held = held_account
        .held()
        .checked_sub(hold.amount)
        .ok()
        .filter(|v| !v.is_negative())
        .ok_or_else(|| {
            HoldError::Corrupt(DataIntegrityError::new(
                LEDGER_ACCOUNTS_TABLE,
                "held",
                "held balance smaller than active hold amount",
            ))
        })?;
    let released_amount = hold.amount.checked_sub(capture_amount)?;

    let mut next_hold = hold.clone();
    next_hold.status = HoldStatus::Captured;
    next_hold.captured_amount = capture_amount;
    next_hold.released_amount = released_amount;
    next_hold.capture_journal_key = Some(journal_key);
    next_hold.updated_at = hold.updated_at.max(now);

    let next_held_account = held_account.with_next_held(next_held, now);

    Ok(CaptureHoldTransition {
        next_hold,
        next_held_account,
        journal,
        replayed: false,
    })
}

/// Validates and plans explicitly releasing an active hold, restoring `held` balance.
pub fn plan_release_hold(
    hold: &LedgerHold,
    held_account: &LedgerAccount,
    now: EpochMs,
) -> Result<ReleaseHoldTransition, HoldError> {
    plan_settle_unconsumed_hold(hold, held_account, HoldStatus::Released, now)
}

/// Validates and plans expiring an active hold whose `expires_at <= now`, returning reserved
/// funds back to the account's available balance.
pub fn plan_expire_due_hold(
    hold: &LedgerHold,
    held_account: &LedgerAccount,
    now: EpochMs,
) -> Result<ReleaseHoldTransition, HoldError> {
    if hold.status != HoldStatus::Active {
        return Err(HoldError::InvalidHoldState {
            hold_id: hold.hold_id,
            state: hold.status.as_str(),
        });
    }
    match hold.expires_at {
        Some(exp) if exp <= now => {
            plan_settle_unconsumed_hold(hold, held_account, HoldStatus::Expired, now)
        }
        other => Err(HoldError::NotDueForExpiry {
            hold_id: hold.hold_id,
            expires_at: other,
            now,
        }),
    }
}

fn plan_settle_unconsumed_hold(
    hold: &LedgerHold,
    held_account: &LedgerAccount,
    target_status: HoldStatus,
    now: EpochMs,
) -> Result<ReleaseHoldTransition, HoldError> {
    if hold.status != HoldStatus::Active {
        return Err(HoldError::InvalidHoldState {
            hold_id: hold.hold_id,
            state: hold.status.as_str(),
        });
    }
    if hold.account_id != held_account.account_id() {
        return Err(HoldError::Corrupt(DataIntegrityError::new(
            LEDGER_HOLDS_TABLE,
            "account_id",
            "hold does not match loaded held account",
        )));
    }
    let next_held = held_account
        .held()
        .checked_sub(hold.amount)
        .ok()
        .filter(|v| !v.is_negative())
        .ok_or_else(|| {
            HoldError::Corrupt(DataIntegrityError::new(
                LEDGER_ACCOUNTS_TABLE,
                "held",
                "held balance smaller than active hold amount",
            ))
        })?;

    let mut next_hold = hold.clone();
    next_hold.status = target_status;
    next_hold.captured_amount = LedgerAmount::ZERO;
    next_hold.released_amount = hold.amount;
    next_hold.capture_journal_key = None;
    next_hold.updated_at = hold.updated_at.max(now);

    let next_account = held_account.with_next_held(next_held, now);

    Ok(ReleaseHoldTransition {
        next_hold,
        next_account,
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use rust_decimal::Decimal;
    use svrkit_core::money::NonNegativeMinorAmount;

    use super::*;
    use crate::journal::NormalBalance;

    fn test_uuid(n: u128) -> Uuid {
        Uuid::from_u128(n)
    }

    fn wallet(balance: i64, held: i64, t: EpochMs) -> Result<LedgerAccount, DataIntegrityError> {
        LedgerAccount::try_from_persisted(
            test_uuid(1),
            CurrencyCode::CNY,
            NormalBalance::Credit,
            AccountBalancePolicy::NonNegativeAvailable,
            LedgerAmount::from_decimal(Decimal::from(balance)),
            LedgerAmount::from_decimal(Decimal::from(held)),
            1,
            t,
            t,
        )
    }

    fn revenue(t: EpochMs) -> Result<LedgerAccount, DataIntegrityError> {
        LedgerAccount::try_from_persisted(
            test_uuid(2),
            CurrencyCode::CNY,
            NormalBalance::Credit,
            AccountBalancePolicy::Unrestricted,
            LedgerAmount::ZERO,
            LedgerAmount::ZERO,
            1,
            t,
            t,
        )
    }

    #[test]
    fn hold_expiry_capture_idempotency_and_due_expiry_enforced()
    -> Result<(), Box<dyn std::error::Error>> {
        let t0 = EpochMs::from_millis(1_700_000_000_000);
        let t_exp = EpochMs::from_millis(t0.as_millis() + 60_000);
        let acct = wallet(1_000, 0, t0)?;
        let rev = revenue(t0)?;

        // expires_at <= now is rejected on place_hold.
        let bad_exp = plan_place_hold(
            &acct,
            test_uuid(10),
            "hk-bad",
            NonNegativeMinorAmount::new(200)?,
            Some(t0),
            t0,
        );
        assert!(matches!(bad_exp, Err(HoldError::InvalidExpiry { .. })));

        // Valid hold with future expiry.
        let placed = plan_place_hold(
            &acct,
            test_uuid(11),
            "hk-1",
            NonNegativeMinorAmount::new(400)?,
            Some(t_exp),
            t0,
        )?;
        assert_eq!(
            placed.next_held(),
            LedgerAmount::from_decimal(Decimal::from(400))
        );

        // Capturing at or after expires_at is rejected with HoldError::Expired!
        let expired_cap = plan_capture_hold(
            placed.hold(),
            placed.next_account(),
            &rev,
            NonNegativeMinorAmount::new(250)?,
            test_uuid(20),
            "jk-cap-exp",
            t_exp,
        );
        assert!(matches!(expired_cap, Err(HoldError::Expired { .. })));

        // Capturing before expires_at succeeds.
        let t_cap = EpochMs::from_millis(t0.as_millis() + 10_000);
        let cap = plan_capture_hold(
            placed.hold(),
            placed.next_account(),
            &rev,
            NonNegativeMinorAmount::new(250)?,
            test_uuid(21),
            "jk-cap-1",
            t_cap,
        )?;
        assert!(!cap.is_replayed());
        assert_eq!(cap.next_held(), LedgerAmount::ZERO);
        assert_eq!(cap.next_hold().status(), HoldStatus::Captured);
        assert_eq!(cap.next_hold().capture_journal_key(), Some("jk-cap-1"));
        assert_eq!(
            cap.next_hold().released_amount(),
            LedgerAmount::from_decimal(Decimal::from(150))
        );

        // Replaying capture with same journal_key and same capture_amount is idempotent!
        let replay = plan_capture_hold(
            cap.next_hold(),
            cap.next_held_account(),
            &rev,
            NonNegativeMinorAmount::new(250)?,
            test_uuid(22),
            "jk-cap-1",
            EpochMs::from_millis(t_exp.as_millis() + 5_000),
        )?;
        assert!(replay.is_replayed());
        assert_eq!(replay.next_hold(), cap.next_hold());

        // Replaying capture with same journal_key but DIFFERENT amount is IdempotencyConflict.
        let conflict = plan_capture_hold(
            cap.next_hold(),
            cap.next_held_account(),
            &rev,
            NonNegativeMinorAmount::new(300)?,
            test_uuid(23),
            "jk-cap-1",
            t_cap,
        );
        assert!(matches!(
            conflict,
            Err(HoldError::IdempotencyConflict { .. })
        ));

        // Due hold expiry returns full held funds when expires_at <= now.
        assert!(matches!(
            plan_expire_due_hold(placed.hold(), placed.next_account(), t_cap),
            Err(HoldError::NotDueForExpiry { .. })
        ));
        let expired = plan_expire_due_hold(placed.hold(), placed.next_account(), t_exp)?;
        assert_eq!(expired.next_hold().status(), HoldStatus::Expired);
        assert_eq!(expired.next_held(), LedgerAmount::ZERO);
        assert_eq!(
            expired.next_hold().released_amount(),
            LedgerAmount::from_decimal(Decimal::from(400))
        );
        Ok(())
    }

    proptest! {
        #[test]
        fn hold_balance_conservation_and_expiry_properties(
            balance in 100i64..1_000_000,
            hold_amt in 1i64..100_000,
            cap_frac in 1i64..=100,
            ttl_ms in 1i64..600_000,
            elapsed_ms in 0i64..900_000,
        ) {
            let t0 = EpochMs::from_millis(1_700_000_000_000);
            let exp = EpochMs::from_millis(t0.as_millis() + ttl_ms);
            let now = EpochMs::from_millis(t0.as_millis() + elapsed_ms);
            let acct_res = wallet(balance, 0, t0);
            let rev_res = revenue(t0);
            prop_assert!(acct_res.is_ok() && rev_res.is_ok());
            if let (Ok(acct), Ok(rev)) = (acct_res, rev_res) {
                let placed = plan_place_hold(
                    &acct,
                    test_uuid(50),
                    "hk-prop",
                    LedgerAmount::from_decimal(Decimal::from(hold_amt)),
                    Some(exp),
                    t0,
                );
                if hold_amt > balance {
                    let is_insufficient = matches!(
                        placed,
                        Err(HoldError::Journal(JournalError::InsufficientAvailableFunds { .. }))
                    );
                    prop_assert!(is_insufficient);
                } else {
                    prop_assert!(placed.is_ok());
                    if let Ok(placed) = placed {
                        prop_assert_eq!(
                            placed.next_account().available().as_decimal(),
                            Decimal::from(balance - hold_amt)
                        );
                        let cap_amt = ((hold_amt * cap_frac) / 100).max(1);
                        let cap = plan_capture_hold(
                            placed.hold(),
                            placed.next_account(),
                            &rev,
                            LedgerAmount::from_decimal(Decimal::from(cap_amt)),
                            test_uuid(51),
                            "jk-prop",
                            now,
                        );
                        if now >= exp {
                            let is_expired = matches!(cap, Err(HoldError::Expired { .. }));
                            prop_assert!(is_expired);
                            let expired = plan_expire_due_hold(placed.hold(), placed.next_account(), now);
                            prop_assert!(expired.is_ok());
                            if let Ok(expired) = expired {
                                prop_assert_eq!(expired.next_held(), LedgerAmount::ZERO);
                                prop_assert_eq!(
                                    expired.next_account().available().as_decimal(),
                                    Decimal::from(balance)
                                );
                            }
                        } else {
                            prop_assert!(cap.is_ok());
                            if let Ok(cap) = cap {
                                prop_assert_eq!(cap.next_held(), LedgerAmount::ZERO);
                                prop_assert_eq!(
                                    cap.next_hold().captured_amount().as_decimal()
                                        + cap.next_hold().released_amount().as_decimal(),
                                    Decimal::from(hold_amt)
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}
