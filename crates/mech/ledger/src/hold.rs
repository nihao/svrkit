//! Pure `Hold -> Capture / Release` reservation lifecycle planning and invariants.

use serde::{Deserialize, Serialize};
use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};
use svrkit_core::{DataIntegrityError, EpochMs};

use crate::journal::{
    AccountBalancePolicy, JournalDraft, LEDGER_ACCOUNTS_TABLE, LedgerAccount, LedgerError,
    PostingLine, ValidatedJournal, validate_id, validate_journal,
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

#[derive(Deserialize)]
struct RawLedgerHold {
    hold_id: String,
    hold_key: String,
    account_id: String,
    currency: CurrencyCode,
    amount: NonNegativeMinorAmount,
    captured_minor: i64,
    released_minor: i64,
    status: HoldStatus,
    expires_at: Option<EpochMs>,
    created_at: EpochMs,
    updated_at: EpochMs,
}

/// Persisted funds reservation hold on a single ledger account with compile-time conservation
/// invariants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawLedgerHold")]
pub struct LedgerHold {
    hold_id: String,
    hold_key: String,
    account_id: String,
    currency: CurrencyCode,
    amount: NonNegativeMinorAmount,
    captured_minor: i64,
    released_minor: i64,
    status: HoldStatus,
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
            raw.captured_minor,
            raw.released_minor,
            raw.status,
            raw.expires_at,
            raw.created_at,
            raw.updated_at,
        )
    }
}

impl LedgerHold {
    /// Checked hydration boundary verifying all structural and conservation invariants.
    #[expect(
        clippy::too_many_arguments,
        reason = "1:1 persisted row hydration matching ledger_holds schema"
    )]
    pub fn try_from_persisted(
        hold_id: String,
        hold_key: String,
        account_id: String,
        currency: CurrencyCode,
        amount: NonNegativeMinorAmount,
        captured_minor: i64,
        released_minor: i64,
        status: HoldStatus,
        expires_at: Option<EpochMs>,
        created_at: EpochMs,
        updated_at: EpochMs,
    ) -> Result<Self, DataIntegrityError> {
        if validate_id(&hold_id, "hold_id").is_err()
            || validate_id(&hold_key, "hold_key").is_err()
            || validate_id(&account_id, "account_id").is_err()
        {
            return Err(DataIntegrityError::new(
                LEDGER_HOLDS_TABLE,
                "hold_id",
                "invalid persisted hold identifier",
            ));
        }
        let amt = amount.as_i64();
        if amt <= 0 {
            return Err(DataIntegrityError::new(
                LEDGER_HOLDS_TABLE,
                "amount_minor",
                "hold amount must be strictly positive",
            ));
        }
        if captured_minor < 0 || released_minor < 0 {
            return Err(DataIntegrityError::new(
                LEDGER_HOLDS_TABLE,
                "captured_minor",
                "negative captured_minor or released_minor",
            ));
        }
        let settled = captured_minor.checked_add(released_minor).ok_or_else(|| {
            DataIntegrityError::new(
                LEDGER_HOLDS_TABLE,
                "captured_minor",
                "hold settled sum overflow",
            )
        })?;
        match status {
            HoldStatus::Active => {
                if settled != 0 {
                    return Err(DataIntegrityError::new(
                        LEDGER_HOLDS_TABLE,
                        "status",
                        "active hold has non-zero settled amounts",
                    ));
                }
            }
            HoldStatus::Captured => {
                if captured_minor <= 0 || settled != amt {
                    return Err(DataIntegrityError::new(
                        LEDGER_HOLDS_TABLE,
                        "captured_minor",
                        "captured hold does not conserve amount_minor",
                    ));
                }
            }
            HoldStatus::Released | HoldStatus::Expired => {
                if captured_minor != 0 || released_minor != amt {
                    return Err(DataIntegrityError::new(
                        LEDGER_HOLDS_TABLE,
                        "released_minor",
                        "released/expired hold does not conserve amount_minor",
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
            captured_minor,
            released_minor,
            status,
            expires_at,
            created_at,
            updated_at,
        })
    }

    #[must_use]
    pub fn hold_id(&self) -> &str {
        &self.hold_id
    }

    #[must_use]
    pub fn hold_key(&self) -> &str {
        &self.hold_key
    }

    #[must_use]
    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    #[must_use]
    pub const fn currency(&self) -> CurrencyCode {
        self.currency
    }

    #[must_use]
    pub const fn amount(&self) -> NonNegativeMinorAmount {
        self.amount
    }

    #[must_use]
    pub const fn captured_minor(&self) -> i64 {
        self.captured_minor
    }

    #[must_use]
    pub const fn released_minor(&self) -> i64 {
        self.released_minor
    }

    #[must_use]
    pub const fn status(&self) -> HoldStatus {
        self.status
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
}

/// Pure plan produced by [`plan_place_hold`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaceHoldPlan {
    pub hold: LedgerHold,
    pub next_held_minor: i64,
}

/// Pure plan produced by [`plan_capture_hold`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureHoldPlan {
    pub next_hold: LedgerHold,
    pub next_held_minor: i64,
    pub journal: ValidatedJournal,
}

/// Pure plan produced by [`plan_release_hold`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseHoldPlan {
    pub next_hold: LedgerHold,
    pub next_held_minor: i64,
}

/// Validates and plans placing a new hold on `account`.
pub fn plan_place_hold(
    account: &LedgerAccount,
    hold_id: impl Into<String>,
    hold_key: impl Into<String>,
    amount: NonNegativeMinorAmount,
    expires_at: Option<EpochMs>,
    now: EpochMs,
) -> Result<PlaceHoldPlan, LedgerError> {
    let hold_id = hold_id.into();
    let hold_key = hold_key.into();
    validate_id(&hold_id, "hold_id")?;
    validate_id(&hold_key, "hold_key")?;
    if amount.is_zero() {
        return Err(LedgerError::ZeroAmount);
    }

    let available = account.available_minor();
    if account.balance_policy() == AccountBalancePolicy::NonNegativeAvailable
        && available < amount.as_i64()
    {
        return Err(LedgerError::InsufficientAvailableFunds {
            account_id: account.account_id().to_owned(),
        });
    }

    let next_held_minor = account
        .held_minor()
        .checked_add(amount.as_i64())
        .ok_or(LedgerError::ArithmeticOverflow)?;

    Ok(PlaceHoldPlan {
        hold: LedgerHold {
            hold_id,
            hold_key,
            account_id: account.account_id().to_owned(),
            currency: account.currency(),
            amount,
            captured_minor: 0,
            released_minor: 0,
            status: HoldStatus::Active,
            expires_at,
            created_at: now,
            updated_at: now,
        },
        next_held_minor,
    })
}

/// Validates and plans capturing `capture_amount` (`0 < capture_amount <= hold.amount`) from an
/// active hold into `counter_account`, releasing any uncaptured remainder automatically.
pub fn plan_capture_hold(
    hold: &LedgerHold,
    held_account: &LedgerAccount,
    counter_account: &LedgerAccount,
    capture_amount: NonNegativeMinorAmount,
    journal_id: impl Into<String>,
    journal_key: impl Into<String>,
    now: EpochMs,
) -> Result<CaptureHoldPlan, LedgerError> {
    if hold.status != HoldStatus::Active {
        return Err(LedgerError::InvalidHoldState {
            hold_id: hold.hold_id.clone(),
            state: hold.status.as_str(),
        });
    }
    if hold.account_id != held_account.account_id() || hold.currency != held_account.currency() {
        return Err(LedgerError::Corrupt(DataIntegrityError::new(
            LEDGER_HOLDS_TABLE,
            "account_id",
            "hold does not match loaded held account",
        )));
    }
    if counter_account.account_id() == held_account.account_id() {
        return Err(LedgerError::SameCounterAccount {
            account_id: counter_account.account_id().to_owned(),
        });
    }
    if counter_account.currency() != hold.currency {
        return Err(LedgerError::CurrencyMismatch {
            account_id: counter_account.account_id().to_owned(),
            expected: hold.currency,
            actual: counter_account.currency(),
        });
    }
    if capture_amount.is_zero() {
        return Err(LedgerError::ZeroAmount);
    }
    if capture_amount.as_i64() > hold.amount.as_i64() {
        return Err(LedgerError::CaptureExceedsHold {
            capture_minor: capture_amount.as_i64(),
            hold_minor: hold.amount.as_i64(),
        });
    }
    let next_held_minor = held_account
        .held_minor()
        .checked_sub(hold.amount.as_i64())
        .filter(|&v| v >= 0)
        .ok_or_else(|| {
            LedgerError::Corrupt(DataIntegrityError::new(
                LEDGER_ACCOUNTS_TABLE,
                "held_minor",
                "held_minor smaller than active hold amount",
            ))
        })?;

    let released_minor = hold.amount.as_i64() - capture_amount.as_i64();
    let held_line_dir = held_account.normal_balance().decrease_direction();
    let counter_line_dir = held_line_dir.opposite();

    let draft = JournalDraft::new(
        journal_id,
        journal_key,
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
    )
    .with_metadata(serde_json::json!({ "hold_id": hold.hold_id }));
    let journal = validate_journal(&draft)?;

    let mut next_hold = hold.clone();
    next_hold.status = HoldStatus::Captured;
    next_hold.captured_minor = capture_amount.as_i64();
    next_hold.released_minor = released_minor;
    next_hold.updated_at = now;

    Ok(CaptureHoldPlan {
        next_hold,
        next_held_minor,
        journal,
    })
}

/// Validates and plans releasing (or expiring) an active hold, restoring `held_minor`.
pub fn plan_release_hold(
    hold: &LedgerHold,
    held_account: &LedgerAccount,
    as_expired: bool,
    now: EpochMs,
) -> Result<ReleaseHoldPlan, LedgerError> {
    if hold.status != HoldStatus::Active {
        return Err(LedgerError::InvalidHoldState {
            hold_id: hold.hold_id.clone(),
            state: hold.status.as_str(),
        });
    }
    if hold.account_id != held_account.account_id() {
        return Err(LedgerError::Corrupt(DataIntegrityError::new(
            LEDGER_HOLDS_TABLE,
            "account_id",
            "hold does not match loaded held account",
        )));
    }
    let next_held_minor = held_account
        .held_minor()
        .checked_sub(hold.amount.as_i64())
        .filter(|&v| v >= 0)
        .ok_or_else(|| {
            LedgerError::Corrupt(DataIntegrityError::new(
                LEDGER_ACCOUNTS_TABLE,
                "held_minor",
                "held_minor smaller than active hold amount",
            ))
        })?;

    let mut next_hold = hold.clone();
    next_hold.status = if as_expired {
        HoldStatus::Expired
    } else {
        HoldStatus::Released
    };
    next_hold.captured_minor = 0;
    next_hold.released_minor = hold.amount.as_i64();
    next_hold.updated_at = now;

    Ok(ReleaseHoldPlan {
        next_hold,
        next_held_minor,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::journal::NormalBalance;

    fn wallet(balance: i64, held: i64) -> LedgerAccount {
        LedgerAccount::try_from_persisted(
            "user:1".to_owned(),
            CurrencyCode::CNY,
            NormalBalance::Credit,
            AccountBalancePolicy::NonNegativeAvailable,
            balance,
            held,
            1,
            EpochMs::from_millis(1_700_000_000_000),
            EpochMs::from_millis(1_700_000_000_000),
        )
        .expect("wallet")
    }

    fn revenue() -> LedgerAccount {
        LedgerAccount::try_from_persisted(
            "rev:platform".to_owned(),
            CurrencyCode::CNY,
            NormalBalance::Credit,
            AccountBalancePolicy::Unrestricted,
            0,
            0,
            1,
            EpochMs::from_millis(1_700_000_000_000),
            EpochMs::from_millis(1_700_000_000_000),
        )
        .expect("revenue")
    }

    #[test]
    fn hold_partial_capture_and_release_preserve_invariants() {
        let now = EpochMs::from_millis(1_700_000_000_000);
        let acct = wallet(1_000, 0);
        let placed = plan_place_hold(
            &acct,
            "hold-1",
            "hk-1",
            NonNegativeMinorAmount::new(400).expect("400"),
            None,
            now,
        )
        .expect("place");
        assert_eq!(placed.next_held_minor, 400);

        let held_acct = wallet(1_000, placed.next_held_minor);
        let rev = revenue();
        let cap = plan_capture_hold(
            &placed.hold,
            &held_acct,
            &rev,
            NonNegativeMinorAmount::new(250).expect("250"),
            "j-cap-1",
            "jk-cap-1",
            EpochMs::from_millis(now.as_millis() + 1_000),
        )
        .expect("capture");
        assert_eq!(cap.next_held_minor, 0);
        assert_eq!(cap.next_hold.status, HoldStatus::Captured);
        assert_eq!(cap.next_hold.captured_minor, 250);
        assert_eq!(cap.next_hold.released_minor, 150);
        assert_eq!(cap.journal.total_minor(), 250);

        // Over-capture is rejected.
        let over = plan_capture_hold(
            &placed.hold,
            &held_acct,
            &rev,
            NonNegativeMinorAmount::new(401).expect("401"),
            "j-cap-2",
            "jk-cap-2",
            now,
        );
        assert!(matches!(over, Err(LedgerError::CaptureExceedsHold { .. })));

        // Corrupt held_minor < hold.amount short-circuits to DataIntegrityError.
        let corrupt_acct = wallet(1_000, 100);
        let rel = plan_release_hold(&placed.hold, &corrupt_acct, false, now);
        assert!(matches!(rel, Err(LedgerError::Corrupt(_))));
    }
}
