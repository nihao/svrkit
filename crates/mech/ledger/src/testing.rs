//! In-memory reference [`LedgerStore`] and shared backend-agnostic contract suite.

use std::collections::BTreeMap;
use std::sync::Mutex;

use svrkit_core::EpochMs;
use svrkit_core::money::NonNegativeMinorAmount;

use crate::port::{LedgerStore, LedgerStoreError};
use crate::pure::{
    JournalDraft, LedgerAccount, LedgerError, LedgerHold, NewLedgerAccount, PostJournalOutcome,
    PostedJournal, ValidatedJournal, build_reversal_draft, plan_capture_hold, plan_place_hold,
    plan_release_hold, validate_journal,
};

#[derive(Debug, Default)]
struct MemoryLedgerState {
    accounts: BTreeMap<String, LedgerAccount>,
    journals: BTreeMap<String, PostedJournal>,
    journals_by_key: BTreeMap<String, (String, String)>, // key -> (journal_id, sha256)
    reversals: BTreeMap<String, (String, String)>,       // orig_id -> (rev_id, rev_key)
    holds: BTreeMap<String, LedgerHold>,
    holds_by_key: BTreeMap<String, String>,
}

/// Thread-safe in-memory reference implementation of [`LedgerStore`].
#[derive(Debug, Default)]
pub struct MemoryLedgerStore {
    state: Mutex<MemoryLedgerState>,
}

impl MemoryLedgerStore {
    /// Creates an empty [`MemoryLedgerStore`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, MemoryLedgerState>, LedgerStoreError> {
        self.state
            .lock()
            .map_err(|_| LedgerStoreError::internal("in-memory ledger store mutex poisoned"))
    }
}

fn post_validated_in_memory(
    guard: &mut MemoryLedgerState,
    validated: &ValidatedJournal,
) -> Result<PostJournalOutcome, LedgerStoreError> {
    let draft = validated.draft();
    if let Some((existing_id, existing_sha)) = guard.journals_by_key.get(&draft.journal_key) {
        if existing_sha == validated.payload_sha256() {
            let replayed = guard
                .journals
                .get(existing_id)
                .cloned()
                .ok_or_else(|| LedgerStoreError::internal("missing replayed journal"))?;
            return Ok(PostJournalOutcome::Replayed(replayed));
        }
        return Err(LedgerStoreError::Ledger(LedgerError::IdempotencyConflict {
            key: draft.journal_key.clone(),
        }));
    }

    let mut accounts = BTreeMap::new();
    for id in validated.locked_account_ids() {
        if let Some(acct) = guard.accounts.get(id) {
            accounts.insert(id.clone(), acct.clone());
        }
    }
    let updates = validated.compute_account_updates(&accounts)?;
    for (account_id, new_balance_minor) in updates {
        if let Some(target) = guard.accounts.get_mut(&account_id) {
            target.balance_minor = new_balance_minor;
            target.version = target.version.saturating_add(1);
            target.updated_at = draft.occurred_at;
        }
    }

    let posted = PostedJournal {
        journal_id: draft.journal_id.clone(),
        journal_key: draft.journal_key.clone(),
        currency: draft.currency,
        lines: draft.lines.clone(),
        reverses_journal_id: draft.reverses_journal_id.clone(),
        metadata: draft.metadata.clone(),
        occurred_at: draft.occurred_at,
    };
    guard
        .journals
        .insert(posted.journal_id.clone(), posted.clone());
    guard.journals_by_key.insert(
        posted.journal_key.clone(),
        (
            posted.journal_id.clone(),
            validated.payload_sha256().to_owned(),
        ),
    );
    if let Some(orig_id) = &posted.reverses_journal_id {
        guard.reversals.insert(
            orig_id.clone(),
            (posted.journal_id.clone(), posted.journal_key.clone()),
        );
    }
    Ok(PostJournalOutcome::Posted(posted))
}

impl LedgerStore for MemoryLedgerStore {
    async fn create_account(
        &self,
        spec: &NewLedgerAccount,
        now: EpochMs,
    ) -> Result<LedgerAccount, LedgerStoreError> {
        let mut guard = self.lock()?;
        if guard.accounts.contains_key(&spec.account_id) {
            return Err(LedgerStoreError::Ledger(
                LedgerError::AccountAlreadyExists {
                    account_id: spec.account_id.clone(),
                },
            ));
        }
        let acct = LedgerAccount {
            account_id: spec.account_id.clone(),
            currency: spec.currency,
            normal_balance: spec.normal_balance,
            balance_policy: spec.balance_policy,
            balance_minor: 0,
            held_minor: 0,
            version: 1,
            created_at: now,
            updated_at: now,
        };
        guard.accounts.insert(acct.account_id.clone(), acct.clone());
        Ok(acct)
    }

    async fn load_account(
        &self,
        account_id: &str,
    ) -> Result<Option<LedgerAccount>, LedgerStoreError> {
        let guard = self.lock()?;
        Ok(guard.accounts.get(account_id).cloned())
    }

    async fn load_journal(
        &self,
        journal_id: &str,
    ) -> Result<Option<PostedJournal>, LedgerStoreError> {
        let guard = self.lock()?;
        Ok(guard.journals.get(journal_id).cloned())
    }

    async fn post_journal(
        &self,
        draft: &JournalDraft,
    ) -> Result<PostJournalOutcome, LedgerStoreError> {
        let validated = validate_journal(draft)?;
        let mut guard = self.lock()?;
        post_validated_in_memory(&mut guard, &validated)
    }

    async fn reverse_journal(
        &self,
        original_journal_id: &str,
        reversal_id: &str,
        reversal_key: &str,
        now: EpochMs,
    ) -> Result<PostJournalOutcome, LedgerStoreError> {
        let mut guard = self.lock()?;
        let Some(original) = guard.journals.get(original_journal_id).cloned() else {
            return Err(LedgerStoreError::Ledger(LedgerError::JournalNotFound {
                journal_id: original_journal_id.to_owned(),
            }));
        };
        if let Some((rev_id, existing_key)) = guard.reversals.get(original_journal_id) {
            if existing_key == reversal_key {
                let replayed = guard
                    .journals
                    .get(rev_id)
                    .cloned()
                    .ok_or_else(|| LedgerStoreError::internal("missing reversal journal"))?;
                return Ok(PostJournalOutcome::Replayed(replayed));
            }
            return Err(LedgerStoreError::Ledger(
                LedgerError::JournalAlreadyReversed {
                    journal_id: original_journal_id.to_owned(),
                },
            ));
        }
        let rev_draft = build_reversal_draft(&original, reversal_id, reversal_key, now)?;
        let validated = validate_journal(&rev_draft)?;
        post_validated_in_memory(&mut guard, &validated)
    }

    async fn place_hold(
        &self,
        account_id: &str,
        hold_id: &str,
        hold_key: &str,
        amount: NonNegativeMinorAmount,
        expires_at: Option<EpochMs>,
        now: EpochMs,
    ) -> Result<LedgerHold, LedgerStoreError> {
        let mut guard = self.lock()?;
        if let Some(existing_id) = guard.holds_by_key.get(hold_key) {
            let existing = guard
                .holds
                .get(existing_id)
                .cloned()
                .ok_or_else(|| LedgerStoreError::internal("missing existing hold"))?;
            if existing.account_id == account_id && existing.amount == amount {
                return Ok(existing);
            }
            return Err(LedgerStoreError::Ledger(LedgerError::IdempotencyConflict {
                key: hold_key.to_owned(),
            }));
        }
        let acct = guard.accounts.get(account_id).cloned().ok_or_else(|| {
            LedgerStoreError::Ledger(LedgerError::AccountNotFound {
                account_id: account_id.to_owned(),
            })
        })?;
        let plan = plan_place_hold(&acct, hold_id, hold_key, amount, expires_at, now)?;
        if let Some(target) = guard.accounts.get_mut(account_id) {
            target.held_minor = plan.next_held_minor;
            target.version = target.version.saturating_add(1);
            target.updated_at = now;
        }
        guard
            .holds_by_key
            .insert(hold_key.to_owned(), plan.hold.hold_id.clone());
        guard
            .holds
            .insert(plan.hold.hold_id.clone(), plan.hold.clone());
        Ok(plan.hold)
    }

    async fn capture_hold(
        &self,
        hold_id: &str,
        capture_amount: NonNegativeMinorAmount,
        counter_account_id: &str,
        journal_id: &str,
        journal_key: &str,
        now: EpochMs,
    ) -> Result<(LedgerHold, PostedJournal), LedgerStoreError> {
        let mut guard = self.lock()?;
        let hold = guard.holds.get(hold_id).cloned().ok_or_else(|| {
            LedgerStoreError::Ledger(LedgerError::HoldNotFound {
                hold_id: hold_id.to_owned(),
            })
        })?;
        let held_account = guard
            .accounts
            .get(&hold.account_id)
            .cloned()
            .ok_or_else(|| {
                LedgerStoreError::Ledger(LedgerError::AccountNotFound {
                    account_id: hold.account_id.clone(),
                })
            })?;
        let counter_account = guard
            .accounts
            .get(counter_account_id)
            .cloned()
            .ok_or_else(|| {
                LedgerStoreError::Ledger(LedgerError::AccountNotFound {
                    account_id: counter_account_id.to_owned(),
                })
            })?;
        let plan = plan_capture_hold(
            &hold,
            &held_account,
            &counter_account,
            capture_amount,
            journal_id,
            journal_key,
            now,
        )?;
        if let Some(target) = guard.accounts.get_mut(&hold.account_id) {
            target.held_minor = plan.next_held_minor;
            target.version = target.version.saturating_add(1);
            target.updated_at = now;
        }
        let posted = post_validated_in_memory(&mut guard, &plan.journal)?;
        guard
            .holds
            .insert(plan.next_hold.hold_id.clone(), plan.next_hold.clone());
        Ok((plan.next_hold, posted.journal().clone()))
    }

    async fn release_hold(
        &self,
        hold_id: &str,
        as_expired: bool,
        now: EpochMs,
    ) -> Result<LedgerHold, LedgerStoreError> {
        let mut guard = self.lock()?;
        let hold = guard.holds.get(hold_id).cloned().ok_or_else(|| {
            LedgerStoreError::Ledger(LedgerError::HoldNotFound {
                hold_id: hold_id.to_owned(),
            })
        })?;
        let held_account = guard
            .accounts
            .get(&hold.account_id)
            .cloned()
            .ok_or_else(|| {
                LedgerStoreError::Ledger(LedgerError::AccountNotFound {
                    account_id: hold.account_id.clone(),
                })
            })?;
        let plan = plan_release_hold(&hold, &held_account, as_expired, now)?;
        if let Some(target) = guard.accounts.get_mut(&hold.account_id) {
            target.held_minor = plan.next_held_minor;
            target.version = target.version.saturating_add(1);
            target.updated_at = now;
        }
        guard
            .holds
            .insert(plan.next_hold.hold_id.clone(), plan.next_hold.clone());
        Ok(plan.next_hold)
    }
}

/// Shared contract suite executed against memory, SQLite, and PostgreSQL [`LedgerStore`]
/// implementations.
pub mod contract {
    use core::fmt;

    use svrkit_core::EpochMs;
    use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};

    use crate::port::LedgerStore;
    use crate::pure::{
        AccountBalancePolicy, JournalDraft, NewLedgerAccount, NormalBalance, PostingLine,
    };

    fn check(cond: bool, msg: impl Into<String>) -> Result<(), String> {
        if cond { Ok(()) } else { Err(msg.into()) }
    }

    fn check_eq<T: PartialEq + fmt::Debug>(a: &T, b: &T, ctx: &str) -> Result<(), String> {
        if a == b {
            Ok(())
        } else {
            Err(format!("{ctx}: expected {b:?}, got {a:?}"))
        }
    }

    /// Runs the shared double-entry ledger contract (account creation, balanced posting + replay,
    /// hold placement/partial capture, immutable reversal, and exact balance conservation).
    pub async fn run_ledger_contract<S: LedgerStore>(store: &S) -> Result<(), String> {
        let t0 = EpochMs::from_millis(1_700_000_000_000);
        let cash = NewLedgerAccount::new(
            "cash:clearing",
            CurrencyCode::CNY,
            NormalBalance::Debit,
            AccountBalancePolicy::Unrestricted,
        )
        .map_err(|e| e.to_string())?;
        let wallet = NewLedgerAccount::new(
            "wallet:contract",
            CurrencyCode::CNY,
            NormalBalance::Credit,
            AccountBalancePolicy::NonNegativeAvailable,
        )
        .map_err(|e| e.to_string())?;
        let rev = NewLedgerAccount::new(
            "rev:contract",
            CurrencyCode::CNY,
            NormalBalance::Credit,
            AccountBalancePolicy::Unrestricted,
        )
        .map_err(|e| e.to_string())?;

        store
            .create_account(&cash, t0)
            .await
            .map_err(|e| format!("create cash failed: {e}"))?;
        store
            .create_account(&wallet, t0)
            .await
            .map_err(|e| format!("create wallet failed: {e}"))?;
        store
            .create_account(&rev, t0)
            .await
            .map_err(|e| format!("create rev failed: {e}"))?;

        let amt_1000 = NonNegativeMinorAmount::new(1_000).map_err(|e| e.to_string())?;
        let fund = JournalDraft::new(
            "j-fund-contract",
            "jk-fund-contract",
            CurrencyCode::CNY,
            vec![
                PostingLine::debit("cash:clearing", amt_1000).map_err(|e| e.to_string())?,
                PostingLine::credit("wallet:contract", amt_1000).map_err(|e| e.to_string())?,
            ],
            t0,
        );
        let first = store
            .post_journal(&fund)
            .await
            .map_err(|e| format!("post fund failed: {e}"))?;
        check(!first.is_replayed(), "initial post must not be replayed")?;
        let replay = store
            .post_journal(&fund)
            .await
            .map_err(|e| format!("replay fund failed: {e}"))?;
        check(replay.is_replayed(), "identical retry must replay")?;

        let amt_600 = NonNegativeMinorAmount::new(600).map_err(|e| e.to_string())?;
        let amt_400 = NonNegativeMinorAmount::new(400).map_err(|e| e.to_string())?;
        store
            .place_hold(
                "wallet:contract",
                "h-contract-1",
                "hk-contract-1",
                amt_600,
                None,
                t0,
            )
            .await
            .map_err(|e| format!("place_hold failed: {e}"))?;

        let (captured, cap_journal) = store
            .capture_hold(
                "h-contract-1",
                amt_400,
                "rev:contract",
                "j-cap-contract",
                "jk-cap-contract",
                t0.saturating_add(1_000),
            )
            .await
            .map_err(|e| format!("capture_hold failed: {e}"))?;
        check_eq(&captured.captured_minor, &400, "captured minor")?;
        check_eq(&captured.released_minor, &200, "released minor")?;
        check_eq(
            &cap_journal.journal_id,
            &"j-cap-contract".to_owned(),
            "capture journal id",
        )?;

        let rev_out = store
            .reverse_journal(
                "j-cap-contract",
                "j-rev-contract",
                "jk-rev-contract",
                t0.saturating_add(2_000),
            )
            .await
            .map_err(|e| format!("reverse_journal failed: {e}"))?;
        check(
            !rev_out.is_replayed(),
            "initial reversal must not be replayed",
        )?;

        let w = store
            .load_account("wallet:contract")
            .await
            .map_err(|e| format!("load wallet failed: {e}"))?
            .ok_or_else(|| "wallet missing".to_owned())?;
        let r = store
            .load_account("rev:contract")
            .await
            .map_err(|e| format!("load rev failed: {e}"))?
            .ok_or_else(|| "rev missing".to_owned())?;
        check_eq(&w.balance_minor, &1_000, "wallet restored balance")?;
        check_eq(&w.held_minor, &0, "wallet restored held")?;
        check_eq(&r.balance_minor, &0, "revenue reversed to 0")?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use core::future::Future;
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};

    use super::{MemoryLedgerStore, contract};

    fn block_on_ready<F: Future>(future: F) -> F::Output {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut future = pin!(future);
        loop {
            if let Poll::Ready(out) = future.as_mut().poll(&mut cx) {
                return out;
            }
        }
    }

    #[test]
    fn memory_ledger_store_passes_shared_contract() {
        let store = MemoryLedgerStore::new();
        block_on_ready(contract::run_ledger_contract(&store))
            .expect("memory ledger store must pass shared contract");
    }
}
