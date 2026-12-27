//! Pure, deterministic, memory-bounded [`SortedRecords`] merge-join reconciliation kernel
//! supporting bidirectional **payment** AND **refund** reconciliation with zero `BTreeMap`
//! copies of input records (100% private fields).

use core::cmp::Ordering;

use serde::{Deserialize, Serialize};
use svrkit_core::ApplicationError;
use svrkit_core::money::CurrencyCode;

use crate::intent::{PaymentStatus, ProviderChargeStatus, ProviderRefundStatus, RefundStatus};

/// Key extraction contract for strictly ascending [`SortedRecords`] merge-join reconciliation.
pub trait ReconciliationKey {
    fn reconciliation_key(&self) -> &str;
}

/// Validation errors returned when constructing [`SortedRecords`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReconciliationError {
    #[error("reconciliation input is not strictly sorted in ascending key order at `{key}`")]
    UnsortedInput { key: String },
    #[error("duplicate reconciliation key `{key}`")]
    DuplicateKey { key: String },
}

impl From<ReconciliationError> for ApplicationError {
    fn from(err: ReconciliationError) -> Self {
        Self::bad_request("INVALID_RECONCILIATION_INPUT", err.to_string())
    }
}

/// Compile-time witness that a slice/vec of records is strictly sorted in ascending
/// [`ReconciliationKey`] order with zero duplicate keys, enabling O(1)-extra-space merge-join
/// without building unbounded `BTreeMap` copies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SortedRecords<T> {
    records: Vec<T>,
}

impl<T: ReconciliationKey> SortedRecords<T> {
    /// Validates in O(N) time and O(1) extra space that `records` is strictly ascending by key.
    pub fn try_new(records: Vec<T>) -> Result<Self, ReconciliationError> {
        let mut prev_key: Option<&str> = None;
        for rec in &records {
            let key = rec.reconciliation_key();
            if let Some(prev) = prev_key {
                match prev.cmp(key) {
                    Ordering::Less => {}
                    Ordering::Equal => {
                        return Err(ReconciliationError::DuplicateKey {
                            key: key.to_owned(),
                        });
                    }
                    Ordering::Greater => {
                        return Err(ReconciliationError::UnsortedInput {
                            key: key.to_owned(),
                        });
                    }
                }
            }
            prev_key = Some(key);
        }
        Ok(Self { records })
    }

    /// Sorts `records` in-place by key and rejects duplicate keys without allocating a map.
    pub fn from_unsorted(mut records: Vec<T>) -> Result<Self, ReconciliationError> {
        records.sort_by(|a, b| a.reconciliation_key().cmp(b.reconciliation_key()));
        Self::try_new(records)
    }

    #[must_use]
    pub fn as_slice(&self) -> &[T] {
        &self.records
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}

/// Local payment settlement record fed into [`reconcile_payments`] (100% private fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalPaymentRecord {
    merchant_trade_no: String,
    currency: CurrencyCode,
    amount_minor: i64,
    status: PaymentStatus,
}

impl LocalPaymentRecord {
    #[must_use]
    pub fn new(
        merchant_trade_no: impl Into<String>,
        currency: CurrencyCode,
        amount_minor: i64,
        status: PaymentStatus,
    ) -> Self {
        Self {
            merchant_trade_no: merchant_trade_no.into(),
            currency,
            amount_minor,
            status,
        }
    }

    #[must_use]
    pub fn merchant_trade_no(&self) -> &str {
        &self.merchant_trade_no
    }

    #[must_use]
    pub const fn currency(&self) -> CurrencyCode {
        self.currency
    }

    #[must_use]
    pub const fn amount_minor(&self) -> i64 {
        self.amount_minor
    }

    #[must_use]
    pub const fn status(&self) -> PaymentStatus {
        self.status
    }
}

impl ReconciliationKey for LocalPaymentRecord {
    fn reconciliation_key(&self) -> &str {
        &self.merchant_trade_no
    }
}

/// External provider payment statement record fed into [`reconcile_payments`] (100% private fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderPaymentRecord {
    merchant_trade_no: String,
    provider_trade_no: Option<String>,
    currency: CurrencyCode,
    amount_minor: i64,
    status: ProviderChargeStatus,
}

impl ProviderPaymentRecord {
    #[must_use]
    pub fn new(
        merchant_trade_no: impl Into<String>,
        provider_trade_no: Option<String>,
        currency: CurrencyCode,
        amount_minor: i64,
        status: ProviderChargeStatus,
    ) -> Self {
        Self {
            merchant_trade_no: merchant_trade_no.into(),
            provider_trade_no,
            currency,
            amount_minor,
            status,
        }
    }

    #[must_use]
    pub fn merchant_trade_no(&self) -> &str {
        &self.merchant_trade_no
    }

    #[must_use]
    pub fn provider_trade_no(&self) -> Option<&str> {
        self.provider_trade_no.as_deref()
    }

    #[must_use]
    pub const fn currency(&self) -> CurrencyCode {
        self.currency
    }

    #[must_use]
    pub const fn amount_minor(&self) -> i64 {
        self.amount_minor
    }

    #[must_use]
    pub const fn status(&self) -> ProviderChargeStatus {
        self.status
    }
}

impl ReconciliationKey for ProviderPaymentRecord {
    fn reconciliation_key(&self) -> &str {
        &self.merchant_trade_no
    }
}

/// Local refund settlement record fed into [`reconcile_refunds`] (100% private fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalRefundRecord {
    merchant_refund_no: String,
    merchant_trade_no: String,
    currency: CurrencyCode,
    amount_minor: i64,
    status: RefundStatus,
}

impl LocalRefundRecord {
    #[must_use]
    pub fn new(
        merchant_refund_no: impl Into<String>,
        merchant_trade_no: impl Into<String>,
        currency: CurrencyCode,
        amount_minor: i64,
        status: RefundStatus,
    ) -> Self {
        Self {
            merchant_refund_no: merchant_refund_no.into(),
            merchant_trade_no: merchant_trade_no.into(),
            currency,
            amount_minor,
            status,
        }
    }

    #[must_use]
    pub fn merchant_refund_no(&self) -> &str {
        &self.merchant_refund_no
    }

    #[must_use]
    pub fn merchant_trade_no(&self) -> &str {
        &self.merchant_trade_no
    }

    #[must_use]
    pub const fn currency(&self) -> CurrencyCode {
        self.currency
    }

    #[must_use]
    pub const fn amount_minor(&self) -> i64 {
        self.amount_minor
    }

    #[must_use]
    pub const fn status(&self) -> RefundStatus {
        self.status
    }
}

impl ReconciliationKey for LocalRefundRecord {
    fn reconciliation_key(&self) -> &str {
        &self.merchant_refund_no
    }
}

/// External provider refund statement record fed into [`reconcile_refunds`] (100% private fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderRefundRecord {
    merchant_refund_no: String,
    merchant_trade_no: String,
    provider_refund_no: Option<String>,
    currency: CurrencyCode,
    amount_minor: i64,
    status: ProviderRefundStatus,
}

impl ProviderRefundRecord {
    #[must_use]
    pub fn new(
        merchant_refund_no: impl Into<String>,
        merchant_trade_no: impl Into<String>,
        provider_refund_no: Option<String>,
        currency: CurrencyCode,
        amount_minor: i64,
        status: ProviderRefundStatus,
    ) -> Self {
        Self {
            merchant_refund_no: merchant_refund_no.into(),
            merchant_trade_no: merchant_trade_no.into(),
            provider_refund_no,
            currency,
            amount_minor,
            status,
        }
    }

    #[must_use]
    pub fn merchant_refund_no(&self) -> &str {
        &self.merchant_refund_no
    }

    #[must_use]
    pub fn merchant_trade_no(&self) -> &str {
        &self.merchant_trade_no
    }

    #[must_use]
    pub fn provider_refund_no(&self) -> Option<&str> {
        self.provider_refund_no.as_deref()
    }

    #[must_use]
    pub const fn currency(&self) -> CurrencyCode {
        self.currency
    }

    #[must_use]
    pub const fn amount_minor(&self) -> i64 {
        self.amount_minor
    }

    #[must_use]
    pub const fn status(&self) -> ProviderRefundStatus {
        self.status
    }
}

impl ReconciliationKey for ProviderRefundRecord {
    fn reconciliation_key(&self) -> &str {
        &self.merchant_refund_no
    }
}

/// Kind of entity reconciled in a [`ReconciliationDiff`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconciliationEntityKind {
    Payment,
    Refund,
}

/// Classification of a discrepancy discovered during settlement reconciliation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconciliationDiffKind {
    MissingInLocal,
    MissingInProvider,
    TradeNoMismatch,
    CurrencyMismatch,
    AmountMismatch,
    StatusMismatch,
}

/// Single reconciliation discrepancy keyed by `merchant_trade_no` (for payments) or
/// `merchant_refund_no` (for refunds) (100% private fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconciliationDiff {
    entity: ReconciliationEntityKind,
    key: String,
    kind: ReconciliationDiffKind,
    local_amount_minor: Option<i64>,
    provider_amount_minor: Option<i64>,
}

impl ReconciliationDiff {
    #[must_use]
    pub const fn entity(&self) -> ReconciliationEntityKind {
        self.entity
    }

    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }

    #[must_use]
    pub const fn kind(&self) -> ReconciliationDiffKind {
        self.kind
    }

    #[must_use]
    pub const fn local_amount_minor(&self) -> Option<i64> {
        self.local_amount_minor
    }

    #[must_use]
    pub const fn provider_amount_minor(&self) -> Option<i64> {
        self.provider_amount_minor
    }
}

/// Memory-bounded summary produced by [`reconcile_payments`] or [`reconcile_refunds`]
/// (100% private fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconciliationReport {
    matched_count: usize,
    total_diffs: usize,
    truncated: bool,
    diffs: Vec<ReconciliationDiff>,
}

impl ReconciliationReport {
    #[must_use]
    pub const fn matched_count(&self) -> usize {
        self.matched_count
    }

    #[must_use]
    pub const fn total_diffs(&self) -> usize {
        self.total_diffs
    }

    #[must_use]
    pub const fn is_truncated(&self) -> bool {
        self.truncated
    }

    #[must_use]
    pub fn diffs(&self) -> &[ReconciliationDiff] {
        &self.diffs
    }

    #[must_use]
    pub const fn is_clean(&self) -> bool {
        self.total_diffs == 0
    }
}

/// Deterministically reconciles sorted `local` payment records against sorted `provider` payment
/// records using an O(1)-extra-memory merge-join (zero `BTreeMap` copies), bounding retained
/// discrepancies to `max_diffs`.
#[must_use]
pub fn reconcile_payments(
    local: &SortedRecords<LocalPaymentRecord>,
    provider: &SortedRecords<ProviderPaymentRecord>,
    max_diffs: usize,
) -> ReconciliationReport {
    merge_join_sorted(
        ReconciliationEntityKind::Payment,
        local.as_slice(),
        provider.as_slice(),
        max_diffs,
        |loc| loc.amount_minor,
        |prov| prov.amount_minor,
        compare_payment_records,
    )
}

/// Deterministically reconciles sorted `local` refund records against sorted `provider` refund
/// records using an O(1)-extra-memory merge-join (zero `BTreeMap` copies), bounding retained
/// discrepancies to `max_diffs`.
#[must_use]
pub fn reconcile_refunds(
    local: &SortedRecords<LocalRefundRecord>,
    provider: &SortedRecords<ProviderRefundRecord>,
    max_diffs: usize,
) -> ReconciliationReport {
    merge_join_sorted(
        ReconciliationEntityKind::Refund,
        local.as_slice(),
        provider.as_slice(),
        max_diffs,
        |loc| loc.amount_minor,
        |prov| prov.amount_minor,
        compare_refund_records,
    )
}

fn compare_payment_records(
    loc: &LocalPaymentRecord,
    prov: &ProviderPaymentRecord,
) -> Option<ReconciliationDiffKind> {
    if loc.currency != prov.currency {
        Some(ReconciliationDiffKind::CurrencyMismatch)
    } else if loc.amount_minor != prov.amount_minor {
        Some(ReconciliationDiffKind::AmountMismatch)
    } else if !payment_statuses_equivalent(loc.status, prov.status) {
        Some(ReconciliationDiffKind::StatusMismatch)
    } else {
        None
    }
}

fn compare_refund_records(
    loc: &LocalRefundRecord,
    prov: &ProviderRefundRecord,
) -> Option<ReconciliationDiffKind> {
    if loc.merchant_trade_no != prov.merchant_trade_no {
        Some(ReconciliationDiffKind::TradeNoMismatch)
    } else if loc.currency != prov.currency {
        Some(ReconciliationDiffKind::CurrencyMismatch)
    } else if loc.amount_minor != prov.amount_minor {
        Some(ReconciliationDiffKind::AmountMismatch)
    } else if !refund_statuses_equivalent(loc.status, prov.status) {
        Some(ReconciliationDiffKind::StatusMismatch)
    } else {
        None
    }
}

fn merge_join_sorted<L, P>(
    entity: ReconciliationEntityKind,
    local: &[L],
    provider: &[P],
    max_diffs: usize,
    local_amt: fn(&L) -> i64,
    provider_amt: fn(&P) -> i64,
    compare: fn(&L, &P) -> Option<ReconciliationDiffKind>,
) -> ReconciliationReport
where
    L: ReconciliationKey,
    P: ReconciliationKey,
{
    let mut matched_count = 0usize;
    let mut total_diffs = 0usize;
    let mut truncated = false;
    let mut diffs = Vec::new();
    let mut push_diff = |diff: ReconciliationDiff| {
        total_diffs = total_diffs.saturating_add(1);
        if diffs.len() < max_diffs {
            diffs.push(diff);
        } else {
            truncated = true;
        }
    };

    let mut local_iter = local.iter().peekable();
    let mut prov_iter = provider.iter().peekable();

    loop {
        match (local_iter.peek(), prov_iter.peek()) {
            (Some(&l), Some(&p)) => match l.reconciliation_key().cmp(p.reconciliation_key()) {
                Ordering::Less => {
                    if let Some(loc) = local_iter.next() {
                        push_diff(ReconciliationDiff {
                            entity,
                            key: loc.reconciliation_key().to_owned(),
                            kind: ReconciliationDiffKind::MissingInProvider,
                            local_amount_minor: Some(local_amt(loc)),
                            provider_amount_minor: None,
                        });
                    }
                }
                Ordering::Greater => {
                    if let Some(prov) = prov_iter.next() {
                        push_diff(ReconciliationDiff {
                            entity,
                            key: prov.reconciliation_key().to_owned(),
                            kind: ReconciliationDiffKind::MissingInLocal,
                            local_amount_minor: None,
                            provider_amount_minor: Some(provider_amt(prov)),
                        });
                    }
                }
                Ordering::Equal => {
                    if let (Some(loc), Some(prov)) = (local_iter.next(), prov_iter.next()) {
                        if let Some(kind) = compare(loc, prov) {
                            push_diff(ReconciliationDiff {
                                entity,
                                key: loc.reconciliation_key().to_owned(),
                                kind,
                                local_amount_minor: Some(local_amt(loc)),
                                provider_amount_minor: Some(provider_amt(prov)),
                            });
                        } else {
                            matched_count = matched_count.saturating_add(1);
                        }
                    }
                }
            },
            (Some(_), None) => {
                for loc in local_iter {
                    push_diff(ReconciliationDiff {
                        entity,
                        key: loc.reconciliation_key().to_owned(),
                        kind: ReconciliationDiffKind::MissingInProvider,
                        local_amount_minor: Some(local_amt(loc)),
                        provider_amount_minor: None,
                    });
                }
                break;
            }
            (None, Some(_)) => {
                for prov in prov_iter {
                    push_diff(ReconciliationDiff {
                        entity,
                        key: prov.reconciliation_key().to_owned(),
                        kind: ReconciliationDiffKind::MissingInLocal,
                        local_amount_minor: None,
                        provider_amount_minor: Some(provider_amt(prov)),
                    });
                }
                break;
            }
            (None, None) => break,
        }
    }

    ReconciliationReport {
        matched_count,
        total_diffs,
        truncated,
        diffs,
    }
}

const fn payment_statuses_equivalent(local: PaymentStatus, provider: ProviderChargeStatus) -> bool {
    matches!(
        (local, provider),
        (PaymentStatus::Succeeded, ProviderChargeStatus::Succeeded)
            | (PaymentStatus::Failed, ProviderChargeStatus::Failed)
            | (PaymentStatus::Closed, ProviderChargeStatus::Closed)
            | (
                PaymentStatus::PendingSubmission
                    | PaymentStatus::AwaitingAction
                    | PaymentStatus::OutcomeUnknown,
                ProviderChargeStatus::Pending
            )
    )
}

const fn refund_statuses_equivalent(local: RefundStatus, provider: ProviderRefundStatus) -> bool {
    matches!(
        (local, provider),
        (RefundStatus::Succeeded, ProviderRefundStatus::Succeeded)
            | (RefundStatus::Failed, ProviderRefundStatus::Failed)
            | (RefundStatus::Closed, ProviderRefundStatus::Closed)
            | (
                RefundStatus::PendingSubmission
                    | RefundStatus::Processing
                    | RefundStatus::OutcomeUnknown,
                ProviderRefundStatus::Processing
            )
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorted_records_rejects_unsorted_and_duplicate_keys() {
        let unsorted = vec![
            LocalPaymentRecord::new("ord-2", CurrencyCode::CNY, 100, PaymentStatus::Succeeded),
            LocalPaymentRecord::new("ord-1", CurrencyCode::CNY, 100, PaymentStatus::Succeeded),
        ];
        assert!(matches!(
            SortedRecords::try_new(unsorted),
            Err(ReconciliationError::UnsortedInput { .. })
        ));

        let dup = vec![
            LocalPaymentRecord::new("ord-1", CurrencyCode::CNY, 100, PaymentStatus::Succeeded),
            LocalPaymentRecord::new("ord-1", CurrencyCode::CNY, 100, PaymentStatus::Succeeded),
        ];
        assert!(matches!(
            SortedRecords::try_new(dup),
            Err(ReconciliationError::DuplicateKey { .. })
        ));
    }

    #[test]
    fn reconcile_payments_and_refunds_bidirectionally_with_bounded_diffs()
    -> Result<(), Box<dyn std::error::Error>> {
        let local_pay = SortedRecords::from_unsorted(vec![
            LocalPaymentRecord::new(
                "ord-3",
                CurrencyCode::CNY,
                300,
                PaymentStatus::OutcomeUnknown,
            ),
            LocalPaymentRecord::new("ord-1", CurrencyCode::CNY, 500, PaymentStatus::Succeeded),
            LocalPaymentRecord::new("ord-2", CurrencyCode::CNY, 800, PaymentStatus::Succeeded),
            LocalPaymentRecord::new(
                "ord-only-local",
                CurrencyCode::CNY,
                100,
                PaymentStatus::Succeeded,
            ),
        ])?;
        let prov_pay = SortedRecords::from_unsorted(vec![
            ProviderPaymentRecord::new(
                "ord-1",
                Some("p-1".into()),
                CurrencyCode::CNY,
                500,
                ProviderChargeStatus::Succeeded,
            ),
            ProviderPaymentRecord::new(
                "ord-2",
                Some("p-2".into()),
                CurrencyCode::CNY,
                801,
                ProviderChargeStatus::Succeeded,
            ),
            ProviderPaymentRecord::new(
                "ord-3",
                Some("p-3".into()),
                CurrencyCode::CNY,
                300,
                ProviderChargeStatus::Succeeded,
            ),
            ProviderPaymentRecord::new(
                "ord-only-provider",
                Some("p-9".into()),
                CurrencyCode::CNY,
                999,
                ProviderChargeStatus::Succeeded,
            ),
        ])?;

        let report = reconcile_payments(&local_pay, &prov_pay, 2);
        assert_eq!(report.matched_count(), 1);
        assert_eq!(report.total_diffs(), 4);
        assert!(report.is_truncated());
        assert_eq!(report.diffs().len(), 2);
        assert_eq!(
            report.diffs().first().map(ReconciliationDiff::kind),
            Some(ReconciliationDiffKind::AmountMismatch)
        );
        assert_eq!(
            report.diffs().get(1).map(ReconciliationDiff::kind),
            Some(ReconciliationDiffKind::StatusMismatch)
        );

        let local_ref = SortedRecords::try_new(vec![
            LocalRefundRecord::new(
                "rf-1",
                "ord-1",
                CurrencyCode::CNY,
                200,
                RefundStatus::Succeeded,
            ),
            LocalRefundRecord::new(
                "rf-2",
                "ord-2",
                CurrencyCode::CNY,
                300,
                RefundStatus::Processing,
            ),
            LocalRefundRecord::new(
                "rf-only-local",
                "ord-3",
                CurrencyCode::CNY,
                50,
                RefundStatus::Succeeded,
            ),
        ])?;
        let prov_ref = SortedRecords::try_new(vec![
            ProviderRefundRecord::new(
                "rf-1",
                "ord-1",
                Some("pr-1".into()),
                CurrencyCode::CNY,
                200,
                ProviderRefundStatus::Succeeded,
            ),
            ProviderRefundRecord::new(
                "rf-2",
                "ord-WRONG",
                Some("pr-2".into()),
                CurrencyCode::CNY,
                300,
                ProviderRefundStatus::Processing,
            ),
            ProviderRefundRecord::new(
                "rf-only-prov",
                "ord-4",
                Some("pr-4".into()),
                CurrencyCode::CNY,
                75,
                ProviderRefundStatus::Succeeded,
            ),
        ])?;

        let ref_report = reconcile_refunds(&local_ref, &prov_ref, 10);
        assert_eq!(ref_report.matched_count(), 1);
        assert_eq!(ref_report.total_diffs(), 3);
        assert!(!ref_report.is_truncated());
        assert_eq!(
            ref_report.diffs().first().map(ReconciliationDiff::kind),
            Some(ReconciliationDiffKind::TradeNoMismatch)
        );
        assert_eq!(
            ref_report.diffs().get(1).map(ReconciliationDiff::kind),
            Some(ReconciliationDiffKind::MissingInProvider)
        );
        assert_eq!(
            ref_report.diffs().get(2).map(ReconciliationDiff::kind),
            Some(ReconciliationDiffKind::MissingInLocal)
        );
        Ok(())
    }
}
