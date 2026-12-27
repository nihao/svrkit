//! Pure, deterministic settlement reconciliation kernel comparing local payment records against
//! external provider settlement statements.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use svrkit_core::money::CurrencyCode;

use crate::intent::{PaymentStatus, ProviderChargeStatus};

/// Local payment settlement record fed into [`reconcile_settlements`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalSettlementRecord {
    pub merchant_trade_no: String,
    pub currency: CurrencyCode,
    pub amount_minor: i64,
    pub status: PaymentStatus,
}

/// External provider statement record fed into [`reconcile_settlements`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderSettlementRecord {
    pub merchant_trade_no: String,
    pub provider_trade_no: Option<String>,
    pub currency: CurrencyCode,
    pub amount_minor: i64,
    pub status: ProviderChargeStatus,
}

/// Classification of a discrepancy discovered during settlement reconciliation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconciliationDiffKind {
    MissingInLocal,
    MissingInProvider,
    CurrencyMismatch,
    AmountMismatch,
    StatusMismatch,
}

/// Single reconciliation discrepancy keyed by `merchant_trade_no`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconciliationDiff {
    pub merchant_trade_no: String,
    pub kind: ReconciliationDiffKind,
    pub local_amount_minor: Option<i64>,
    pub provider_amount_minor: Option<i64>,
}

/// Deterministic summary produced by [`reconcile_settlements`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconciliationReport {
    pub matched_count: usize,
    pub diffs: Vec<ReconciliationDiff>,
}

impl ReconciliationReport {
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.diffs.is_empty()
    }
}

/// Deterministically reconciles `local` records against `provider` statement records keyed by
/// `merchant_trade_no`.
#[must_use]
pub fn reconcile_settlements(
    local: &[LocalSettlementRecord],
    provider: &[ProviderSettlementRecord],
) -> ReconciliationReport {
    let local_map: BTreeMap<&str, &LocalSettlementRecord> = local
        .iter()
        .map(|r| (r.merchant_trade_no.as_str(), r))
        .collect();
    let provider_map: BTreeMap<&str, &ProviderSettlementRecord> = provider
        .iter()
        .map(|r| (r.merchant_trade_no.as_str(), r))
        .collect();

    let mut matched_count = 0usize;
    let mut diffs = Vec::new();
    let mut local_iter = local_map.into_iter().peekable();
    let mut prov_iter = provider_map.into_iter().peekable();

    loop {
        match (local_iter.peek(), prov_iter.peek()) {
            (Some(&(l_no, _)), Some(&(p_no, _))) => match l_no.cmp(p_no) {
                std::cmp::Ordering::Less => {
                    if let Some((trade_no, loc)) = local_iter.next() {
                        diffs.push(ReconciliationDiff {
                            merchant_trade_no: trade_no.to_owned(),
                            kind: ReconciliationDiffKind::MissingInProvider,
                            local_amount_minor: Some(loc.amount_minor),
                            provider_amount_minor: None,
                        });
                    }
                }
                std::cmp::Ordering::Greater => {
                    if let Some((trade_no, prov)) = prov_iter.next() {
                        diffs.push(ReconciliationDiff {
                            merchant_trade_no: trade_no.to_owned(),
                            kind: ReconciliationDiffKind::MissingInLocal,
                            local_amount_minor: None,
                            provider_amount_minor: Some(prov.amount_minor),
                        });
                    }
                }
                std::cmp::Ordering::Equal => {
                    if let (Some((trade_no, loc)), Some((_, prov))) =
                        (local_iter.next(), prov_iter.next())
                    {
                        if loc.currency != prov.currency {
                            diffs.push(ReconciliationDiff {
                                merchant_trade_no: trade_no.to_owned(),
                                kind: ReconciliationDiffKind::CurrencyMismatch,
                                local_amount_minor: Some(loc.amount_minor),
                                provider_amount_minor: Some(prov.amount_minor),
                            });
                        } else if loc.amount_minor != prov.amount_minor {
                            diffs.push(ReconciliationDiff {
                                merchant_trade_no: trade_no.to_owned(),
                                kind: ReconciliationDiffKind::AmountMismatch,
                                local_amount_minor: Some(loc.amount_minor),
                                provider_amount_minor: Some(prov.amount_minor),
                            });
                        } else if !statuses_equivalent(loc.status, prov.status) {
                            diffs.push(ReconciliationDiff {
                                merchant_trade_no: trade_no.to_owned(),
                                kind: ReconciliationDiffKind::StatusMismatch,
                                local_amount_minor: Some(loc.amount_minor),
                                provider_amount_minor: Some(prov.amount_minor),
                            });
                        } else {
                            matched_count += 1;
                        }
                    }
                }
            },
            (Some(_), None) => {
                for (trade_no, loc) in local_iter {
                    diffs.push(ReconciliationDiff {
                        merchant_trade_no: trade_no.to_owned(),
                        kind: ReconciliationDiffKind::MissingInProvider,
                        local_amount_minor: Some(loc.amount_minor),
                        provider_amount_minor: None,
                    });
                }
                break;
            }
            (None, Some(_)) => {
                for (trade_no, prov) in prov_iter {
                    diffs.push(ReconciliationDiff {
                        merchant_trade_no: trade_no.to_owned(),
                        kind: ReconciliationDiffKind::MissingInLocal,
                        local_amount_minor: None,
                        provider_amount_minor: Some(prov.amount_minor),
                    });
                }
                break;
            }
            (None, None) => break,
        }
    }

    ReconciliationReport {
        matched_count,
        diffs,
    }
}

const fn statuses_equivalent(local: PaymentStatus, provider: ProviderChargeStatus) -> bool {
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

#[cfg(test)]
#[expect(clippy::indexing_slicing, reason = "unit test assertions")]
mod tests {
    use super::*;

    #[test]
    fn reconcile_detects_matched_missing_amount_and_status_discrepancies() {
        let local = vec![
            LocalSettlementRecord {
                merchant_trade_no: "ord-1".to_owned(),
                currency: CurrencyCode::CNY,
                amount_minor: 500,
                status: PaymentStatus::Succeeded,
            },
            LocalSettlementRecord {
                merchant_trade_no: "ord-2".to_owned(),
                currency: CurrencyCode::CNY,
                amount_minor: 800,
                status: PaymentStatus::Succeeded,
            },
            LocalSettlementRecord {
                merchant_trade_no: "ord-3".to_owned(),
                currency: CurrencyCode::CNY,
                amount_minor: 300,
                status: PaymentStatus::OutcomeUnknown,
            },
            LocalSettlementRecord {
                merchant_trade_no: "ord-only-local".to_owned(),
                currency: CurrencyCode::CNY,
                amount_minor: 100,
                status: PaymentStatus::Succeeded,
            },
        ];
        let provider = vec![
            ProviderSettlementRecord {
                merchant_trade_no: "ord-1".to_owned(),
                provider_trade_no: Some("p-1".to_owned()),
                currency: CurrencyCode::CNY,
                amount_minor: 500,
                status: ProviderChargeStatus::Succeeded,
            },
            ProviderSettlementRecord {
                merchant_trade_no: "ord-2".to_owned(),
                provider_trade_no: Some("p-2".to_owned()),
                currency: CurrencyCode::CNY,
                amount_minor: 801,
                status: ProviderChargeStatus::Succeeded,
            },
            ProviderSettlementRecord {
                merchant_trade_no: "ord-3".to_owned(),
                provider_trade_no: Some("p-3".to_owned()),
                currency: CurrencyCode::CNY,
                amount_minor: 300,
                status: ProviderChargeStatus::Succeeded,
            },
            ProviderSettlementRecord {
                merchant_trade_no: "ord-only-provider".to_owned(),
                provider_trade_no: Some("p-9".to_owned()),
                currency: CurrencyCode::CNY,
                amount_minor: 999,
                status: ProviderChargeStatus::Succeeded,
            },
        ];

        let report = reconcile_settlements(&local, &provider);
        assert_eq!(report.matched_count, 1);
        assert!(!report.is_clean());
        assert_eq!(report.diffs.len(), 4);
        assert_eq!(report.diffs[0].merchant_trade_no, "ord-2");
        assert_eq!(report.diffs[0].kind, ReconciliationDiffKind::AmountMismatch);
        assert_eq!(report.diffs[1].merchant_trade_no, "ord-3");
        assert_eq!(report.diffs[1].kind, ReconciliationDiffKind::StatusMismatch);
        assert_eq!(report.diffs[2].merchant_trade_no, "ord-only-local");
        assert_eq!(
            report.diffs[2].kind,
            ReconciliationDiffKind::MissingInProvider
        );
        assert_eq!(report.diffs[3].merchant_trade_no, "ord-only-provider");
        assert_eq!(report.diffs[3].kind, ReconciliationDiffKind::MissingInLocal);
    }
}
