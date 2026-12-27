//! Currency-agnostic, exact integer monetary primitives and 100%-conserving allocation
//! algorithms using `i128` intermediates.
//!
//! All values represent integer minor units (for example cents / fen) without floating-point
//! rounding drift. Boundary constructors and `Deserialize` implementations enforce structural
//! invariants up front (`SK-AR-04`).

use core::fmt;
use core::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::ApplicationError;

/// Maximum valid basis-points value (`10_000` bps = `100.00%`).
pub const MAX_BASIS_POINTS: u32 = 10_000;

/// Errors returned by exact monetary arithmetic, parsing, and allocation routines.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MoneyError {
    #[error("invalid ISO-4217 currency code: must be exactly 3 ASCII uppercase letters")]
    InvalidCurrencyCode,
    #[error("currency mismatch: expected `{expected}`, got `{actual}`")]
    CurrencyMismatch {
        expected: CurrencyCode,
        actual: CurrencyCode,
    },
    #[error("monetary amount must be non-negative")]
    NegativeAmount,
    #[error("basis points must be within 0..=10000")]
    BasisPointsOutOfRange,
    #[error("monetary arithmetic overflow")]
    Overflow,
    #[error("invalid allocation parameters: {reason}")]
    InvalidAllocation { reason: &'static str },
    #[error("decimal scale {scale} exceeds maximum supported scale 28")]
    InvalidDecimalScale { scale: u32 },
    #[error("decimal value cannot be represented losslessly at scale {scale}")]
    DecimalPrecisionLoss { scale: u32 },
}

impl From<MoneyError> for ApplicationError {
    fn from(err: MoneyError) -> Self {
        match err {
            MoneyError::InvalidCurrencyCode => {
                Self::bad_request("INVALID_CURRENCY_CODE", "Invalid currency code")
                    .with_detail(err.to_string())
            }
            MoneyError::CurrencyMismatch { .. } => {
                Self::validation("CURRENCY_MISMATCH", "Currency mismatch")
                    .with_detail(err.to_string())
            }
            MoneyError::NegativeAmount => {
                Self::validation("NEGATIVE_AMOUNT", "Monetary amount must be non-negative")
                    .with_detail(err.to_string())
            }
            MoneyError::BasisPointsOutOfRange => {
                Self::validation("INVALID_BASIS_POINTS", "Basis points out of range")
                    .with_detail(err.to_string())
            }
            MoneyError::Overflow => {
                Self::validation("MONEY_OVERFLOW", "Monetary arithmetic overflow")
                    .with_detail(err.to_string())
            }
            MoneyError::InvalidAllocation { .. } => {
                Self::validation("INVALID_ALLOCATION", "Invalid allocation parameters")
                    .with_detail(err.to_string())
            }
            MoneyError::InvalidDecimalScale { .. } => {
                Self::validation("INVALID_DECIMAL_SCALE", "Invalid decimal scale")
                    .with_detail(err.to_string())
            }
            MoneyError::DecimalPrecisionLoss { .. } => {
                Self::validation("DECIMAL_PRECISION_LOSS", "Decimal precision loss")
                    .with_detail(err.to_string())
            }
        }
    }
}

/// Signed exact integer amount in minor currency units (for example fen or cents).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(transparent)]
pub struct MinorAmount(pub i64);

impl MinorAmount {
    pub const ZERO: Self = Self(0);

    #[must_use]
    pub const fn new(minor: i64) -> Self {
        Self(minor)
    }

    #[must_use]
    pub const fn as_i64(self) -> i64 {
        self.0
    }

    #[must_use]
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    #[must_use]
    pub const fn is_positive(self) -> bool {
        self.0 > 0
    }

    #[must_use]
    pub const fn is_negative(self) -> bool {
        self.0 < 0
    }

    pub const fn checked_add(self, rhs: Self) -> Result<Self, MoneyError> {
        match self.0.checked_add(rhs.0) {
            Some(v) => Ok(Self(v)),
            None => Err(MoneyError::Overflow),
        }
    }

    pub const fn checked_sub(self, rhs: Self) -> Result<Self, MoneyError> {
        match self.0.checked_sub(rhs.0) {
            Some(v) => Ok(Self(v)),
            None => Err(MoneyError::Overflow),
        }
    }

    pub const fn checked_neg(self) -> Result<Self, MoneyError> {
        match self.0.checked_neg() {
            Some(v) => Ok(Self(v)),
            None => Err(MoneyError::Overflow),
        }
    }

    pub const fn checked_mul(self, factor: i64) -> Result<Self, MoneyError> {
        match self.0.checked_mul(factor) {
            Some(v) => Ok(Self(v)),
            None => Err(MoneyError::Overflow),
        }
    }

    pub const fn checked_abs(self) -> Result<NonNegativeMinorAmount, MoneyError> {
        match self.0.checked_abs() {
            Some(v) => Ok(NonNegativeMinorAmount(v)),
            None => Err(MoneyError::Overflow),
        }
    }

    pub const fn to_non_negative(self) -> Result<NonNegativeMinorAmount, MoneyError> {
        NonNegativeMinorAmount::new(self.0)
    }

    /// Converts this minor-unit integer losslessly into a [`rust_decimal::Decimal`] with `scale`
    /// fractional decimal places (for example `scale = 2` turns `1234` into `12.34`).
    #[cfg(feature = "money-decimal")]
    pub fn to_decimal(self, scale: u32) -> Result<rust_decimal::Decimal, MoneyError> {
        const MAX_DECIMAL_SCALE: u32 = 28;
        if scale > MAX_DECIMAL_SCALE {
            return Err(MoneyError::InvalidDecimalScale { scale });
        }
        rust_decimal::Decimal::try_from_i128_with_scale(i128::from(self.0), scale)
            .map_err(|_| MoneyError::Overflow)
    }

    /// Losslessly converts a [`rust_decimal::Decimal`] into minor units at `scale` decimal places.
    ///
    /// Rejects scales `> 28`, fractional remainders finer than `10^-scale` (no implicit rounding),
    /// and values overflowing `i64`.
    #[cfg(feature = "money-decimal")]
    pub fn try_from_decimal(dec: rust_decimal::Decimal, scale: u32) -> Result<Self, MoneyError> {
        const MAX_DECIMAL_SCALE: u32 = 28;
        if scale > MAX_DECIMAL_SCALE {
            return Err(MoneyError::InvalidDecimalScale { scale });
        }
        let factor_i128 = 10_i128.checked_pow(scale).ok_or(MoneyError::Overflow)?;
        let factor = rust_decimal::Decimal::try_from_i128_with_scale(factor_i128, 0)
            .map_err(|_| MoneyError::Overflow)?;
        let scaled = dec.checked_mul(factor).ok_or(MoneyError::Overflow)?;
        if !scaled.fract().is_zero() {
            return Err(MoneyError::DecimalPrecisionLoss { scale });
        }
        let divisor = 10_i128
            .checked_pow(scaled.scale())
            .ok_or(MoneyError::Overflow)?;
        let minor_i128 = scaled.mantissa() / divisor;
        let minor = i64::try_from(minor_i128).map_err(|_| MoneyError::Overflow)?;
        Ok(Self(minor))
    }
}

impl fmt::Display for MinorAmount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<i64> for MinorAmount {
    fn from(value: i64) -> Self {
        Self(value)
    }
}

impl From<MinorAmount> for i64 {
    fn from(value: MinorAmount) -> Self {
        value.0
    }
}

impl From<NonNegativeMinorAmount> for MinorAmount {
    fn from(value: NonNegativeMinorAmount) -> Self {
        Self(value.0)
    }
}

/// Non-negative (`>= 0`) exact integer amount in minor currency units.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(transparent)]
pub struct NonNegativeMinorAmount(i64);

impl NonNegativeMinorAmount {
    pub const ZERO: Self = Self(0);

    pub const fn new(minor: i64) -> Result<Self, MoneyError> {
        if minor < 0 {
            return Err(MoneyError::NegativeAmount);
        }
        Ok(Self(minor))
    }

    pub fn from_u64(minor: u64) -> Result<Self, MoneyError> {
        i64::try_from(minor)
            .map(Self)
            .map_err(|_| MoneyError::Overflow)
    }

    #[must_use]
    pub const fn as_i64(self) -> i64 {
        self.0
    }

    #[must_use]
    pub const fn as_minor(self) -> MinorAmount {
        MinorAmount(self.0)
    }

    #[must_use]
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    pub const fn checked_add(self, rhs: Self) -> Result<Self, MoneyError> {
        match self.0.checked_add(rhs.0) {
            Some(v) => Ok(Self(v)),
            None => Err(MoneyError::Overflow),
        }
    }

    pub const fn checked_sub(self, rhs: Self) -> Result<Self, MoneyError> {
        match self.0.checked_sub(rhs.0) {
            Some(v) if v >= 0 => Ok(Self(v)),
            Some(_) => Err(MoneyError::NegativeAmount),
            None => Err(MoneyError::Overflow),
        }
    }

    pub fn checked_mul(self, factor: u64) -> Result<Self, MoneyError> {
        let product = i128::from(self.0)
            .checked_mul(i128::from(factor))
            .ok_or(MoneyError::Overflow)?;
        let out = i64::try_from(product).map_err(|_| MoneyError::Overflow)?;
        Ok(Self(out))
    }
}

impl fmt::Display for NonNegativeMinorAmount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl TryFrom<i64> for NonNegativeMinorAmount {
    type Error = MoneyError;

    fn try_from(value: i64) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl TryFrom<MinorAmount> for NonNegativeMinorAmount {
    type Error = MoneyError;

    fn try_from(value: MinorAmount) -> Result<Self, Self::Error> {
        Self::new(value.0)
    }
}

impl<'de> Deserialize<'de> for NonNegativeMinorAmount {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = i64::deserialize(deserializer)?;
        Self::new(raw).map_err(serde::de::Error::custom)
    }
}

/// Validated 3-letter uppercase ASCII ISO-4217 currency code (e.g. `CNY`, `USD`, `EUR`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CurrencyCode([u8; 3]);

impl CurrencyCode {
    pub const CNY: Self = Self(*b"CNY");
    pub const USD: Self = Self(*b"USD");
    pub const EUR: Self = Self(*b"EUR");
    pub const GBP: Self = Self(*b"GBP");
    pub const JPY: Self = Self(*b"JPY");
    pub const HKD: Self = Self(*b"HKD");
    pub const SGD: Self = Self(*b"SGD");

    /// Strictly parses a 3-character uppercase ASCII currency code.
    pub fn parse(raw: &str) -> Result<Self, MoneyError> {
        let Ok(arr): Result<[u8; 3], _> = raw.as_bytes().try_into() else {
            return Err(MoneyError::InvalidCurrencyCode);
        };
        if !arr.iter().all(u8::is_ascii_uppercase) {
            return Err(MoneyError::InvalidCurrencyCode);
        }
        Ok(Self(arr))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.0).unwrap_or("")
    }
}

impl fmt::Debug for CurrencyCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("CurrencyCode").field(&self.as_str()).finish()
    }
}

impl fmt::Display for CurrencyCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl AsRef<str> for CurrencyCode {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl FromStr for CurrencyCode {
    type Err = MoneyError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<&str> for CurrencyCode {
    type Error = MoneyError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl TryFrom<String> for CurrencyCode {
    type Error = MoneyError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

#[cfg(feature = "utoipa")]
impl utoipa::PartialSchema for CurrencyCode {
    fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
        utoipa::openapi::ObjectBuilder::new()
            .schema_type(utoipa::openapi::schema::SchemaType::Type(
                utoipa::openapi::Type::String,
            ))
            .min_length(Some(3))
            .max_length(Some(3))
            .pattern(Some("^[A-Z]{3}$"))
            .into()
    }
}

#[cfg(feature = "utoipa")]
impl utoipa::ToSchema for CurrencyCode {}

#[cfg(feature = "schemars")]
impl schemars::JsonSchema for CurrencyCode {
    fn schema_name() -> String {
        "CurrencyCode".to_owned()
    }

    fn json_schema(_gen: &mut schemars::r#gen::SchemaGenerator) -> schemars::schema::Schema {
        let mut obj = schemars::schema::SchemaObject {
            instance_type: Some(schemars::schema::InstanceType::String.into()),
            ..Default::default()
        };
        let string = obj.string();
        string.min_length = Some(3);
        string.max_length = Some(3);
        string.pattern = Some("^[A-Z]{3}$".to_owned());
        schemars::schema::Schema::Object(obj)
    }
}

impl Serialize for CurrencyCode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for CurrencyCode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Currency-tagged monetary value preventing accidental cross-currency arithmetic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct Money {
    amount: MinorAmount,
    currency: CurrencyCode,
}

impl Money {
    #[must_use]
    pub const fn new(amount: MinorAmount, currency: CurrencyCode) -> Self {
        Self { amount, currency }
    }

    #[must_use]
    pub const fn from_minor(minor: i64, currency: CurrencyCode) -> Self {
        Self {
            amount: MinorAmount(minor),
            currency,
        }
    }

    #[must_use]
    pub const fn zero(currency: CurrencyCode) -> Self {
        Self {
            amount: MinorAmount::ZERO,
            currency,
        }
    }

    #[must_use]
    pub const fn amount(self) -> MinorAmount {
        self.amount
    }

    #[must_use]
    pub const fn currency(self) -> CurrencyCode {
        self.currency
    }

    #[must_use]
    pub const fn is_zero(self) -> bool {
        self.amount.is_zero()
    }

    pub fn checked_add(self, rhs: Self) -> Result<Self, MoneyError> {
        self.require_same_currency(rhs.currency)?;
        Ok(Self {
            amount: self.amount.checked_add(rhs.amount)?,
            currency: self.currency,
        })
    }

    pub fn checked_sub(self, rhs: Self) -> Result<Self, MoneyError> {
        self.require_same_currency(rhs.currency)?;
        Ok(Self {
            amount: self.amount.checked_sub(rhs.amount)?,
            currency: self.currency,
        })
    }

    pub const fn checked_neg(self) -> Result<Self, MoneyError> {
        match self.amount.checked_neg() {
            Ok(amount) => Ok(Self {
                amount,
                currency: self.currency,
            }),
            Err(err) => Err(err),
        }
    }

    pub const fn checked_mul(self, factor: i64) -> Result<Self, MoneyError> {
        match self.amount.checked_mul(factor) {
            Ok(amount) => Ok(Self {
                amount,
                currency: self.currency,
            }),
            Err(err) => Err(err),
        }
    }

    pub fn apply_bps(self, bps: BasisPoints, mode: RoundingMode) -> Result<Self, MoneyError> {
        Ok(Self {
            amount: apply_bps(self.amount, bps, mode)?,
            currency: self.currency,
        })
    }

    fn require_same_currency(self, actual: CurrencyCode) -> Result<(), MoneyError> {
        if self.currency != actual {
            return Err(MoneyError::CurrencyMismatch {
                expected: self.currency,
                actual,
            });
        }
        Ok(())
    }
}

impl fmt::Display for Money {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.amount, self.currency)
    }
}

/// Exact rate in basis points (`1 bp = 0.01%`, validated within `0..=10_000`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct BasisPoints(u32);

impl BasisPoints {
    pub const ZERO: Self = Self(0);
    pub const FULL: Self = Self(MAX_BASIS_POINTS);

    pub const fn new(raw: u32) -> Result<Self, MoneyError> {
        if raw > MAX_BASIS_POINTS {
            return Err(MoneyError::BasisPointsOutOfRange);
        }
        Ok(Self(raw))
    }

    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self.0
    }
}

impl TryFrom<u32> for BasisPoints {
    type Error = MoneyError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl<'de> Deserialize<'de> for BasisPoints {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = u32::deserialize(deserializer)?;
        Self::new(raw).map_err(serde::de::Error::custom)
    }
}

/// Deterministic integer rounding modes for exact `i128` rational division.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoundingMode {
    /// Round toward negative infinity (`-∞`).
    Floor,
    /// Round toward positive infinity (`+∞`).
    Ceil,
    /// Round to nearest; exact halves round away from zero.
    HalfUp,
    /// Round to nearest; exact halves round to the nearest even integer (banker's rounding).
    HalfEven,
}

/// Applies `bps` (`0..=10_000`) to `amount` using exact `i128` arithmetic and `mode`.
pub fn apply_bps(
    amount: MinorAmount,
    bps: BasisPoints,
    mode: RoundingMode,
) -> Result<MinorAmount, MoneyError> {
    let numerator = i128::from(amount.0) * i128::from(bps.as_u32());
    let rounded = div_round_i128(numerator, i128::from(MAX_BASIS_POINTS), mode)?;
    i64::try_from(rounded)
        .map(MinorAmount)
        .map_err(|_| MoneyError::Overflow)
}

/// Rounds `amount` upward (toward `+∞`) to the nearest multiple of positive `quantum`.
pub fn ceil_to_quantum(amount: MinorAmount, quantum: i64) -> Result<MinorAmount, MoneyError> {
    if quantum <= 0 {
        return Err(MoneyError::InvalidAllocation {
            reason: "quantum must be strictly positive",
        });
    }
    let q = i128::from(quantum);
    let multiples = div_round_i128(i128::from(amount.0), q, RoundingMode::Ceil)?;
    let out = multiples.checked_mul(q).ok_or(MoneyError::Overflow)?;
    i64::try_from(out)
        .map(MinorAmount)
        .map_err(|_| MoneyError::Overflow)
}

/// Splits `total` into `parts` equal-sized shares with 100% conservation (`sum(out) == total`).
///
/// The remainder (`|total| % parts`) is distributed deterministically (`±1`) to the earliest slots,
/// guaranteeing `max(out) - min(out) <= 1`.
pub fn allocate_equal(total: MinorAmount, parts: usize) -> Result<Vec<MinorAmount>, MoneyError> {
    if parts == 0 {
        return Err(MoneyError::InvalidAllocation {
            reason: "parts must be greater than zero",
        });
    }
    let parts_i128 = i128::try_from(parts).map_err(|_| MoneyError::Overflow)?;
    let total_i128 = i128::from(total.0);
    let base = total_i128 / parts_i128;
    let rem = total_i128 % parts_i128;
    let step: i128 = if rem >= 0 { 1 } else { -1 };
    let rem_count = usize::try_from(rem.unsigned_abs()).map_err(|_| MoneyError::Overflow)?;

    let mut out = Vec::with_capacity(parts);
    for idx in 0..parts {
        let share = if idx < rem_count { base + step } else { base };
        let val = i64::try_from(share).map_err(|_| MoneyError::Overflow)?;
        out.push(MinorAmount(val));
    }
    Ok(out)
}

/// Splits `total` proportionally to `weights` using the largest-remainder (Hamilton) method with
/// `i128` intermediates and 100% conservation (`sum(out) == total`).
///
/// Ties on remainder break deterministically by lowest index. Zero-weight entries always receive
/// `0`. Rejects empty `weights` or zero total weight.
pub fn allocate_weighted(
    total: MinorAmount,
    weights: &[u64],
) -> Result<Vec<MinorAmount>, MoneyError> {
    if weights.is_empty() {
        return Err(MoneyError::InvalidAllocation {
            reason: "weights must not be empty",
        });
    }
    let mut weight_sum: u128 = 0;
    for &w in weights {
        weight_sum = weight_sum
            .checked_add(u128::from(w))
            .ok_or(MoneyError::Overflow)?;
    }
    if weight_sum == 0 {
        return Err(MoneyError::InvalidAllocation {
            reason: "total weight must be greater than zero",
        });
    }

    let abs_total = total.0.unsigned_abs() as u128;
    let sign: i128 = if total.0 < 0 { -1 } else { 1 };

    let mut shares = Vec::with_capacity(weights.len());
    let mut remainders: Vec<(u128, usize)> = Vec::with_capacity(weights.len());
    let mut allocated_abs: u128 = 0;

    for (idx, &w) in weights.iter().enumerate() {
        let scaled = abs_total
            .checked_mul(u128::from(w))
            .ok_or(MoneyError::Overflow)?;
        let q = scaled / weight_sum;
        let r = scaled % weight_sum;
        allocated_abs = allocated_abs.checked_add(q).ok_or(MoneyError::Overflow)?;
        shares.push(q);
        remainders.push((r, idx));
    }

    let leftover = abs_total
        .checked_sub(allocated_abs)
        .ok_or(MoneyError::Overflow)?;
    let leftover_count = usize::try_from(leftover).map_err(|_| MoneyError::Overflow)?;

    // Sort by descending remainder, ascending index for deterministic tie-breaking.
    remainders.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    for &(_, idx) in remainders.iter().take(leftover_count) {
        let slot = shares.get_mut(idx).ok_or(MoneyError::Overflow)?;
        *slot = slot.checked_add(1).ok_or(MoneyError::Overflow)?;
    }

    let mut out = Vec::with_capacity(weights.len());
    for q in shares {
        let signed = i128::try_from(q)
            .map_err(|_| MoneyError::Overflow)?
            .checked_mul(sign)
            .ok_or(MoneyError::Overflow)?;
        let val = i64::try_from(signed).map_err(|_| MoneyError::Overflow)?;
        out.push(MinorAmount(val));
    }
    Ok(out)
}

/// Computes the exact discrete amortized share for `unit_index` (`0..total_units`) of `total`
/// using cumulative floor differences (`floor(total*(k+1)/n) - floor(total*k/n)`).
///
/// Guarantees exact conservation across all units (`sum_{k=0}^{n-1} == total`), uniform spread,
/// and `max - min <= 1`.
pub fn amortize_unit(
    total: NonNegativeMinorAmount,
    total_units: u32,
    unit_index: u32,
) -> Result<NonNegativeMinorAmount, MoneyError> {
    if total_units == 0 {
        return Err(MoneyError::InvalidAllocation {
            reason: "total_units must be greater than zero",
        });
    }
    if unit_index >= total_units {
        return Err(MoneyError::InvalidAllocation {
            reason: "unit_index must be strictly less than total_units",
        });
    }
    let t = i128::from(total.as_i64());
    let n = i128::from(total_units);
    let k = i128::from(unit_index);
    let prev = (t * k) / n;
    let next = (t * (k + 1)) / n;
    let delta = i64::try_from(next - prev).map_err(|_| MoneyError::Overflow)?;
    NonNegativeMinorAmount::new(delta)
}

fn div_round_i128(
    numerator: i128,
    denominator: i128,
    mode: RoundingMode,
) -> Result<i128, MoneyError> {
    if denominator <= 0 {
        return Err(MoneyError::InvalidAllocation {
            reason: "denominator must be strictly positive",
        });
    }
    let q = numerator / denominator;
    let r = numerator % denominator;
    if r == 0 {
        return Ok(q);
    }

    match mode {
        RoundingMode::Floor => {
            if numerator < 0 {
                q.checked_sub(1).ok_or(MoneyError::Overflow)
            } else {
                Ok(q)
            }
        }
        RoundingMode::Ceil => {
            if numerator > 0 {
                q.checked_add(1).ok_or(MoneyError::Overflow)
            } else {
                Ok(q)
            }
        }
        RoundingMode::HalfUp => {
            let abs_r2 = r
                .unsigned_abs()
                .checked_mul(2)
                .ok_or(MoneyError::Overflow)?;
            let denom_u = denominator.unsigned_abs();
            if abs_r2 >= denom_u {
                if numerator > 0 {
                    q.checked_add(1).ok_or(MoneyError::Overflow)
                } else {
                    q.checked_sub(1).ok_or(MoneyError::Overflow)
                }
            } else {
                Ok(q)
            }
        }
        RoundingMode::HalfEven => {
            let abs_r2 = r
                .unsigned_abs()
                .checked_mul(2)
                .ok_or(MoneyError::Overflow)?;
            let denom_u = denominator.unsigned_abs();
            let round_away = match abs_r2.cmp(&denom_u) {
                core::cmp::Ordering::Greater => true,
                core::cmp::Ordering::Less => false,
                core::cmp::Ordering::Equal => q.unsigned_abs() % 2 == 1,
            };
            if round_away {
                if numerator > 0 {
                    q.checked_add(1).ok_or(MoneyError::Overflow)
                } else {
                    q.checked_sub(1).ok_or(MoneyError::Overflow)
                }
            } else {
                Ok(q)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn currency_code_and_money_enforce_format_and_prevent_cross_currency_ops() {
        assert_eq!(CurrencyCode::parse("CNY"), Ok(CurrencyCode::CNY));
        for bad in ["", "CN", "CNYY", "cny", "CN1", "CN "] {
            assert_eq!(
                CurrencyCode::parse(bad),
                Err(MoneyError::InvalidCurrencyCode)
            );
            assert!(serde_json::from_str::<CurrencyCode>(&format!("\"{bad}\"")).is_err());
        }

        let a = Money::from_minor(1_000, CurrencyCode::CNY);
        let b = Money::from_minor(250, CurrencyCode::CNY);
        let usd = Money::from_minor(250, CurrencyCode::USD);

        assert_eq!(
            a.checked_add(b),
            Ok(Money::from_minor(1_250, CurrencyCode::CNY))
        );
        assert_eq!(
            a.checked_sub(b),
            Ok(Money::from_minor(750, CurrencyCode::CNY))
        );
        assert_eq!(
            a.checked_add(usd),
            Err(MoneyError::CurrencyMismatch {
                expected: CurrencyCode::CNY,
                actual: CurrencyCode::USD,
            })
        );
        assert_eq!(
            a.checked_sub(usd),
            Err(MoneyError::CurrencyMismatch {
                expected: CurrencyCode::CNY,
                actual: CurrencyCode::USD,
            })
        );
    }

    #[test]
    fn non_negative_and_basis_points_validate_on_deserialize() {
        assert_eq!(
            NonNegativeMinorAmount::new(-1),
            Err(MoneyError::NegativeAmount)
        );
        assert!(serde_json::from_str::<NonNegativeMinorAmount>("-1").is_err());
        assert_eq!(
            serde_json::from_str::<NonNegativeMinorAmount>("0").expect("zero"),
            NonNegativeMinorAmount::ZERO
        );

        assert_eq!(
            BasisPoints::new(10_001),
            Err(MoneyError::BasisPointsOutOfRange)
        );
        assert!(serde_json::from_str::<BasisPoints>("10001").is_err());
        assert_eq!(
            serde_json::from_str::<BasisPoints>("10000").expect("full"),
            BasisPoints::FULL
        );
    }

    #[test]
    fn apply_bps_covers_all_rounding_modes_including_half_even_and_negatives() {
        let half = BasisPoints::new(5_000).expect("50%");

        // 1 * 50% = 0.5 -> Floor=0, Ceil=1, HalfUp=1, HalfEven=0 (0 is even)
        assert_eq!(
            apply_bps(MinorAmount(1), half, RoundingMode::Floor),
            Ok(MinorAmount(0))
        );
        assert_eq!(
            apply_bps(MinorAmount(1), half, RoundingMode::Ceil),
            Ok(MinorAmount(1))
        );
        assert_eq!(
            apply_bps(MinorAmount(1), half, RoundingMode::HalfUp),
            Ok(MinorAmount(1))
        );
        assert_eq!(
            apply_bps(MinorAmount(1), half, RoundingMode::HalfEven),
            Ok(MinorAmount(0))
        );

        // 3 * 50% = 1.5 -> HalfEven=2 (2 is even)
        assert_eq!(
            apply_bps(MinorAmount(3), half, RoundingMode::HalfEven),
            Ok(MinorAmount(2))
        );

        // -1 * 50% = -0.5 -> Floor=-1, Ceil=0, HalfUp=-1, HalfEven=0
        assert_eq!(
            apply_bps(MinorAmount(-1), half, RoundingMode::Floor),
            Ok(MinorAmount(-1))
        );
        assert_eq!(
            apply_bps(MinorAmount(-1), half, RoundingMode::Ceil),
            Ok(MinorAmount(0))
        );
        assert_eq!(
            apply_bps(MinorAmount(-1), half, RoundingMode::HalfUp),
            Ok(MinorAmount(-1))
        );
        assert_eq!(
            apply_bps(MinorAmount(-1), half, RoundingMode::HalfEven),
            Ok(MinorAmount(0))
        );

        // -3 * 50% = -1.5 -> HalfEven=-2
        assert_eq!(
            apply_bps(MinorAmount(-3), half, RoundingMode::HalfEven),
            Ok(MinorAmount(-2))
        );

        // Large i64 value must not overflow intermediate multiplication.
        let large = MinorAmount(i64::MAX / 2);
        let rate = BasisPoints::new(2_500).expect("25%");
        assert!(apply_bps(large, rate, RoundingMode::HalfEven).is_ok());
    }

    #[test]
    fn ceil_to_quantum_handles_positive_zero_negative_and_overflow() {
        assert_eq!(ceil_to_quantum(MinorAmount(0), 100), Ok(MinorAmount(0)));
        assert_eq!(ceil_to_quantum(MinorAmount(100), 100), Ok(MinorAmount(100)));
        assert_eq!(ceil_to_quantum(MinorAmount(101), 100), Ok(MinorAmount(200)));
        assert_eq!(
            ceil_to_quantum(MinorAmount(-101), 100),
            Ok(MinorAmount(-100))
        );
        assert_eq!(
            ceil_to_quantum(MinorAmount(-100), 100),
            Ok(MinorAmount(-100))
        );
        assert!(ceil_to_quantum(MinorAmount(100), 0).is_err());
        assert!(ceil_to_quantum(MinorAmount(100), -10).is_err());
        assert_eq!(
            ceil_to_quantum(MinorAmount(i64::MAX), 100),
            Err(MoneyError::Overflow)
        );
    }

    #[test]
    fn allocate_equal_conserves_100_percent_for_positive_zero_and_negative() {
        assert!(allocate_equal(MinorAmount(100), 0).is_err());

        for total in [-100, -1, 0, 1, 10, 100, 99_999] {
            for parts in [1usize, 2, 3, 7, 13] {
                let shares = allocate_equal(MinorAmount(total), parts).expect("allocate");
                assert_eq!(shares.len(), parts);
                let sum: i128 = shares.iter().map(|s| i128::from(s.0)).sum();
                assert_eq!(sum, i128::from(total));
                let min = shares.iter().map(|s| s.0).min().expect("min");
                let max = shares.iter().map(|s| s.0).max().expect("max");
                assert!(max - min <= 1);
            }
        }
        assert_eq!(
            allocate_equal(MinorAmount(10), 3).expect("10/3"),
            vec![MinorAmount(4), MinorAmount(3), MinorAmount(3)]
        );
        assert_eq!(
            allocate_equal(MinorAmount(-10), 3).expect("-10/3"),
            vec![MinorAmount(-4), MinorAmount(-3), MinorAmount(-3)]
        );
    }

    #[test]
    fn allocate_weighted_conserves_100_percent_and_respects_zero_weights() {
        assert!(allocate_weighted(MinorAmount(100), &[]).is_err());
        assert!(allocate_weighted(MinorAmount(100), &[0, 0]).is_err());

        let shares = allocate_weighted(MinorAmount(100), &[1, 0, 1, 1]).expect("weighted");
        assert_eq!(
            shares,
            vec![
                MinorAmount(34),
                MinorAmount(0),
                MinorAmount(33),
                MinorAmount(33),
            ]
        );

        let neg = allocate_weighted(MinorAmount(-100), &[1, 2, 3]).expect("neg weighted");
        let neg_sum: i128 = neg.iter().map(|s| i128::from(s.0)).sum();
        assert_eq!(neg_sum, -100);

        // Large totals + large weights must not overflow u128 intermediates.
        let large_shares =
            allocate_weighted(MinorAmount(i64::MAX / 4), &[u64::MAX / 4, u64::MAX / 4, 1])
                .expect("large weighted");
        let large_sum: i128 = large_shares.iter().map(|s| i128::from(s.0)).sum();
        assert_eq!(large_sum, i128::from(i64::MAX / 4));
    }

    #[test]
    fn amortize_unit_conserves_100_percent_across_all_units() {
        assert!(amortize_unit(NonNegativeMinorAmount::new(100).expect("100"), 0, 0).is_err());
        assert!(amortize_unit(NonNegativeMinorAmount::new(100).expect("100"), 3, 3).is_err());

        for total in [0_i64, 1, 10, 100, 9_999] {
            let amt = NonNegativeMinorAmount::new(total).expect("non-neg");
            for n in [1_u32, 3, 7, 12] {
                let units: Vec<i64> = (0..n)
                    .map(|k| amortize_unit(amt, n, k).expect("unit").as_i64())
                    .collect();
                let sum: i64 = units.iter().sum();
                assert_eq!(sum, total);
                let min = *units.iter().min().expect("min");
                let max = *units.iter().max().expect("max");
                assert!(max - min <= 1);
            }
        }
    }

    #[cfg(feature = "money-decimal")]
    #[test]
    fn money_decimal_lossless_scale_roundtrip_and_rejection() {
        use rust_decimal::Decimal;
        use std::str::FromStr;

        let cents = MinorAmount::new(12_345);
        let dec = cents.to_decimal(2).expect("to_decimal");
        assert_eq!(dec, Decimal::from_str("123.45").expect("dec"));
        assert_eq!(MinorAmount::try_from_decimal(dec, 2), Ok(cents));

        let neg = MinorAmount::new(-50);
        let neg_dec = neg.to_decimal(2).expect("neg to_decimal");
        assert_eq!(neg_dec, Decimal::from_str("-0.50").expect("neg dec"));
        assert_eq!(MinorAmount::try_from_decimal(neg_dec, 2), Ok(neg));

        let zero_scale = MinorAmount::new(999);
        assert_eq!(
            MinorAmount::try_from_decimal(zero_scale.to_decimal(0).expect("s0"), 0),
            Ok(zero_scale)
        );

        // Lossy fractional digit beyond scale rejected.
        let lossy = Decimal::from_str("12.345").expect("lossy");
        assert_eq!(
            MinorAmount::try_from_decimal(lossy, 2),
            Err(MoneyError::DecimalPrecisionLoss { scale: 2 })
        );
        // Invalid scale > 28 rejected.
        assert_eq!(
            cents.to_decimal(29),
            Err(MoneyError::InvalidDecimalScale { scale: 29 })
        );
        assert_eq!(
            MinorAmount::try_from_decimal(dec, 29),
            Err(MoneyError::InvalidDecimalScale { scale: 29 })
        );
        // Overflow beyond i64::MAX rejected.
        let huge = Decimal::from_str("999999999999999999999").expect("huge");
        assert_eq!(
            MinorAmount::try_from_decimal(huge, 2),
            Err(MoneyError::Overflow)
        );
    }
}
