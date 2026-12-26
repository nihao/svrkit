//! Compile-time + runtime `UNNEST` parallel column and PostgreSQL bind-parameter bound checks.

use thiserror::Error;

/// Conservative PostgreSQL bind parameter ceiling per query (`i16::MAX`).
pub const MAX_PG_BIND_PARAMETERS: usize = 32_767;

/// Default maximum row count permitted in a single `UNNEST` batch.
pub const DEFAULT_UNNEST_MAX_ROWS: usize = 10_000;

/// Column length metadata passed to [`check_unnest_bounds`] and `assert_unnest_bounds!`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnnestColumnLen {
    pub name: &'static str,
    pub len: usize,
}

/// Pure validation error returned by [`check_unnest_bounds`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum UnnestBoundsError {
    #[error("UNNEST max_rows must be greater than zero")]
    ZeroMaxRows,
    #[error("UNNEST requires at least one parallel column slice")]
    EmptyColumns,
    #[error(
        "UNNEST bind parameter count {total} ({columns} columns + {extra_params} extra) exceeds PostgreSQL limit {MAX_PG_BIND_PARAMETERS}"
    )]
    BindParameterLimitExceeded {
        columns: usize,
        extra_params: usize,
        total: usize,
    },
    #[error(
        "UNNEST column length mismatch: `{column}` has {actual} elements, expected {expected} (matching `{first_column}`)"
    )]
    ColumnLengthMismatch {
        first_column: &'static str,
        column: &'static str,
        expected: usize,
        actual: usize,
    },
    #[error("UNNEST batch row count {rows} exceeds max_rows {max_rows}")]
    MaxRowsExceeded { rows: usize, max_rows: usize },
}

/// Validates parallel `UNNEST` column slices against equal length, `max_rows`, and PostgreSQL's
/// bind parameter ceiling (`columns.len() + extra_params <= MAX_PG_BIND_PARAMETERS`).
pub fn check_unnest_bounds(
    columns: &[UnnestColumnLen],
    max_rows: usize,
    extra_params: usize,
) -> Result<usize, UnnestBoundsError> {
    if max_rows == 0 {
        return Err(UnnestBoundsError::ZeroMaxRows);
    }
    let Some((first, rest)) = columns.split_first() else {
        return Err(UnnestBoundsError::EmptyColumns);
    };
    let total = columns.len().saturating_add(extra_params);
    if total > MAX_PG_BIND_PARAMETERS {
        return Err(UnnestBoundsError::BindParameterLimitExceeded {
            columns: columns.len(),
            extra_params,
            total,
        });
    }
    for col in rest {
        if col.len != first.len {
            return Err(UnnestBoundsError::ColumnLengthMismatch {
                first_column: first.name,
                column: col.name,
                expected: first.len,
                actual: col.len,
            });
        }
    }
    if first.len > max_rows {
        return Err(UnnestBoundsError::MaxRowsExceeded {
            rows: first.len,
            max_rows,
        });
    }
    Ok(first.len)
}

#[doc(hidden)]
#[inline]
pub const fn __unnest_slice_len<T>(column: &[T]) -> usize {
    column.len()
}

#[doc(hidden)]
#[inline]
pub const fn __unnest_col(name: &'static str, len: usize) -> UnnestColumnLen {
    UnnestColumnLen { name, len }
}

#[doc(hidden)]
#[expect(
    clippy::panic,
    reason = "assert_unnest_bounds! explicitly panics on invariant violation"
)]
pub fn __assert_unnest_bounds_impl(
    columns: &[UnnestColumnLen],
    max_rows: usize,
    extra_params: usize,
) -> usize {
    match check_unnest_bounds(columns, max_rows, extra_params) {
        Ok(len) => len,
        Err(err) => panic!("{err}"),
    }
}

/// Validates parallel column slices destined for a PostgreSQL `UNNEST(...)` batch statement.
///
/// Guarantees:
/// - At least one column slice is provided (compile-time).
/// - Column count (+ optional `extra_params`) does not exceed [`crate::MAX_PG_BIND_PARAMETERS`].
/// - Every parallel column slice has the exact same length.
/// - Batch row count does not exceed `max_rows` (default: [`crate::DEFAULT_UNNEST_MAX_ROWS`]).
///
/// Returns the validated batch row count (`usize`).
///
/// # Examples
///
/// ```
/// use svrkit_postgres::assert_unnest_bounds;
///
/// let ids = [1_i64, 2, 3];
/// let labels = ["a", "b", "c"];
/// assert_eq!(assert_unnest_bounds!(&ids, &labels), 3);
/// assert_eq!(assert_unnest_bounds!(max_rows: 10; &ids, &labels), 3);
/// assert_eq!(assert_unnest_bounds!(max_rows: 10, extra_params: 2; &ids, &labels), 3);
/// ```
#[macro_export]
macro_rules! assert_unnest_bounds {
    (max_rows: $max_rows:expr, extra_params: $extra_params:expr; $($col:expr),+ $(,)?) => {{
        const _UNNEST_COLS: usize = [$(stringify!($col)),+].len();
        const {
            assert!(_UNNEST_COLS >= 1, "UNNEST requires at least one column");
            assert!(
                _UNNEST_COLS <= $crate::MAX_PG_BIND_PARAMETERS,
                "UNNEST column count exceeds PostgreSQL bind parameter limit"
            );
        }
        $crate::unnest::__assert_unnest_bounds_impl(
            &[
                $(
                    $crate::unnest::__unnest_col(
                        stringify!($col),
                        $crate::unnest::__unnest_slice_len($col),
                    )
                ),+
            ],
            $max_rows,
            $extra_params,
        )
    }};
    (max_rows: $max_rows:expr; $($col:expr),+ $(,)?) => {
        $crate::assert_unnest_bounds!(max_rows: $max_rows, extra_params: 0; $($col),+)
    };
    ($($col:expr),+ $(,)?) => {
        $crate::assert_unnest_bounds!(max_rows: $crate::DEFAULT_UNNEST_MAX_ROWS, extra_params: 0; $($col),+)
    };
}

#[cfg(test)]
mod tests {
    use crate::MAX_PG_BIND_PARAMETERS;

    #[test]
    fn assert_unnest_bounds_accepts_equal_and_empty_slices() {
        let ids = vec![1_i64, 2, 3];
        let labels = ["a", "b", "c"];
        assert_eq!(crate::assert_unnest_bounds!(&ids, &labels), 3);
        assert_eq!(crate::assert_unnest_bounds!(max_rows: 3; &ids, &labels), 3);
        assert_eq!(
            crate::assert_unnest_bounds!(max_rows: 3, extra_params: 4; &ids, &labels),
            3
        );
        assert_eq!(
            crate::assert_unnest_bounds!(&[] as &[i64], &[] as &[&str]),
            0
        );
    }

    #[test]
    #[should_panic(expected = "UNNEST column length mismatch")]
    fn assert_unnest_bounds_rejects_mismatched_column_lengths() {
        let _ = crate::assert_unnest_bounds!(&[1_i64, 2, 3], &["a", "b"]);
    }

    #[test]
    #[should_panic(expected = "exceeds max_rows")]
    fn assert_unnest_bounds_rejects_oversized_batch() {
        let _ = crate::assert_unnest_bounds!(max_rows: 2; &[1_i64, 2, 3], &["a", "b", "c"]);
    }

    #[test]
    #[should_panic(expected = "exceeds PostgreSQL limit")]
    fn assert_unnest_bounds_rejects_excessive_extra_bind_parameters() {
        let _ = crate::assert_unnest_bounds!(
            max_rows: 10,
            extra_params: MAX_PG_BIND_PARAMETERS;
            &[1_i64],
        );
    }
}
