//! Compile-time + runtime `UNNEST` parallel column and PostgreSQL bind-parameter bound checks.

use crate::pure::{UnnestColumnLen, check_unnest_bounds};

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
