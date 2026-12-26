use super::*;

#[test]
fn reexports_constant_time_eq_without_io() {
    assert!(constant_time_eq(b"token", b"token"));
    assert!(!constant_time_eq(b"token", b"other"));
}
