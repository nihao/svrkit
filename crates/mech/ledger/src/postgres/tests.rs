//! PostgreSQL ledger adapter unit tests.

use super::*;

#[test]
fn pg_ledger_schema_ddl_is_schema_qualified_with_integrity_checks() {
    let store = PgLedgerStore::new("finance").expect("store");
    let ddl = store.schema_ddl();
    assert!(ddl.contains("\"finance\".\"ledger_accounts\""));
    assert!(ddl.contains("\"finance\".\"ledger_journals\""));
    assert!(ddl.contains("\"finance\".\"ledger_entries\""));
    assert!(ddl.contains("\"finance\".\"ledger_holds\""));
    assert!(ddl.contains("idx_finance_ledger_entries_account"));
    assert!(ddl.contains("CHECK (captured_minor + released_minor <= amount_minor)"));
}
