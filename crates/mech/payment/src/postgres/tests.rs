//! PostgreSQL payment DDL unit tests.

use super::*;

#[test]
fn pg_payment_schema_ddl_is_schema_qualified_with_refund_ceiling_check() {
    let store = PgPaymentStore::new("pay").expect("store");
    let ddl = store.schema_ddl();
    assert!(ddl.contains("\"pay\".\"payment_intents\""));
    assert!(ddl.contains("\"pay\".\"refund_intents\""));
    assert!(ddl.contains("\"pay\".\"payment_provider_events\""));
    assert!(ddl.contains("idx_pay_refund_intents_payment"));
    assert!(ddl.contains("CHECK (refunded_minor + pending_refund_minor <= captured_minor)"));
}
