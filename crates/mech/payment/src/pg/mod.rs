//! Native PostgreSQL persistence for `svrkit-payment` built as a blanket extension
//! ([`PgPaymentTxExt`]) over [`svrkit_pg::PgTxEnv`].

mod ddl;
mod repo;

pub use ddl::{payment_migration, payment_schema_ddl};
pub use repo::{PgPaymentError, PgPaymentRepo, PgPaymentTxExt, WebhookIngestOutcome};
