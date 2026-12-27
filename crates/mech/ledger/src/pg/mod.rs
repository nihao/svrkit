//! Native PostgreSQL persistence for `svrkit-ledger` built as a blanket extension
//! ([`PgLedgerTxExt`]) over [`svrkit_pg::PgTxEnv`].

mod ddl;
mod repo;

pub use ddl::{ledger_migration, ledger_schema_ddl};
pub use repo::{PgLedgerError, PgLedgerRepo, PgLedgerTxExt};
