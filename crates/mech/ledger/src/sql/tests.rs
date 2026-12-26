//! SQLite (`:memory:` and WAL file) shared contract tests for [`SqlLedgerPoolStore`].

use svrkit_db::{Db, SqlitePoolConfig};

use super::{SqlLedgerPoolStore, SqlLedgerStore};

#[cfg(feature = "testing")]
#[tokio::test]
async fn sql_ledger_pool_store_passes_shared_contract_on_in_memory_and_wal() {
    let mem = Db::open_in_memory().await.expect("in-memory db");
    mem.migrate(&[SqlLedgerStore::new().migration(1)])
        .await
        .expect("migrate mem");
    let mem_store = SqlLedgerPoolStore::new(mem);
    crate::testing::contract::run_ledger_contract(&mem_store)
        .await
        .expect("in-memory sqlite ledger store must pass shared contract");

    let dir = tempfile::tempdir().expect("tempdir");
    let wal = Db::open_sqlite_file(
        dir.path().join("ledger.db"),
        SqlitePoolConfig::new().with_read_pool_size(2),
    )
    .await
    .expect("wal db");
    wal.migrate(&[SqlLedgerStore::new().migration(1)])
        .await
        .expect("migrate wal");
    let wal_store = SqlLedgerPoolStore::new(wal);
    crate::testing::contract::run_ledger_contract(&wal_store)
        .await
        .expect("wal sqlite ledger store must pass shared contract");
}
