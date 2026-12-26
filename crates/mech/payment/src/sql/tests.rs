//! SQLite (`:memory:` and WAL file) shared contract tests for [`SqlPaymentPoolStore`].

use svrkit_db::{Db, SqlitePoolConfig};

use super::{SqlPaymentPoolStore, SqlPaymentStore};

#[cfg(feature = "testing")]
#[tokio::test]
async fn sql_payment_pool_store_passes_shared_contract_on_in_memory_and_wal() {
    let mem = Db::open_in_memory().await.expect("in-memory db");
    mem.migrate(&[SqlPaymentStore::new().migration(1)])
        .await
        .expect("migrate mem");
    let mem_store = SqlPaymentPoolStore::new(mem);
    crate::testing::contract::run_payment_contract(&mem_store)
        .await
        .expect("in-memory sqlite payment store must pass shared contract");

    let dir = tempfile::tempdir().expect("tempdir");
    let wal = Db::open_sqlite_file(
        dir.path().join("payment.db"),
        SqlitePoolConfig::new().with_read_pool_size(2),
    )
    .await
    .expect("wal db");
    wal.migrate(&[SqlPaymentStore::new().migration(1)])
        .await
        .expect("migrate wal");
    let wal_store = SqlPaymentPoolStore::new(wal);
    crate::testing::contract::run_payment_contract(&wal_store)
        .await
        .expect("wal sqlite payment store must pass shared contract");
}
