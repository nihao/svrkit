//! SQLite (`:memory:` and WAL file) shared contract & cancellation safety tests for
//! [`SqlIamPoolStore`].

#[cfg(all(feature = "identity", feature = "access", feature = "testing"))]
#[tokio::test]
async fn sql_iam_pool_store_passes_shared_contracts_on_in_memory_and_wal() {
    use svrkit_db::{Db, SqlitePoolConfig};

    use super::{SqlIamPoolStore, SqlIamStore};

    let iam = SqlIamStore::new();
    let migrations = [iam.identity_migration(1), iam.authz_audit_migration(2)];

    let mem = Db::open_in_memory().await.expect("mem db");
    mem.migrate(&migrations).await.expect("migrate mem");
    let mem_store = SqlIamPoolStore::new(mem);
    crate::testing::contract::run_identity_contract(&mem_store, &mem_store)
        .await
        .expect("in-memory identity contract");
    crate::testing::contract::run_audit_contract(&mem_store)
        .await
        .expect("in-memory audit contract");

    let dir = tempfile::tempdir().expect("tempdir");
    let wal = Db::open_sqlite_file(
        dir.path().join("iam.db"),
        SqlitePoolConfig::new().with_read_pool_size(2),
    )
    .await
    .expect("wal db");
    wal.migrate(&migrations).await.expect("migrate wal");
    let wal_store = SqlIamPoolStore::new(wal);
    crate::testing::contract::run_identity_contract(&wal_store, &wal_store)
        .await
        .expect("wal identity contract");
    crate::testing::contract::run_audit_contract(&wal_store)
        .await
        .expect("wal audit contract");
}
