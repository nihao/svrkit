#![forbid(unsafe_code)]
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "test suite assertions and helpers"
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use svrkit_core::{
    ApplicationError, ClassifyRetry, EpochMs, ErrorExposure, ErrorKind, IdempotencyKey,
    IdempotencyScope, RetryClass, compute_payload_sha256_bytes,
};
use svrkit_runtime::{EpochClock, Lifecycle, ReadinessCode, ReadinessRegistry};
use svrkit_sqlite::rusqlite::params;
use svrkit_sqlite::{
    IdempotentExecution, Migration, SCOPED_IDEMPOTENCY_RECEIPTS_TABLE, SqliteError,
    SqliteIdempotencyReceipt, SqliteIdempotencyStore, SqlitePool, SqlitePoolConfig,
    SynchronousMode,
};

struct TempDbDir {
    dir: PathBuf,
}

impl TempDbDir {
    fn new(prefix: &str) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("svrkit_sqlite_{prefix}_{pid}_{id}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self { dir }
    }

    fn db_path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn dir(&self) -> &Path {
        &self.dir
    }
}

impl Drop for TempDbDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(self.dir());
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct OrderReq {
    sku: String,
    qty: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct OrderResp {
    order_id: String,
    qty: u32,
}

const APP_MIGRATIONS: &[Migration] = &[
    SqliteIdempotencyStore::new().migration(1),
    Migration::new(
        2,
        "create_counters_and_orders",
        "CREATE TABLE counters (id INTEGER PRIMARY KEY, val INTEGER NOT NULL); \
         INSERT INTO counters (id, val) VALUES (1, 0); \
         CREATE TABLE orders (id TEXT PRIMARY KEY, sku TEXT NOT NULL, qty INTEGER NOT NULL);",
    ),
];

#[test]
fn file_mode_multi_thread_barrier_concurrent_writes_and_lock_wait_stats() {
    let temp = TempDbDir::new("concurrent_writes");
    let pool = SqlitePool::open_file_with_config(
        temp.db_path("writes.db"),
        SqlitePoolConfig::new()
            .with_read_pool_size(3)
            .with_synchronous(SynchronousMode::Normal),
    )
    .expect("open file pool");

    assert!(!pool.is_in_memory());
    assert_eq!(pool.reader_count(), 3);

    pool.migrate(APP_MIGRATIONS).expect("migrate");

    let threads = 8_usize;
    let iters_per_thread = 10_usize;
    let barrier = Arc::new(Barrier::new(threads));

    let mut handles = Vec::with_capacity(threads);
    for _ in 0..threads {
        let p = pool.clone();
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for _ in 0..iters_per_thread {
                p.write_tx::<_, SqliteError, _>(|tx| {
                    tx.execute("UPDATE counters SET val = val + 1 WHERE id = 1", [])?;
                    Ok(())
                })
                .expect("write_tx succeeds without SQLITE_BUSY");
            }
        }));
    }

    for h in handles {
        h.join().expect("worker joined");
    }

    let total: i64 = pool
        .read::<_, SqliteError, _>(|conn| {
            Ok(conn.query_row("SELECT val FROM counters WHERE id = 1", [], |r| r.get(0))?)
        })
        .expect("read final count");
    assert_eq!(total, i64::try_from(threads * iters_per_thread).unwrap());

    let stats = pool.write_lock_wait_stats();
    // 1 migration write_tx + (threads * iters_per_thread) write_tx calls.
    assert_eq!(
        stats.acquisitions,
        1 + u64::try_from(threads * iters_per_thread).unwrap()
    );
    assert!(stats.max_wait_micros <= stats.total_wait_micros);
    assert_eq!(
        stats.avg_wait_micros(),
        stats.total_wait_micros / stats.acquisitions
    );
}

#[test]
fn file_mode_wal_reader_snapshot_visibility_and_non_blocking_during_immediate_write() {
    let temp = TempDbDir::new("wal_snapshot");
    let pool = SqlitePool::open_file_with_config(
        temp.db_path("snapshot.db"),
        SqlitePoolConfig::new().with_read_pool_size(2),
    )
    .expect("open file pool");
    pool.migrate(APP_MIGRATIONS).expect("migrate");

    // Seed initial committed row (1).
    pool.write_tx::<_, SqliteError, _>(|tx| {
        tx.execute(
            "INSERT INTO orders (id, sku, qty) VALUES ('ord-1', 'shoe', 1)",
            [],
        )?;
        Ok(())
    })
    .expect("seed ord-1");

    // Part A: Writer holds an active IMMEDIATE transaction with an uncommitted row.
    // WAL readers MUST NOT block and MUST NOT see the uncommitted row.
    let (writer_in_tx_tx, writer_in_tx_rx) = mpsc::channel::<()>();
    let (release_writer_tx, release_writer_rx) = mpsc::channel::<()>();

    let writer_pool = pool.clone();
    let writer_handle = thread::spawn(move || {
        writer_pool
            .write_tx::<_, SqliteError, _>(|tx| {
                tx.execute(
                    "INSERT INTO orders (id, sku, qty) VALUES ('ord-2', 'hat', 2)",
                    [],
                )?;
                writer_in_tx_tx.send(()).expect("signal writer active");
                release_writer_rx.recv().expect("wait for release");
                Ok(())
            })
            .expect("writer commits");
    });

    writer_in_tx_rx.recv().expect("writer is inside tx");

    // Reader executes immediately while writer holds IMMEDIATE lock.
    let count_during_write: i64 = pool
        .read::<_, SqliteError, _>(|conn| {
            Ok(conn.query_row("SELECT COUNT(*) FROM orders", [], |r| r.get(0))?)
        })
        .expect("WAL read does not block");
    assert_eq!(count_during_write, 1);

    // Readiness check uses a reader and succeeds even while writer holds lock.
    pool.check_ready()
        .expect("readiness probe uses reader and does not block on writer");

    release_writer_tx.send(()).expect("release writer");
    writer_handle.join().expect("writer joined");

    let count_after_commit: i64 = pool
        .read::<_, SqliteError, _>(|conn| {
            Ok(conn.query_row("SELECT COUNT(*) FROM orders", [], |r| r.get(0))?)
        })
        .expect("read after commit");
    assert_eq!(count_after_commit, 2);

    // Part B: Reader pins a WAL snapshot inside `read_tx`, writer commits a 3rd row mid-flight,
    // reader's second SELECT in the same `read_tx` MUST still observe the pinned snapshot (2).
    let (reader_pinned_tx, reader_pinned_rx) = mpsc::channel::<()>();
    let (writer_committed_tx, writer_committed_rx) = mpsc::channel::<()>();

    let reader_pool = pool.clone();
    let reader_handle = thread::spawn(move || {
        reader_pool
            .read_tx::<_, SqliteError, _>(|tx| {
                let first: i64 = tx.query_row("SELECT COUNT(*) FROM orders", [], |r| r.get(0))?;
                reader_pinned_tx.send(()).expect("signal snapshot pinned");
                writer_committed_rx.recv().expect("wait for writer commit");
                let second: i64 = tx.query_row("SELECT COUNT(*) FROM orders", [], |r| r.get(0))?;
                Ok((first, second))
            })
            .expect("read_tx succeeds")
    });

    reader_pinned_rx.recv().expect("reader pinned snapshot");

    pool.write_tx::<_, SqliteError, _>(|tx| {
        tx.execute(
            "INSERT INTO orders (id, sku, qty) VALUES ('ord-3', 'cap', 3)",
            [],
        )?;
        Ok(())
    })
    .expect("commit ord-3");
    writer_committed_tx.send(()).expect("notify reader");

    let (first_seen, second_seen) = reader_handle.join().expect("reader joined");
    assert_eq!(first_seen, 2);
    assert_eq!(
        second_seen, 2,
        "read_tx must preserve pinned WAL snapshot across concurrent commits"
    );

    let latest: i64 = pool
        .read::<_, SqliteError, _>(|conn| {
            Ok(conn.query_row("SELECT COUNT(*) FROM orders", [], |r| r.get(0))?)
        })
        .expect("fresh read sees committed row");
    assert_eq!(latest, 3);
}

#[test]
fn file_mode_round_robin_readers_and_query_only_accidental_write_rejection() {
    let temp = TempDbDir::new("query_only");
    // 0 readers in file mode is rejected cleanly.
    let bad_cfg = SqlitePool::open_file_with_config(
        temp.db_path("bad_cfg.db"),
        SqlitePoolConfig::new().with_read_pool_size(0),
    );
    assert!(matches!(bad_cfg, Err(SqliteError::InvalidConfig(_))));

    let pool = SqlitePool::open_file_with_config(
        temp.db_path("ro.db"),
        SqlitePoolConfig::new().with_read_pool_size(3),
    )
    .expect("open file pool");
    pool.migrate(APP_MIGRATIONS).expect("migrate");

    // Accidental DML in `read` is blocked by PRAGMA query_only = ON.
    let err = pool
        .read::<_, SqliteError, _>(|conn| {
            conn.execute(
                "INSERT INTO orders (id, sku, qty) VALUES ('bad', 'x', 1)",
                [],
            )?;
            Ok(())
        })
        .expect_err("read must reject INSERT");
    assert!(err.is_read_only_violation());
    assert_eq!(err.retry_class(), RetryClass::Permanent);

    // Accidental DDL in `read` is blocked.
    let ddl_err = pool
        .read::<_, SqliteError, _>(|conn| {
            conn.execute_batch("CREATE TABLE sneaky (id INTEGER PRIMARY KEY);")?;
            Ok(())
        })
        .expect_err("read must reject DDL");
    assert!(ddl_err.is_read_only_violation());

    // Accidental DML in `read_tx` is blocked.
    let tx_err = pool
        .read_tx::<_, SqliteError, _>(|tx| {
            tx.execute("UPDATE counters SET val = 999 WHERE id = 1", [])?;
            Ok(())
        })
        .expect_err("read_tx must reject UPDATE");
    assert!(tx_err.is_read_only_violation());

    // Prove all 3 reader connections can execute truly concurrently without deadlocking.
    let barrier = Arc::new(Barrier::new(3));
    let mut handles = Vec::new();
    for _ in 0..3 {
        let p = pool.clone();
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            p.read::<_, SqliteError, _>(|conn| {
                b.wait();
                let v: i64 = conn.query_row("PRAGMA query_only;", [], |r| r.get(0))?;
                Ok(v)
            })
            .expect("concurrent reader succeeds")
        }));
    }
    for h in handles {
        assert_eq!(h.join().expect("reader joined"), 1);
    }
}

#[test]
fn file_mode_same_key_idempotency_race_applies_only_once() {
    let temp = TempDbDir::new("idem_race");
    let clock = EpochClock::fixed_millis(1_700_000_000_000);
    let pool = SqlitePool::open_file_with_config(
        temp.db_path("race.db"),
        SqlitePoolConfig::new()
            .with_read_pool_size(2)
            .with_clock(clock),
    )
    .expect("open file pool");
    pool.migrate(APP_MIGRATIONS).expect("migrate");

    let req = OrderReq {
        sku: "bike".to_owned(),
        qty: 4,
    };
    let digest = compute_payload_sha256_bytes(&req).expect("hash");
    let key = IdempotencyKey::parse_printable_128("idem-race-key-01").expect("key");
    let scope = IdempotencyScope::new("TENANT", "t-1").expect("scope");
    let store = SqliteIdempotencyStore::new();

    let threads = 8_usize;
    let barrier = Arc::new(Barrier::new(threads));
    let applied_count = Arc::new(AtomicUsize::new(0));

    let mut handles = Vec::with_capacity(threads);
    for _ in 0..threads {
        let p = pool.clone();
        let b = Arc::clone(&barrier);
        let counter = Arc::clone(&applied_count);
        let key = key.clone();
        let scope = scope.clone();
        let sku = req.sku.clone();
        let qty = req.qty;

        handles.push(thread::spawn(move || {
            b.wait();
            let now = EpochMs::from_millis(p.clock().now_millis());
            p.write_tx::<IdempotentExecution<SqliteIdempotencyReceipt<OrderResp>>, ApplicationError, _>(
                |tx| {
                    store.execute(tx, &scope, "create_order", &key, &digest, now, |tx| {
                        let seq = counter.fetch_add(1, Ordering::AcqRel) + 1;
                        let order_id = format!("ord-{seq}");
                        tx.execute(
                            "INSERT INTO orders (id, sku, qty) VALUES (?1, ?2, ?3)",
                            params![order_id, sku, i64::from(qty)],
                        )
                        .map_err(SqliteError::from)?;
                        Ok(SqliteIdempotencyReceipt::with_code(
                            201,
                            OrderResp { order_id, qty },
                        ))
                    })
                },
            )
            .expect("idempotent race call succeeds")
        }));
    }

    let results: Vec<IdempotentExecution<SqliteIdempotencyReceipt<OrderResp>>> = handles
        .into_iter()
        .map(|h| h.join().expect("thread joined"))
        .collect();

    assert_eq!(
        applied_count.load(Ordering::Acquire),
        1,
        "mutation closure must execute exactly once under same-key concurrency"
    );

    let fresh_count = results.iter().filter(|r| r.is_executed()).count();
    let replay_count = results.iter().filter(|r| r.is_replayed()).count();
    assert_eq!(fresh_count, 1);
    assert_eq!(replay_count, threads - 1);

    for res in &results {
        let receipt = res.receipt().expect("executed or replayed");
        assert_eq!(receipt.code, 201);
        assert_eq!(
            receipt.payload,
            OrderResp {
                order_id: "ord-1".to_owned(),
                qty: 4,
            }
        );
    }

    let db_orders: i64 = pool
        .read::<_, SqliteError, _>(|conn| {
            Ok(conn.query_row("SELECT COUNT(*) FROM orders", [], |r| r.get(0))?)
        })
        .expect("count orders");
    assert_eq!(db_orders, 1);
}

#[test]
fn file_mode_transaction_rollback_and_idempotency_rollback() {
    let temp = TempDbDir::new("rollback");
    let pool = SqlitePool::open_file(temp.db_path("rollback.db")).expect("open file pool");
    pool.migrate(APP_MIGRATIONS).expect("migrate");
    let store = SqliteIdempotencyStore::new();

    // 1. Plain write_tx error rolls back cleanly.
    let err = pool
        .write_tx::<(), ApplicationError, _>(|tx| {
            tx.execute(
                "INSERT INTO orders (id, sku, qty) VALUES ('rolled-back', 'ball', 1)",
                [],
            )
            .map_err(SqliteError::from)?;
            Err(ApplicationError::conflict("ABORTED", "business rule abort"))
        })
        .expect_err("must roll back");
    assert_eq!(err.kind(), ErrorKind::Conflict);
    assert!(!err.is_internal());

    let count: i64 = pool
        .read::<_, SqliteError, _>(|conn| {
            Ok(conn.query_row("SELECT COUNT(*) FROM orders", [], |r| r.get(0))?)
        })
        .expect("count");
    assert_eq!(count, 0);

    // 2. Failing idempotent closure rolls back both business row AND receipt row (no leaked intermediate data).
    let key = IdempotencyKey::parse_printable_128("rollback-key").expect("key");
    let digest = compute_payload_sha256_bytes(&OrderReq {
        sku: "ball".to_owned(),
        qty: 2,
    })
    .expect("hash");
    let scope = IdempotencyScope::new("USER", "1").expect("scope");

    let err = pool
        .write_tx::<IdempotentExecution<SqliteIdempotencyReceipt<OrderResp>>, ApplicationError, _>(
            |tx| {
                store.execute(
                    tx,
                    &scope,
                    "create_order",
                    &key,
                    &digest,
                    EpochMs::from_millis(1_700_000_000_000),
                    |tx| {
                        tx.execute(
                            "INSERT INTO orders (id, sku, qty) VALUES ('ord-fail', 'ball', 2)",
                            [],
                        )
                        .map_err(SqliteError::from)?;
                        Err(ApplicationError::validation("OUT_OF_STOCK", "Out of stock"))
                    },
                )
            },
        )
        .expect_err("closure failure rolls back");
    assert_eq!(err.kind(), ErrorKind::Validation);
    assert!(!err.is_internal());

    let receipt_count: i64 = pool
        .read::<_, SqliteError, _>(|conn| {
            Ok(
                conn.query_row("SELECT COUNT(*) FROM idempotency_receipts", [], |r| {
                    r.get(0)
                })?,
            )
        })
        .expect("count receipts");
    assert_eq!(receipt_count, 0);

    let count: i64 = pool
        .read::<_, SqliteError, _>(|conn| {
            Ok(conn.query_row("SELECT COUNT(*) FROM orders", [], |r| r.get(0))?)
        })
        .expect("count");
    assert_eq!(count, 0);

    // 3. Receipt storage failure (e.g. out-of-range receipt code) after intermediate business write
    //    rolls back both the intermediate business row and the receipt row.
    let bad_code_err = pool
        .write_tx::<IdempotentExecution<SqliteIdempotencyReceipt<OrderResp>>, SqliteError, _>(
            |tx| {
                store.execute(
                    tx,
                    &scope,
                    "create_order",
                    &key,
                    &digest,
                    EpochMs::from_millis(1_700_000_000_250),
                    |tx| {
                        tx.execute(
                            "INSERT INTO orders (id, sku, qty) VALUES ('ord-bad-code', 'ball', 2)",
                            [],
                        )?;
                        Ok(SqliteIdempotencyReceipt::with_code(
                            999,
                            OrderResp {
                                order_id: "ord-bad-code".to_owned(),
                                qty: 2,
                            },
                        ))
                    },
                )
            },
        )
        .expect_err("invalid receipt code must fail and roll back");
    assert!(matches!(
        bad_code_err,
        SqliteError::InvalidReceiptCode { code: 999 }
    ));
    assert_eq!(bad_code_err.retry_class(), RetryClass::Permanent);

    let count_after_bad_code: i64 = pool
        .read::<_, SqliteError, _>(|conn| {
            Ok(conn.query_row("SELECT COUNT(*) FROM orders", [], |r| r.get(0))?)
        })
        .expect("count after bad code");
    assert_eq!(count_after_bad_code, 0);
    let receipt_count_after_bad: i64 = pool
        .read::<_, SqliteError, _>(|conn| {
            Ok(
                conn.query_row("SELECT COUNT(*) FROM idempotency_receipts", [], |r| {
                    r.get(0)
                })?,
            )
        })
        .expect("count receipts");
    assert_eq!(receipt_count_after_bad, 0);

    // 4. Follow-up retry with the exact same key now succeeds fresh.
    let ok = pool
        .write_tx::<IdempotentExecution<SqliteIdempotencyReceipt<OrderResp>>, ApplicationError, _>(
            |tx| {
                store.execute(
                    tx,
                    &scope,
                    "create_order",
                    &key,
                    &digest,
                    EpochMs::from_millis(1_700_000_000_500),
                    |tx| {
                        tx.execute(
                            "INSERT INTO orders (id, sku, qty) VALUES ('ord-ok', 'ball', 2)",
                            [],
                        )
                        .map_err(SqliteError::from)?;
                        Ok(SqliteIdempotencyReceipt::with_code(
                            201,
                            OrderResp {
                                order_id: "ord-ok".to_owned(),
                                qty: 2,
                            },
                        ))
                    },
                )
            },
        )
        .expect("retry succeeds fresh");
    assert!(ok.is_executed());
    assert_eq!(ok.receipt().expect("receipt").code, 201);
}

#[test]
fn file_mode_idempotency_replay_mismatches_and_corrupt_facts() {
    let temp = TempDbDir::new("idem_replay_conflict");
    let pool = SqlitePool::open_file(temp.db_path("idem.db")).expect("open file pool");
    pool.migrate(APP_MIGRATIONS).expect("migrate");
    let store = SqliteIdempotencyStore::new();

    let req = OrderReq {
        sku: "racket".to_owned(),
        qty: 3,
    };
    let digest_a = compute_payload_sha256_bytes(&req).expect("hash a");
    let digest_b = compute_payload_sha256_bytes(&OrderReq {
        sku: "racket".to_owned(),
        qty: 9,
    })
    .expect("hash b");
    let key = IdempotencyKey::parse_printable_128("receipt-key-201").expect("key");
    let scope_a = IdempotencyScope::new("ACCT", "a").expect("scope a");
    let scope_other = IdempotencyScope::new("ACCT", "other").expect("scope other");
    let scope_corrupt = IdempotencyScope::new("ACCT", "corrupt").expect("scope corrupt");

    // Pre-seed idempotency_receipts row directly.
    pool.write_tx::<_, SqliteError, _>(|tx| {
        tx.execute(
            "INSERT INTO idempotency_receipts \
             (scope_kind, scope_key, resource_kind, idempotency_key, command_digest, receipt_code, receipt_json, created_at_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                scope_a.scope_kind(),
                scope_a.scope_key(),
                "POST /v1/orders",
                key.as_str(),
                &digest_a[..],
                201_i64,
                r#"{"order_id":"ord-seeded","qty":3}"#,
                1_650_000_000_000_i64,
            ],
        )?;
        Ok(())
    })
    .expect("seed receipt row");

    // 1. Replay preserves receipt code 201 verbatim and does NOT execute closure.
    let called = Arc::new(AtomicUsize::new(0));
    let called_c = Arc::clone(&called);
    let replay = pool
        .write_tx::<IdempotentExecution<SqliteIdempotencyReceipt<OrderResp>>, ApplicationError, _>(
            |tx| {
                store.execute(
                    tx,
                    &scope_a,
                    "POST /v1/orders",
                    &key,
                    &digest_a,
                    EpochMs::from_millis(1_700_000_000_000),
                    |_tx| {
                        called_c.fetch_add(1, Ordering::AcqRel);
                        Ok(SqliteIdempotencyReceipt::new(OrderResp {
                            order_id: "should-not-run".to_owned(),
                            qty: 0,
                        }))
                    },
                )
            },
        )
        .expect("replay succeeds");
    assert_eq!(
        replay,
        IdempotentExecution::Replayed(SqliteIdempotencyReceipt::with_code(
            201,
            OrderResp {
                order_id: "ord-seeded".to_owned(),
                qty: 3,
            },
        ))
    );
    assert_eq!(called.load(Ordering::Acquire), 0);

    // 2. Mismatch on different command_digest returns protocol-agnostic Mismatch without running callback.
    let mismatch_digest = pool
        .write_tx::<IdempotentExecution<SqliteIdempotencyReceipt<OrderResp>>, ApplicationError, _>(
            |tx| {
                store.execute(
                    tx,
                    &scope_a,
                    "POST /v1/orders",
                    &key,
                    &digest_b,
                    EpochMs::from_millis(1_700_000_000_000),
                    |_tx| unreachable!("must not execute on digest mismatch"),
                )
            },
        )
        .expect("mismatch returns typed outcome");
    assert_eq!(mismatch_digest, IdempotentExecution::Mismatch);
    assert!(mismatch_digest.is_mismatch());
    assert!(mismatch_digest.receipt().is_none());

    // 3. Caller-initiated abort on mismatch rolls back any pre-check intermediate write without leaking rows.
    let mismatch_abort = pool
        .write_tx::<IdempotentExecution<SqliteIdempotencyReceipt<OrderResp>>, ApplicationError, _>(
            |tx| {
                tx.execute(
                    "INSERT INTO orders (id, sku, qty) VALUES ('ord-pre-mismatch', 'racket', 9)",
                    [],
                )
                .map_err(SqliteError::from)?;
                match store.execute::<OrderResp, ApplicationError, _>(
                    tx,
                    &scope_a,
                    "POST /v1/orders",
                    &key,
                    &digest_b,
                    EpochMs::from_millis(1_700_000_000_000),
                    |_tx| unreachable!("must not execute on digest mismatch"),
                )? {
                    IdempotentExecution::Mismatch => Err(ApplicationError::conflict(
                        "IDEMPOTENCY_KEY_REUSED",
                        "Idempotency key already used with different digest",
                    )),
                    other => Ok(other),
                }
            },
        )
        .expect_err("caller aborts transaction on mismatch");
    assert_eq!(mismatch_abort.kind(), ErrorKind::Conflict);
    let leaked: i64 = pool
        .read::<_, SqliteError, _>(|conn| {
            Ok(conn.query_row("SELECT COUNT(*) FROM orders", [], |r| r.get(0))?)
        })
        .expect("count orders");
    assert_eq!(leaked, 0);

    // 4. Original receipt remains intact after mismatches.
    let replay_again = pool
        .write_tx::<IdempotentExecution<SqliteIdempotencyReceipt<OrderResp>>, ApplicationError, _>(
            |tx| {
                store.execute(
                    tx,
                    &scope_a,
                    "POST /v1/orders",
                    &key,
                    &digest_a,
                    EpochMs::from_millis(1_700_000_000_000),
                    |_tx| unreachable!("must replay"),
                )
            },
        )
        .expect("original replay still intact");
    assert!(replay_again.is_replayed());
    assert_eq!(replay_again.receipt().expect("receipt").code, 201);

    // 5. Different scope with same idempotency_key is isolated and runs fresh, round-tripping code 202.
    let other_scope = pool
        .write_tx::<IdempotentExecution<SqliteIdempotencyReceipt<OrderResp>>, ApplicationError, _>(
            |tx| {
                store.execute(
                    tx,
                    &scope_other,
                    "POST /v1/orders",
                    &key,
                    &digest_b,
                    EpochMs::from_millis(1_700_000_000_000),
                    |_tx| {
                        Ok(SqliteIdempotencyReceipt::with_code(
                            202,
                            OrderResp {
                                order_id: "ord-other-scope".to_owned(),
                                qty: 9,
                            },
                        ))
                    },
                )
            },
        )
        .expect("other scope succeeds");
    assert!(other_scope.is_executed());
    assert_eq!(other_scope.receipt().expect("receipt").code, 202);

    // 6. Corrupt persisted records -> DataIntegrityError (Internal, CorruptFact, Permanent).
    let corrupt_cases: [(&str, &str, rusqlite_val); 4] = [
        ("corrupt-json", "{bad json", rusqlite_val::Int(201)),
        (
            "corrupt-status-high",
            r#"{"order_id":"x","qty":1}"#,
            rusqlite_val::Int(999),
        ),
        (
            "corrupt-status-low",
            r#"{"order_id":"x","qty":1}"#,
            rusqlite_val::Int(0),
        ),
        (
            "corrupt-col-type",
            r#"{"order_id":"x","qty":1}"#,
            rusqlite_val::Text("not-an-int"),
        ),
    ];

    for (raw_key, json, status_val) in corrupt_cases {
        pool.write_tx::<_, SqliteError, _>(|tx| {
            match status_val {
                rusqlite_val::Int(s) => tx.execute(
                    "INSERT INTO idempotency_receipts \
                     (scope_kind, scope_key, resource_kind, idempotency_key, command_digest, receipt_code, receipt_json, created_at_ms) \
                     VALUES (?1, ?2, 'POST /v1/orders', ?3, ?4, ?5, ?6, 1)",
                    params![
                        scope_corrupt.scope_kind(),
                        scope_corrupt.scope_key(),
                        raw_key,
                        &digest_a[..],
                        s,
                        json,
                    ],
                )?,
                rusqlite_val::Text(s) => tx.execute(
                    "INSERT INTO idempotency_receipts \
                     (scope_kind, scope_key, resource_kind, idempotency_key, command_digest, receipt_code, receipt_json, created_at_ms) \
                     VALUES (?1, ?2, 'POST /v1/orders', ?3, ?4, ?5, ?6, 1)",
                    params![
                        scope_corrupt.scope_kind(),
                        scope_corrupt.scope_key(),
                        raw_key,
                        &digest_a[..],
                        s,
                        json,
                    ],
                )?,
            };
            Ok(())
        })
        .expect("insert corrupt row");

        let k = IdempotencyKey::parse_printable_128(raw_key).expect("key");
        let err = pool
            .write_tx::<IdempotentExecution<SqliteIdempotencyReceipt<OrderResp>>, ApplicationError, _>(
                |tx| {
                    store.execute(
                        tx,
                        &scope_corrupt,
                        "POST /v1/orders",
                        &k,
                        &digest_a,
                        EpochMs::from_millis(1_700_000_000_000),
                        |_tx| unreachable!("must fail with DataIntegrityError"),
                    )
                },
            )
            .expect_err("corrupt row must return DataIntegrityError");
        assert!(
            err.is_corrupt_fact(),
            "expected DataIntegrityError for {raw_key}"
        );
        assert_eq!(err.kind(), ErrorKind::Internal);
        assert!(err.is_internal());
        assert_eq!(err.exposure(), ErrorExposure::CorruptFact);
        assert_eq!(err.retry_class(), RetryClass::Permanent);
    }
}

#[derive(Clone, Copy)]
#[expect(non_camel_case_types, reason = "local test fixture helper enum")]
enum rusqlite_val {
    Int(i64),
    Text(&'static str),
}

#[test]
fn file_mode_migrations_strict_order_atomicity_and_corrupt_history_detection() {
    let temp = TempDbDir::new("migrations");
    let db_path = temp.db_path("mig.db");
    let clock = EpochClock::fixed_millis(1_700_123_456_789);
    let pool = SqlitePool::open_file_with_config(
        &db_path,
        SqlitePoolConfig::new()
            .with_read_pool_size(2)
            .with_clock(clock),
    )
    .expect("open file pool");

    // Adapter does NOT own business schema or auto-create receipt table on open.
    assert!(pool.applied_migrations().expect("empty history").is_empty());
    let has_receipt_table: bool = pool
        .read::<_, SqliteError, _>(|conn| {
            Ok(conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
                params![SCOPED_IDEMPOTENCY_RECEIPTS_TABLE],
                |r| r.get(0),
            )?)
        })
        .expect("check table");
    assert!(!has_receipt_table);

    // 1. Atomic rollback when a migration mid-batch fails SQL execution.
    let failing_batch = [
        Migration::new(1, "v1_ok", "CREATE TABLE widgets (id INTEGER PRIMARY KEY);"),
        Migration::new(2, "v2_bad", "THIS IS NOT VALID SQL;"),
    ];
    let err = pool.migrate(&failing_batch).expect_err("bad SQL fails");
    assert!(!err.is_corrupt_fact());
    assert!(
        pool.applied_migrations()
            .expect("rolled back history")
            .is_empty()
    );
    let widgets_exists: bool = pool
        .read::<_, SqliteError, _>(|conn| {
            Ok(conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='widgets')",
                [],
                |r| r.get(0),
            )?)
        })
        .expect("check widgets");
    assert!(!widgets_exists, "v1 DDL must roll back when v2 fails");

    // 2. Duplicate / out-of-order planned migrations rejected as DataIntegrityError.
    let dup = [
        Migration::new(1, "a", "CREATE TABLE a (id INTEGER PRIMARY KEY);"),
        Migration::new(1, "b", "CREATE TABLE b (id INTEGER PRIMARY KEY);"),
    ];
    assert!(
        pool.migrate(&dup)
            .expect_err("dup rejected")
            .is_corrupt_fact()
    );

    let unsorted = [
        Migration::new(2, "b", "CREATE TABLE b (id INTEGER PRIMARY KEY);"),
        Migration::new(1, "a", "CREATE TABLE a (id INTEGER PRIMARY KEY);"),
    ];
    assert!(
        pool.migrate(&unsorted)
            .expect_err("unsorted rejected")
            .is_corrupt_fact()
    );

    // 3. Valid migration sequence applies and is idempotent on re-run.
    let m1 = Migration::new(
        1,
        "v1_widgets",
        "CREATE TABLE widgets (id INTEGER PRIMARY KEY);",
    );
    let m2 = Migration::new(2, "v2_label", "ALTER TABLE widgets ADD COLUMN label TEXT;");
    let m3 = Migration::new(
        3,
        "v3_idx",
        "CREATE INDEX idx_widgets_label ON widgets(label);",
    );

    let rep1 = pool.migrate(&[m1, m2]).expect("apply v1+v2");
    assert_eq!(rep1.already_applied, 0);
    assert_eq!(rep1.newly_applied, 2);
    assert_eq!(rep1.current_version, Some(2));

    let rep_noop = pool.migrate(&[m1, m2]).expect("idempotent re-run");
    assert_eq!(rep_noop.already_applied, 2);
    assert_eq!(rep_noop.newly_applied, 0);

    let rep_append = pool.migrate(&[m1, m2, m3]).expect("append v3");
    assert_eq!(rep_append.already_applied, 2);
    assert_eq!(rep_append.newly_applied, 1);
    assert_eq!(rep_append.current_version, Some(3));

    let applied = pool.applied_migrations().expect("load history");
    assert_eq!(applied.len(), 3);
    assert_eq!(applied[0].applied_at_ms, 1_700_123_456_789);
    assert_eq!(applied[0].checksum_sha256, m1.checksum_sha256());

    // 4. Tampered SQL -> DataIntegrityError -> Internal CorruptFact Permanent ApplicationError.
    let m1_tampered = Migration::new(
        1,
        "v1_widgets",
        "CREATE TABLE widgets (id INTEGER PRIMARY KEY, extra TEXT);",
    );
    let tamper_err = pool
        .migrate(&[m1_tampered, m2, m3])
        .expect_err("tampered SQL rejected");
    assert!(tamper_err.is_corrupt_fact());
    let app_err: ApplicationError = tamper_err.into();
    assert!(app_err.is_corrupt_fact());
    assert_eq!(app_err.kind(), ErrorKind::Internal);
    assert!(app_err.is_internal());
    assert_eq!(app_err.exposure(), ErrorExposure::CorruptFact);
    assert_eq!(app_err.retry_class(), RetryClass::Permanent);

    // 5. Missing migration definition -> DataIntegrityError.
    let missing_err = pool
        .migrate(&[m1, m2])
        .expect_err("missing v3 definition rejected");
    assert!(missing_err.is_corrupt_fact());

    // 6. Renamed migration -> DataIntegrityError.
    let m2_renamed = Migration::new(2, "v2_renamed", m2.sql);
    let rename_err = pool
        .migrate(&[m1, m2_renamed, m3])
        .expect_err("renamed migration rejected");
    assert!(rename_err.is_corrupt_fact());

    // 7. Re-open existing file DB and verify history remains valid.
    drop(pool);
    let reopened = SqlitePool::open_file(&db_path).expect("reopen file db");
    let rep_reopen = reopened
        .migrate(&[m1, m2, m3])
        .expect("reopened DB verifies cleanly");
    assert_eq!(rep_reopen.already_applied, 3);
    assert_eq!(rep_reopen.newly_applied, 0);

    // 8. Deleted middle row in `_schema_migrations` (gap) -> DataIntegrityError.
    reopened
        .write_tx::<_, SqliteError, _>(|tx| {
            tx.execute("DELETE FROM _schema_migrations WHERE version = 2", [])?;
            Ok(())
        })
        .expect("simulate deleted history row");
    let gap_err = reopened
        .migrate(&[m1, m2, m3])
        .expect_err("missing middle history row rejected");
    assert!(gap_err.is_corrupt_fact());
}

#[test]
fn in_memory_single_connection_mode_supports_writes_reads_query_only_and_idempotency() {
    let clock = EpochClock::fixed_millis(1_700_500_000_000);
    let pool = SqlitePool::open_in_memory_with_config(SqlitePoolConfig::new().with_clock(clock))
        .expect("open in-memory pool");
    let store = SqliteIdempotencyStore::new();

    assert!(pool.is_in_memory());
    assert_eq!(pool.reader_count(), 1);
    pool.check_ready().expect("in-memory ready");

    let rep = pool.migrate(APP_MIGRATIONS).expect("migrate in-memory");
    assert_eq!(rep.newly_applied, 2);

    // Accidental write inside `read` and `read_tx` is blocked by scoped PRAGMA query_only = ON.
    let ro_err = pool
        .read::<_, SqliteError, _>(|conn| {
            conn.execute("UPDATE counters SET val = 77 WHERE id = 1", [])?;
            Ok(())
        })
        .expect_err("in-memory read rejects write");
    assert!(ro_err.is_read_only_violation());

    let ro_tx_err = pool
        .read_tx::<_, SqliteError, _>(|tx| {
            tx.execute("UPDATE counters SET val = 88 WHERE id = 1", [])?;
            Ok(())
        })
        .expect_err("in-memory read_tx rejects write");
    assert!(ro_tx_err.is_read_only_violation());

    // Subsequent write_tx succeeds because PRAGMA query_only was restored by guard.
    let key = IdempotencyKey::parse_printable_128("mem-key-1").expect("key");
    let digest = compute_payload_sha256_bytes(&OrderReq {
        sku: "ball".to_owned(),
        qty: 5,
    })
    .expect("hash");

    let first = pool
        .write_tx::<IdempotentExecution<SqliteIdempotencyReceipt<OrderResp>>, ApplicationError, _>(
            |tx| {
                store.execute(
                    tx,
                    &IdempotencyScope::GLOBAL,
                    "create_order",
                    &key,
                    &digest,
                    EpochMs::from_millis(pool.clock().now_millis()),
                    |tx| {
                        tx.execute(
                            "INSERT INTO orders (id, sku, qty) VALUES ('mem-1', 'ball', 5)",
                            [],
                        )
                        .map_err(SqliteError::from)?;
                        Ok(SqliteIdempotencyReceipt::with_code(
                            201,
                            OrderResp {
                                order_id: "mem-1".to_owned(),
                                qty: 5,
                            },
                        ))
                    },
                )
            },
        )
        .expect("fresh in-memory idempotent write");
    assert!(first.is_executed());
    assert_eq!(first.receipt().expect("receipt").code, 201);

    let replay = pool
        .write_tx::<IdempotentExecution<SqliteIdempotencyReceipt<OrderResp>>, ApplicationError, _>(
            |tx| {
                store.execute(
                    tx,
                    &IdempotencyScope::GLOBAL,
                    "create_order",
                    &key,
                    &digest,
                    EpochMs::from_millis(pool.clock().now_millis()),
                    |_tx| unreachable!("must replay"),
                )
            },
        )
        .expect("in-memory replay");
    assert!(replay.is_replayed());
    let replay_receipt = replay.receipt().expect("receipt");
    assert_eq!(replay_receipt.code, 201);
    assert_eq!(replay_receipt.payload.order_id, "mem-1");

    let count: i64 = pool
        .read_tx::<_, SqliteError, _>(|tx| {
            Ok(tx.query_row("SELECT COUNT(*) FROM orders", [], |r| r.get(0))?)
        })
        .expect("read_tx count");
    assert_eq!(count, 1);
}

#[derive(Default)]
struct RecordingEvents {
    events: Mutex<Vec<(thread::ThreadId, Option<&'static str>)>>,
    spans: Mutex<Vec<(&'static tracing::Metadata<'static>, tracing::span::Id)>>,
    current: Mutex<
        std::collections::HashMap<
            thread::ThreadId,
            Vec<(tracing::span::Id, &'static tracing::Metadata<'static>)>,
        >,
    >,
    next_id: AtomicU64,
}

#[derive(Clone, Default)]
struct RecordingSubscriber(Arc<RecordingEvents>);

impl tracing::Subscriber for RecordingSubscriber {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        let id = tracing::span::Id::from_u64(self.0.next_id.fetch_add(1, Ordering::AcqRel) + 1);
        self.0
            .spans
            .lock()
            .expect("lock")
            .push((span.metadata(), id.clone()));
        id
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, _event: &tracing::Event<'_>) {
        let tid = thread::current().id();
        let active = self
            .0
            .current
            .lock()
            .expect("lock")
            .get(&tid)
            .and_then(|stack| stack.last().map(|(_, m)| m.name()));
        self.0.events.lock().expect("lock").push((tid, active));
    }

    fn enter(&self, span: &tracing::span::Id) {
        let meta = self
            .0
            .spans
            .lock()
            .expect("lock")
            .iter()
            .find(|(_, id)| id == span)
            .map(|(m, _)| *m);
        if let Some(meta) = meta {
            self.0
                .current
                .lock()
                .expect("lock")
                .entry(thread::current().id())
                .or_default()
                .push((span.clone(), meta));
        }
    }

    fn exit(&self, _span: &tracing::span::Id) {
        let tid = thread::current().id();
        if let Some(stack) = self.0.current.lock().expect("lock").get_mut(&tid) {
            stack.pop();
        }
    }

    fn current_span(&self) -> tracing_core::span::Current {
        let tid = thread::current().id();
        let guard = self.0.current.lock().expect("lock");
        match guard.get(&tid).and_then(|stack| stack.last()) {
            Some((id, meta)) => tracing_core::span::Current::new(id.clone(), meta),
            None => tracing_core::span::Current::none(),
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn async_offload_runs_on_blocking_thread_propagates_tracing_and_wires_readiness() {
    use tracing::Instrument as _;
    use tracing::instrument::WithSubscriber as _;

    let temp = TempDbDir::new("async_ready");
    let pool = SqlitePool::open_file_with_config(
        temp.db_path("async.db"),
        SqlitePoolConfig::new().with_read_pool_size(2),
    )
    .expect("open file pool");

    let report = pool
        .migrate_async(APP_MIGRATIONS)
        .await
        .expect("migrate_async");
    assert_eq!(report.newly_applied, 2);

    // Verify blocking offload executes off the Tokio executor thread and propagates tracing.
    let executor_tid = thread::current().id();
    let subscriber = RecordingSubscriber::default();
    let dispatch = tracing::Dispatch::new(subscriber.clone());

    let blocking_tid = async {
        let span = tracing::info_span!("sqlite_async_span");
        pool.write_tx_async::<_, SqliteError, _>(|tx| {
            tracing::info!("inside_sqlite_write_tx");
            tx.execute("UPDATE counters SET val = 42 WHERE id = 1", [])?;
            Ok(thread::current().id())
        })
        .instrument(span)
        .await
    }
    .with_subscriber(dispatch)
    .await
    .expect("write_tx_async succeeds");

    assert_ne!(
        executor_tid, blocking_tid,
        "SQLite blocking work must run off the async executor thread"
    );
    let recorded = subscriber.0.events.lock().expect("lock").clone();
    assert!(
        recorded
            .iter()
            .any(|(tid, span)| *tid == blocking_tid && *span == Some("sqlite_async_span")),
        "tracing span and dispatch must propagate to blocking thread: {recorded:?}"
    );

    let val: i64 = pool
        .read_async::<_, SqliteError, _>(|conn| {
            Ok(conn.query_row("SELECT val FROM counters WHERE id = 1", [], |r| r.get(0))?)
        })
        .await
        .expect("read_async");
    assert_eq!(val, 42);

    let val_tx: i64 = pool
        .read_tx_async::<_, SqliteError, _>(|tx| {
            Ok(tx.query_row("SELECT val FROM counters WHERE id = 1", [], |r| r.get(0))?)
        })
        .await
        .expect("read_tx_async");
    assert_eq!(val_tx, 42);

    // Composition-root ReadinessRegistry integration.
    let lifecycle = Arc::new(Lifecycle::default());
    let registry = ReadinessRegistry::with_clock(
        lifecycle.signal(),
        EpochClock::fixed_secs(1_700_000_000),
        Duration::from_secs(5),
        Duration::from_secs(15),
    );
    pool.register_readiness_probe(&registry, "sqlite", Duration::from_secs(2))
        .expect("register sqlite readiness probe");

    let ready_report = registry.refresh_all().await;
    assert!(ready_report.public.ready);
    assert_eq!(ready_report.public.code, ReadinessCode::Ready);
    assert_eq!(ready_report.probes.len(), 1);
    assert_eq!(ready_report.probes[0].name, "sqlite");
    assert_eq!(ready_report.probes[0].code, ReadinessCode::Ready);
}
