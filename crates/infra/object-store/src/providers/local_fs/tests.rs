//! Unit tests for `LocalFsStorage`.

#![expect(clippy::indexing_slicing, reason = "unit test assertions")]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier as StdBarrier};
use std::time::Duration;

use bytes::Bytes;
use svrkit_core::EpochMs;
use svrkit_runtime::clock::EpochClock;
use svrkit_runtime::lifecycle::Lifecycle;
use svrkit_runtime::readiness::{ProbeSpec, ReadinessRegistry};

use crate::storage::{
    ObjectStorage, PutOptions, StorageConcurrency, StorageError, get_content_addressed,
    put_content_addressed, register_storage_readiness,
};
use crate::{ByteRange, ListObjectsOptions, ObjectKey, RangeError, Sha256Digest};

use super::*;

static TEST_DIR_SEQ: AtomicUsize = AtomicUsize::new(1);

struct TestTempDir(PathBuf);

impl TestTempDir {
    fn new(label: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "svrkit-object-store-{label}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn local_fs_roundtrip_content_addressed_and_digest_mismatch_rejects_commit() {
    let tmp = TestTempDir::new("roundtrip");
    let storage = LocalFsStorage::new(LocalFsConfig::new(tmp.path())).expect("init local fs");

    let payload = Bytes::from_static(b"hello content-addressed storage");
    let (key, meta) = put_content_addressed(&storage, "blobs", payload.clone(), None)
        .await
        .expect("put content-addressed");
    assert_eq!(meta.size, payload.len() as u64);
    assert_eq!(meta.sha256, Some(Sha256Digest::of_bytes(&payload)));

    let got = get_content_addressed(&storage, &key)
        .await
        .expect("get content-addressed");
    assert_eq!(got.bytes, payload);

    let head = storage.head(&key).await.expect("head");
    assert_eq!(head.size, payload.len() as u64);

    let bad_key = ObjectKey::parse("uploads/should-not-exist.bin").unwrap();
    let wrong_digest = Sha256Digest::of_bytes(b"different data");
    let err = storage
        .put(
            &bad_key,
            Bytes::from_static(b"actual data"),
            PutOptions::new().with_expected_sha256(wrong_digest),
        )
        .await
        .expect_err("digest mismatch must fail");
    assert!(matches!(err, StorageError::DigestMismatch { .. }));
    assert!(matches!(
        storage.head(&bad_key).await,
        Err(StorageError::NotFound)
    ));

    let disk_path = storage.root_dir().join(key.as_str());
    fs::write(&disk_path, b"corrupted bytes on disk!").expect("corrupt file");
    let read_err = get_content_addressed(&storage, &key)
        .await
        .expect_err("corrupted content must fail digest check");
    assert!(matches!(read_err, StorageError::DigestMismatch { .. }));

    storage.delete(&key).await.expect("delete existing");
    storage
        .delete(&key)
        .await
        .expect("delete missing idempotent");
    assert!(matches!(
        storage.head(&key).await,
        Err(StorageError::NotFound)
    ));
}

#[tokio::test]
async fn local_fs_list_prefix_paginates_lexicographically_with_last_modified_and_skips_temps() {
    let tmp = TestTempDir::new("list-prefix");
    let storage = LocalFsStorage::new(LocalFsConfig::new(tmp.path())).expect("init");

    for (k, bytes) in [
        ("blobs/02/c.bin", b"ccc".as_slice()),
        ("blobs/01/a.bin", b"a".as_slice()),
        ("blobs/01/b.bin", b"bb".as_slice()),
        ("other/x.bin", b"xxxx".as_slice()),
    ] {
        storage
            .put(
                &ObjectKey::parse(k).unwrap(),
                Bytes::copy_from_slice(bytes),
                PutOptions::new(),
            )
            .await
            .expect("put");
    }
    // Staging temp file must be excluded from listings.
    fs::write(
        storage
            .root_dir()
            .join("blobs/01/.svrkit-tmp-1700000000-1-0001.tmp"),
        b"staging",
    )
    .unwrap();

    let page1 = storage
        .list_prefix(
            &ListObjectsOptions::new()
                .try_with_prefix("blobs/")
                .unwrap()
                .with_max_keys(2),
        )
        .await
        .expect("page 1");
    assert!(page1.is_truncated);
    assert_eq!(page1.objects.len(), 2);
    assert_eq!(page1.objects[0].key.as_str(), "blobs/01/a.bin");
    assert_eq!(page1.objects[0].size, 1);
    assert!(page1.objects[0].last_modified.is_some());
    assert_eq!(page1.objects[1].key.as_str(), "blobs/01/b.bin");
    assert_eq!(page1.objects[1].size, 2);
    let token = page1
        .next_continuation_token
        .clone()
        .expect("continuation token");

    let page2 = storage
        .list_prefix(
            &ListObjectsOptions::new()
                .try_with_prefix("blobs/")
                .unwrap()
                .with_max_keys(2)
                .with_continuation_token(token),
        )
        .await
        .expect("page 2");
    assert!(!page2.is_truncated);
    assert!(page2.next_continuation_token.is_none());
    assert_eq!(page2.objects.len(), 1);
    assert_eq!(page2.objects[0].key.as_str(), "blobs/02/c.bin");
    assert_eq!(page2.objects[0].size, 3);

    // Missing prefix returns empty page (not NotFound).
    let empty = storage
        .list_prefix(
            &ListObjectsOptions::new()
                .try_with_prefix("nonexistent/")
                .unwrap(),
        )
        .await
        .expect("missing prefix returns empty");
    assert!(empty.objects.is_empty());
    assert!(!empty.is_truncated);
}

#[tokio::test]
async fn local_fs_range_reads_enforce_exact_bounds_and_limits() {
    let tmp = TestTempDir::new("range");
    let storage = LocalFsStorage::new(
        LocalFsConfig::new(tmp.path())
            .with_max_object_bytes(1024)
            .with_max_range_bytes(5),
    )
    .expect("init");

    let key = ObjectKey::parse("data/sample.txt").unwrap();
    storage
        .put(&key, Bytes::from_static(b"0123456789"), PutOptions::new())
        .await
        .expect("put");

    let r = storage
        .get_range(&key, ByteRange::new(2, 6).unwrap())
        .await
        .expect("valid range");
    assert_eq!(r.bytes, Bytes::from_static(b"23456"));
    assert_eq!(r.total_len, 10);

    let too_big = storage
        .get_range(&key, ByteRange::new(0, 5).unwrap())
        .await
        .expect_err("range exceeds max_range_bytes");
    assert!(matches!(
        too_big,
        StorageError::InvalidRange(RangeError::ExceedsMaxBytes { .. })
    ));

    let oob_end = storage
        .get_range(&key, ByteRange::new(8, 10).unwrap())
        .await
        .expect_err("end out of bounds");
    assert!(matches!(
        oob_end,
        StorageError::RangeOutOfBounds {
            start: 8,
            end_inclusive: 10,
            object_len: Some(10)
        }
    ));

    let oob_start = storage
        .get_range(&key, ByteRange::new(10, 12).unwrap())
        .await
        .expect_err("start out of bounds");
    assert!(matches!(
        oob_start,
        StorageError::RangeOutOfBounds {
            start: 10,
            end_inclusive: 12,
            object_len: Some(10)
        }
    ));

    let empty_key = ObjectKey::parse("data/empty.bin").unwrap();
    storage
        .put(&empty_key, Bytes::new(), PutOptions::new())
        .await
        .expect("put empty");
    let oob_empty = storage
        .get_range(&empty_key, ByteRange::new(0, 0).unwrap())
        .await
        .expect_err("empty file range oob");
    assert!(matches!(
        oob_empty,
        StorageError::RangeOutOfBounds {
            object_len: Some(0),
            ..
        }
    ));
}

#[cfg(unix)]
#[tokio::test]
async fn local_fs_rejects_user_controllable_symlinks_in_dir_and_leaf() {
    use std::os::unix::fs::symlink;

    let tmp = TestTempDir::new("symlink");
    let outside = TestTempDir::new("outside");
    let secret_file = outside.path().join("secret.txt");
    fs::write(&secret_file, b"TOP_SECRET").expect("write outside secret");

    let storage = LocalFsStorage::new(LocalFsConfig::new(tmp.path())).expect("init");

    let leaf_link = storage.root_dir().join("escaped.txt");
    symlink(&secret_file, &leaf_link).expect("symlink leaf");
    let leaf_key = ObjectKey::parse("escaped.txt").unwrap();
    assert!(matches!(
        storage.get(&leaf_key, None).await,
        Err(StorageError::PathSecurity(_))
    ));
    assert!(matches!(
        storage
            .put(
                &leaf_key,
                Bytes::from_static(b"overwrite"),
                PutOptions::new()
            )
            .await,
        Err(StorageError::PathSecurity(_))
    ));
    assert!(matches!(
        storage.delete(&leaf_key).await,
        Err(StorageError::PathSecurity(_))
    ));
    assert_eq!(fs::read(&secret_file).unwrap(), b"TOP_SECRET");

    let dir_link = storage.root_dir().join("escape_dir");
    symlink(outside.path(), &dir_link).expect("symlink dir");
    let nested_key = ObjectKey::parse("escape_dir/secret.txt").unwrap();
    assert!(matches!(
        storage.get(&nested_key, None).await,
        Err(StorageError::PathSecurity(_))
    ));
    assert!(matches!(
        storage
            .put(&nested_key, Bytes::from_static(b"pwn"), PutOptions::new())
            .await,
        Err(StorageError::PathSecurity(_))
    ));

    // Prefix listing skips symlinks rather than escaping root.
    let listed = storage
        .list_prefix(&ListObjectsOptions::new())
        .await
        .expect("list skips symlinks");
    assert!(listed.objects.is_empty());

    let root_link_parent = TestTempDir::new("root-link");
    let root_link = root_link_parent.path().join("link-root");
    symlink(outside.path(), &root_link).expect("symlink root");
    assert!(matches!(
        LocalFsStorage::new(LocalFsConfig::new(&root_link)),
        Err(StorageError::PathSecurity(_))
    ));
}

#[tokio::test]
async fn local_fs_cleans_up_stale_temp_files_while_preserving_fresh_ones() {
    let tmp = TestTempDir::new("cleanup");
    let clock = EpochClock::fixed(EpochMs::from_secs(1_700_000_000));
    let storage = LocalFsStorage::new(LocalFsConfig::new(tmp.path()).with_clock(clock.clone()))
        .expect("init");

    let sub = storage.root_dir().join("nested");
    fs::create_dir_all(&sub).expect("mkdir");
    let stale_temp = sub.join(".svrkit-tmp-1699999000-1-0000000000000001.tmp");
    let fresh_temp = sub.join(".svrkit-tmp-1699999950-1-0000000000000002.tmp");
    let real_obj = sub.join("real.bin");
    fs::write(&stale_temp, b"old").unwrap();
    fs::write(&fresh_temp, b"new").unwrap();
    fs::write(&real_obj, b"keep").unwrap();

    let report = storage
        .cleanup_stale_temp_files(Duration::from_secs(300))
        .await
        .expect("cleanup");
    assert_eq!(
        report,
        CleanupReport {
            removed_files: 1,
            skipped_fresh_files: 1,
        }
    );
    assert!(!stale_temp.exists());
    assert!(fresh_temp.exists());
    assert!(real_obj.exists());

    clock.advance(Duration::from_secs(300));
    let report2 = storage
        .cleanup_stale_temp_files(Duration::from_secs(300))
        .await
        .expect("cleanup 2");
    assert_eq!(report2.removed_files, 1);
    assert!(!fresh_temp.exists());
    assert!(real_obj.exists());
}

#[tokio::test]
async fn local_fs_cancellation_retains_write_permit_until_blocking_task_exits_and_cleans_temp() {
    let tmp = TestTempDir::new("cancel-permit");
    let enter_barrier = Arc::new(StdBarrier::new(2));
    let release_barrier = Arc::new(StdBarrier::new(2));

    let b_enter = Arc::clone(&enter_barrier);
    let b_release = Arc::clone(&release_barrier);
    let mut storage = LocalFsStorage::new(
        LocalFsConfig::new(tmp.path()).with_concurrency(StorageConcurrency::new(2, 1)),
    )
    .expect("init");
    storage.test_write_hook = Some(Arc::new(move || {
        b_enter.wait();
        b_release.wait();
    }));

    let key = ObjectKey::parse("in-flight/cancelled.bin").unwrap();
    let storage_for_task = storage.clone();
    let task = tokio::spawn(async move {
        storage_for_task
            .put(&key, Bytes::from_static(b"payload"), PutOptions::new())
            .await
    });

    tokio::task::spawn_blocking(move || enter_barrier.wait())
        .await
        .expect("join enter barrier");

    task.abort();
    let _ = task.await;
    assert_eq!(storage.available_write_permits(), 0);

    tokio::task::spawn_blocking(move || release_barrier.wait())
        .await
        .expect("join release barrier");

    while storage.available_write_permits() == 0 {
        tokio::task::yield_now().await;
    }
    assert_eq!(storage.available_write_permits(), 1);

    let dir = storage.root_dir().join("in-flight");
    let remaining: Vec<_> = fs::read_dir(&dir)
        .expect("read dir")
        .collect::<Result<Vec<_>, _>>()
        .expect("entries");
    assert!(remaining.is_empty());
}

#[tokio::test]
async fn local_fs_readiness_probe_integrates_with_runtime_readiness_registry() {
    let tmp = TestTempDir::new("readiness");
    let storage: Arc<dyn crate::DynObjectStorage> =
        Arc::new(LocalFsStorage::new(LocalFsConfig::new(tmp.path())).expect("init"));

    let lifecycle = Arc::new(Lifecycle::default());
    let clock = EpochClock::fixed(EpochMs::from_secs(1_700_000_000));
    let registry = ReadinessRegistry::with_clock(
        lifecycle.signal(),
        clock,
        Duration::from_secs(5),
        Duration::from_secs(15),
    );
    register_storage_readiness(
        &registry,
        ProbeSpec::critical("local-storage", Duration::from_secs(2)),
        Arc::clone(&storage),
    )
    .expect("register probe");

    let report = registry.refresh_all().await;
    assert!(report.public.ready);
}

#[tokio::test]
async fn local_fs_readiness_probe_is_isolated_from_saturated_write_executor() {
    let tmp = TestTempDir::new("readiness-isolated");
    let enter_barrier = Arc::new(StdBarrier::new(2));
    let release_barrier = Arc::new(StdBarrier::new(2));

    let b_enter = Arc::clone(&enter_barrier);
    let b_release = Arc::clone(&release_barrier);
    let mut storage = LocalFsStorage::new(
        LocalFsConfig::new(tmp.path()).with_concurrency(StorageConcurrency::new(1, 1)),
    )
    .expect("init");
    storage.test_write_hook = Some(Arc::new(move || {
        b_enter.wait();
        b_release.wait();
    }));

    let key = ObjectKey::parse("busy/payload.bin").unwrap();
    let writer = storage.clone();
    let write_task = tokio::spawn(async move {
        writer
            .put(&key, Bytes::from(vec![b'a'; 128 * 1024]), PutOptions::new())
            .await
    });

    tokio::task::spawn_blocking(move || enter_barrier.wait())
        .await
        .expect("join enter barrier");
    assert_eq!(storage.available_write_permits(), 0);

    tokio::time::timeout(Duration::from_secs(2), storage.check_readiness())
        .await
        .expect("readiness probe must not stall on saturated write executor")
        .expect("readiness ok");

    tokio::task::spawn_blocking(move || release_barrier.wait())
        .await
        .expect("join release barrier");
    write_task.await.expect("join writer").expect("write ok");
}

#[tokio::test]
async fn local_fs_concurrent_atomic_puts_and_oversize_get_limits() {
    let tmp = TestTempDir::new("concurrent");
    let storage = Arc::new(
        LocalFsStorage::new(
            LocalFsConfig::new(tmp.path())
                .with_max_object_bytes(32)
                .with_concurrency(StorageConcurrency::new(4, 4)),
        )
        .expect("init"),
    );

    let key = ObjectKey::parse("shared/atomic.bin").unwrap();
    let payloads: Vec<Bytes> = (0..8_u8).map(|i| Bytes::from(vec![b'a' + i; 16])).collect();

    let mut handles = Vec::new();
    for payload in payloads.clone() {
        let s = Arc::clone(&storage);
        let k = key.clone();
        handles.push(tokio::spawn(async move {
            s.put(&k, payload, PutOptions::new()).await
        }));
    }
    for h in handles {
        h.await.expect("join").expect("concurrent put ok");
    }

    let final_obj = storage.get(&key, None).await.expect("get final");
    assert!(payloads.contains(&final_obj.bytes));
    let dir = storage.root_dir().join("shared");
    let entries: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec!["atomic.bin"]);

    assert!(matches!(
        storage
            .put(&key, Bytes::from(vec![0_u8; 33]), PutOptions::new())
            .await,
        Err(StorageError::ObjectTooLarge { max_bytes: 32 })
    ));
    fs::write(storage.root_dir().join(key.as_str()), vec![1_u8; 64]).unwrap();
    assert!(matches!(
        storage.get(&key, None).await,
        Err(StorageError::ObjectTooLarge { max_bytes: 32 })
    ));
}
