//! File-backed commit, rollback and stopped-snapshot boundaries for the pager change.

use crate::{SqliteStore, sqlite_snapshot::*};

#[test]
fn file_reopen_preserves_commit_and_discards_rolled_back_changes() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("commit.db");
    let mut store = SqliteStore::open(&path).unwrap();
    store.connection.execute_batch("CREATE TABLE commit_probe(id INTEGER PRIMARY KEY); INSERT INTO commit_probe VALUES(1);").unwrap();
    {
        let tx = store.connection.transaction().unwrap();
        tx.execute("INSERT INTO commit_probe VALUES(2)", [])
            .unwrap();
        // No commit: the transaction owner rolls back at this boundary.
    }
    drop(store);
    let reopened = SqliteStore::open(&path).unwrap();
    let ids = reopened
        .connection
        .prepare("SELECT id FROM commit_probe ORDER BY id")
        .unwrap()
        .query_map([], |row| row.get::<_, i64>(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(ids, [1]);
    drop(reopened);
    assert_eq!(
        inspect_quiescent_sqlite_snapshot(&path)
            .unwrap()
            .schema_version,
        crate::CURRENT_SCHEMA_VERSION
    );
}

#[test]
fn wal_snapshot_requires_stopped_checkpointed_writer_and_does_not_create_sidecars() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("snapshot.db");
    let store = SqliteStore::open(&path).unwrap();
    store
        .connection
        .pragma_update(None, "journal_mode", "WAL")
        .unwrap();
    store
        .connection
        .execute_batch("CREATE TABLE commit_probe(id INTEGER); INSERT INTO commit_probe VALUES(1);")
        .unwrap();
    assert_eq!(
        inspect_quiescent_sqlite_snapshot(&path),
        Err(SnapshotInspectionError::TransientFiles)
    );
    drop(store);
    let before = std::fs::read(&path).unwrap();
    inspect_quiescent_sqlite_snapshot(&path).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 1);
}

#[test]
fn file_store_bootstrap_requires_wal_full_and_corrected_sqlite() {
    let root = tempfile::tempdir().unwrap();
    let store = SqliteStore::open(root.path().join("durable.db")).unwrap();
    let mode: String = store
        .connection
        .pragma_query_value(None, "journal_mode", |row| row.get(0))
        .unwrap();
    assert_eq!(mode, "wal");
    let synchronous: i64 = store
        .connection
        .pragma_query_value(None, "synchronous", |row| row.get(0))
        .unwrap();
    assert_eq!(synchronous, 2, "FULL must not be weakened to NORMAL");
    assert!(
        rusqlite::version_number() >= 3_051_003,
        "WAL-reset fix required"
    );
    let checkpoint: i64 = store
        .connection
        .pragma_query_value(None, "wal_autocheckpoint", |row| row.get(0))
        .unwrap();
    assert!(checkpoint > 0, "automatic checkpoint must stay enabled");
}

#[cfg(unix)]
#[test]
fn crash_writer_worker() {
    use std::io::{Read, Write};
    let Some(path) = std::env::var_os("FLEET_TEST_SQLITE_CRASH_PATH") else {
        return;
    };
    let mut store = SqliteStore::open(std::path::Path::new(&path)).unwrap();
    // Explicit fixture mode also characterizes the pre-change SQLite adapter.
    store
        .connection
        .pragma_update(None, "journal_mode", "WAL")
        .unwrap();
    store
        .connection
        .pragma_update(None, "synchronous", "FULL")
        .unwrap();
    store.connection.execute_batch("CREATE TABLE commit_probe(id INTEGER PRIMARY KEY); INSERT INTO commit_probe VALUES(1);").unwrap();
    let tx = store.connection.transaction().unwrap();
    tx.execute("INSERT INTO commit_probe VALUES(2)", [])
        .unwrap();
    std::io::stdout().write_all(b"FLEET_CRASH_READY\n").unwrap();
    std::io::stdout().flush().unwrap();
    let mut input = [0u8; 1];
    let _ = std::io::stdin().read(&mut input);
    drop(tx);
}

#[cfg(unix)]
#[test]
fn killed_writer_recovers_committed_wal_without_uncommitted_effects() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::time::Duration;
    struct OwnedChild(std::process::Child);
    impl Drop for OwnedChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("crash.db");
    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "sqlite_commit_tests::crash_writer_worker",
            "--nocapture",
        ])
        .env("FLEET_TEST_SQLITE_CRASH_PATH", &path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut child = OwnedChild(child);
    let stdout = child.0.stdout.take().unwrap();
    let (sender, receiver) = mpsc::sync_channel(1);
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().take(32) {
            if line
                .as_deref()
                .is_ok_and(|value| value == "FLEET_CRASH_READY")
            {
                let _ = sender.send(());
                break;
            }
        }
    });
    let ready = receiver.recv_timeout(Duration::from_secs(15));
    let _ = child.0.kill();
    let status = child.0.wait().unwrap();
    reader.join().unwrap();
    ready.unwrap();
    assert!(!status.success());
    assert_eq!(
        inspect_quiescent_sqlite_snapshot(&path),
        Err(SnapshotInspectionError::TransientFiles)
    );
    let reopened = SqliteStore::open(&path).unwrap();
    let (count, sum): (i64, i64) = reopened
        .connection
        .query_row("SELECT COUNT(*),SUM(id) FROM commit_probe", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .unwrap();
    assert_eq!((count, sum), (1, 1));
    let integrity: String = reopened
        .connection
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .unwrap();
    assert_eq!(integrity, "ok");
    drop(reopened);
    inspect_quiescent_sqlite_snapshot(&path).unwrap();
}

#[test]
fn automatic_checkpoint_bounds_wal_growth_without_dropping_committed_rows() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("bounded.db");
    let store = SqliteStore::open(&path).unwrap();
    let page_size: u64 = store
        .connection
        .pragma_query_value(None, "page_size", |row| row.get(0))
        .unwrap();
    let threshold: u64 = store
        .connection
        .pragma_query_value(None, "wal_autocheckpoint", |row| row.get(0))
        .unwrap();
    assert_eq!(
        threshold, 1000,
        "keep SQLite's baseline checkpoint threshold"
    );
    store
        .connection
        .execute_batch("CREATE TABLE commit_probe(id INTEGER PRIMARY KEY,body BLOB)")
        .unwrap();
    let body = vec![b'x'; page_size as usize];
    for index in 0..1500i64 {
        store
            .connection
            .execute(
                "INSERT INTO commit_probe VALUES(?1,?2)",
                rusqlite::params![index, body],
            )
            .unwrap();
    }
    let wal = std::fs::metadata(path.with_extension("db-wal"))
        .unwrap()
        .len();
    assert!(
        wal <= 2 * (threshold + 32) * (page_size + 24),
        "automatic checkpoint must reuse WAL storage"
    );
    let count: i64 = store
        .connection
        .query_row("SELECT COUNT(*) FROM commit_probe", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 1500);
    drop(store);
    inspect_quiescent_sqlite_snapshot(&path).unwrap();
}
