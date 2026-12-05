use std::{
    fs::{self, OpenOptions},
    io::ErrorKind,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, ensure};
use rusqlite::{Connection, OpenFlags, OptionalExtension as _, TransactionBehavior, params};

use crate::{
    manifest::{Manifest, ScanHashes},
    types::ShareId,
};

use super::{
    DataPaths,
    atomic::{set_file_permissions, sync_parent_directory},
    causal::CausalStore,
};

mod legacy;
mod rows;
mod scan_hashes;

const DB_FILE: &str = "state.db";
const SCHEMA: &str = include_str!("schema.sql");

#[derive(Debug)]
pub(super) struct SharedDb(ShareId, Mutex<Database>);

#[derive(Debug)]
struct Database {
    conn: Connection,
    share: ShareId,
    snapshot: Snapshot,
}

#[derive(Default)]
struct Snapshot {
    version: i64,
    causal: Option<CausalStore>,
    manifest: Option<Manifest>,
}

impl std::fmt::Debug for Snapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Snapshot")
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

#[derive(Default)]
pub(super) struct Update<'a> {
    pub(super) causal: Option<&'a CausalStore>,
    pub(super) manifest: Option<&'a Manifest>,
    pub(super) hashes: Option<&'a mut ScanHashes>,
    pub(super) durable: bool,
    pub(super) legacy_upgrade: bool,
}

pub struct ManifestStats {
    pub(crate) scanned_at_ms: u64,
    pub(crate) files: usize,
    pub(crate) tombstones: usize,
    pub(crate) entries: usize,
    pub(crate) bytes: u64,
    pub(crate) unsupported: usize,
}

impl DataPaths {
    pub fn share_database(&self, share: ShareId) -> std::path::PathBuf {
        self.share_path(share, Some(DB_FILE))
    }

    pub(crate) fn with_share_database(&self, share: ShareId) -> Result<Self> {
        if self.database.as_ref().is_some_and(|db| db.0 == share) {
            return Ok(self.clone());
        }
        Ok(Self {
            database: Some(Arc::new(SharedDb(
                share,
                Mutex::new(self.open_database(share)?),
            ))),
            ..self.clone()
        })
    }

    fn with_db<T>(
        &self,
        share: ShareId,
        operation: impl FnOnce(&mut Database) -> Result<T>,
    ) -> Result<T> {
        let result = if let Some(db) = self.database.as_ref().filter(|db| db.0 == share) {
            let mut db =
                db.1.lock()
                    .map_err(|_| anyhow!("share database lock was poisoned"))?;
            operation(&mut db)
        } else {
            operation(&mut self.open_database(share)?)
        };
        result.with_context(|| format!("unable to access share database for {share}"))
    }

    pub(crate) fn load_causal(&self, share: ShareId) -> Result<CausalStore> {
        self.with_db(share, |db| {
            db.read(|tx, snap, share| {
                snap.causal(tx, share)?
                    .cloned()
                    .context("share database has no causal state")
            })
        })
    }

    #[cfg(test)]
    pub(crate) fn save_causal(&self, share: ShareId, store: &CausalStore) -> Result<()> {
        self.save_replica(share, store, None, None, true)
    }

    pub fn load_manifest(&self, share: ShareId) -> Result<Manifest> {
        self.with_db(share, |db| {
            db.read(|tx, snap, share| Ok(snap.manifest(tx, share)?.clone()))
        })
    }

    pub fn save_manifest(&self, manifest: &Manifest) -> Result<()> {
        self.update_database(
            manifest.share_id,
            Update {
                manifest: Some(manifest),
                ..Update::default()
            },
        )
    }

    pub(crate) fn manifest_stats(&self, share: ShareId, causal: bool) -> Result<ManifestStats> {
        self.with_db(share, |db| {
            db.read(|tx, snap, share| {
                let manifest = snap.manifest(tx, share)?;
                let mut stats = ManifestStats {
                    scanned_at_ms: manifest.scanned_at_ms,
                    files: manifest.entries.len(),
                    tombstones: manifest.tombstones.len(),
                    entries: manifest.entry_count(),
                    bytes: 0,
                    unsupported: if cfg!(windows) {
                        manifest.symlinks.len()
                    } else {
                        0
                    },
                };
                if causal {
                    let store = snap
                        .causal(tx, share)?
                        .context("share database has no causal state")?;
                    stats.entries = store.state.version_count();
                    stats.bytes = store.state.encoded_size()?;
                    stats.unsupported = store.state.unsupported_items();
                } else {
                    let original =
                        tx.query_row("SELECT legacy_manifest_bytes FROM meta", [], |row| {
                            row.get::<_, Option<i64>>(0)
                        })?;
                    stats.bytes = original.map_or_else(
                        || Ok(serde_json::to_vec(manifest)?.len() as u64 + 1),
                        |size| Ok::<_, anyhow::Error>(u64::try_from(size)?),
                    )?;
                }
                Ok(stats)
            })
        })
    }

    pub(crate) fn save_replica(
        &self,
        share: ShareId,
        store: &CausalStore,
        manifest: Option<&Manifest>,
        hashes: Option<&mut ScanHashes>,
        durable: bool,
    ) -> Result<()> {
        self.update_database(
            share,
            Update {
                causal: Some(store),
                manifest,
                hashes,
                durable,
                ..Update::default()
            },
        )
    }

    pub(super) fn update_database(&self, share: ShareId, update: Update<'_>) -> Result<()> {
        self.with_db(share, |db| db.update(update))
    }

    pub(crate) fn checkpoint_share(&self, share: ShareId) -> Result<bool> {
        self.with_db(share, |db| checkpoint(&db.conn))
    }

    pub(super) fn causal_upgrade_pending(&self, share: ShareId) -> Result<bool> {
        self.with_db(share, |db| {
            Ok(db
                .conn
                .query_row("SELECT causal_upgrade_pending FROM meta", [], |row| {
                    row.get(0)
                })?)
        })
    }

    pub(super) fn clear_causal_upgrade(&self, share: ShareId) -> Result<()> {
        self.with_db(share, |db| {
            db.conn.execute(
                "UPDATE meta SET causal_upgrade_pending = 0 WHERE causal_upgrade_pending = 1",
                [],
            )?;
            Ok(())
        })
    }

    pub(super) fn create_database(
        directory: &Path,
        manifest: &Manifest,
        causal: &CausalStore,
        hashes: Option<&mut ScanHashes>,
    ) -> Result<()> {
        let db = Database::open(directory, manifest.share_id)?;
        db.initialize(manifest, Some(causal), hashes, None, false, directory)
    }
}

impl Snapshot {
    fn refresh(&mut self, tx: &Connection, share: ShareId) -> Result<()> {
        let version = tx.pragma_query_value(None, "data_version", |row| row.get(0))?;
        if self.version != version {
            validate_header(tx, share)?;
            *self = Self {
                version,
                ..Self::default()
            };
        }
        Ok(())
    }

    fn causal(&mut self, db: &Connection, share: ShareId) -> Result<Option<&CausalStore>> {
        if self.causal.is_none() {
            self.causal = rows::load_causal(db, share)?;
        }
        Ok(self.causal.as_ref())
    }

    fn manifest(&mut self, db: &Connection, share: ShareId) -> Result<&Manifest> {
        if self.manifest.is_none() {
            self.manifest = Some(rows::load_manifest(db, share)?);
        }
        Ok(self.manifest.as_ref().expect("manifest was loaded"))
    }
}

impl Database {
    fn open(directory: &Path, share: ShareId) -> Result<Self> {
        #[cfg(unix)]
        let directory = directory.canonicalize()?;
        let path = directory.join(DB_FILE);
        if !private_file(&path)? {
            match private_create(&path) {
                Err(error)
                    if error
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|err| err.kind() == ErrorKind::AlreadyExists) =>
                {
                    private_file(&path)?;
                }
                result => result?,
            }
        }
        for name in ["state.db-wal", "state.db-shm", "state.db-journal"] {
            private_file(&directory.join(name))?;
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let conn = Connection::open_with_flags(&path, flags)
            .with_context(|| format!("unable to open {}", path.display()))?;
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.pragma_update(None, "trusted_schema", false)?;
        let mode: String = conn.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
        if mode != "wal" {
            let mode: String =
                conn.pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0))?;
            ensure!(mode == "wal", "unable to enable SQLite WAL mode");
        }
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "wal_autocheckpoint", 1000)?;
        Ok(Self {
            conn,
            share,
            snapshot: Snapshot::default(),
        })
    }

    fn complete(&self) -> Result<bool> {
        let has_meta: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'meta')",
            [],
            |row| row.get(0),
        )?;
        if !has_meta {
            return Ok(false);
        }
        let has_marker: bool = self.conn.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info('meta') WHERE name = 'migration_complete')", [], |row| row.get(0))?;
        if !has_marker {
            return Ok(false);
        }
        let complete = self
            .conn
            .query_row("SELECT migration_complete FROM meta", [], |row| {
                row.get::<_, u8>(0)
            })
            .optional()?;
        if complete.unwrap_or(0) == 0 {
            return Ok(false);
        }
        ensure!(
            complete == Some(1),
            "invalid share database migration marker"
        );
        validate_header(&self.conn, self.share)?;
        Ok(true)
    }

    fn initialize(
        mut self,
        manifest: &Manifest,
        causal: Option<&CausalStore>,
        hashes: Option<&mut ScanHashes>,
        legacy_bytes: Option<u64>,
        legacy_upgrade: bool,
        directory: &Path,
    ) -> Result<()> {
        self.conn.pragma_update(None, "synchronous", "FULL")?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(
            "DROP TABLE IF EXISTS meta;
            DROP TABLE IF EXISTS causal_clock; DROP TABLE IF EXISTS causal_entries;
            DROP TABLE IF EXISTS manifest_files; DROP TABLE IF EXISTS manifest_dirs;
            DROP TABLE IF EXISTS manifest_symlinks; DROP TABLE IF EXISTS manifest_tombstones;
            DROP TABLE IF EXISTS scan_hashes;",
        )?;
        tx.execute_batch(SCHEMA)?;
        tx.execute("INSERT INTO meta (singleton, schema_version, share_id, migration_complete, legacy_manifest_bytes, causal_upgrade_pending) VALUES (1, 1, ?1, 1, ?2, ?3)", params![self.share.0, legacy_bytes.map(rows::sql_int), legacy_upgrade])?;
        manifest.validate(self.share)?;
        rows::save_manifest(&tx, None, manifest)?;
        if let Some(causal) = causal {
            causal.validate(self.share)?;
            rows::save_causal(&tx, None, causal)?;
        }
        scan_hashes::import(&tx, hashes.as_deref())?;
        tx.commit()?;
        ensure!(
            checkpoint(&self.conn)?,
            "unable to checkpoint share database"
        );
        drop(self);
        sync_parent_directory(directory)?;
        if let Some(hashes) = hashes {
            scan_hashes::mark_saved(hashes);
        }
        Ok(())
    }

    fn read<T>(
        &mut self,
        read: impl FnOnce(&Connection, &mut Snapshot, ShareId) -> Result<T>,
    ) -> Result<T> {
        let tx = self.conn.transaction()?;
        self.snapshot.refresh(&tx, self.share)?;
        let result = read(&tx, &mut self.snapshot, self.share)?;
        tx.commit()?;
        Ok(result)
    }

    fn update(&mut self, update: Update<'_>) -> Result<()> {
        if let Some(causal) = update.causal {
            causal.validate(self.share)?;
        }
        if let Some(manifest) = update.manifest {
            manifest.validate(self.share)?;
        }
        if update.durable {
            self.conn.pragma_update(None, "synchronous", "FULL")?;
        }
        let durable = update.durable;
        let result = self.transact(update);
        if durable {
            let reset = self.conn.pragma_update(None, "synchronous", "NORMAL");
            result?;
            reset?;
            return Ok(());
        }
        result
    }

    fn transact(&mut self, update: Update<'_>) -> Result<()> {
        let Update {
            causal,
            manifest,
            hashes,
            legacy_upgrade,
            ..
        } = update;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        self.snapshot.refresh(&tx, self.share)?;
        if let Some(causal) = causal {
            rows::save_causal(&tx, self.snapshot.causal(&tx, self.share)?, causal)?;
        }
        if let Some(manifest) = manifest {
            let old = self.snapshot.manifest(&tx, self.share)?;
            rows::save_manifest(&tx, Some(old), manifest)?;
            tx.execute("UPDATE meta SET legacy_manifest_bytes = NULL WHERE legacy_manifest_bytes IS NOT NULL", [])?;
        }
        if legacy_upgrade {
            tx.execute("UPDATE meta SET causal_upgrade_pending = 1", [])?;
        }
        if let Some(hashes) = hashes.as_deref() {
            scan_hashes::save(&tx, hashes)?;
        }
        tx.commit()?;
        if let Some(causal) = causal {
            self.snapshot.causal = Some(causal.clone());
        }
        if let Some(manifest) = manifest {
            self.snapshot.manifest = Some(manifest.clone());
        }
        if let Some(hashes) = hashes {
            scan_hashes::mark_saved(hashes);
        }
        Ok(())
    }
}

fn validate_header(db: &Connection, expected: ShareId) -> Result<()> {
    let (version, share, complete): (u16, [u8; 32], u8) = db.query_row(
        "SELECT schema_version, share_id, migration_complete FROM meta WHERE singleton = 1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    ensure!(
        version == 1,
        "unsupported share database schema version {version}"
    );
    ensure!(
        expected.0 == share,
        "state database belongs to another share"
    );
    ensure!(complete == 1, "incomplete share database");
    Ok(())
}

fn checkpoint(db: &Connection) -> Result<bool> {
    let busy: i64 = db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))?;
    Ok(busy == 0)
}

fn private_create(path: &Path) -> Result<()> {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let file = options.write(true).create_new(true).open(path)?;
    set_file_permissions(&file, true)
}

fn private_file(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            ensure!(
                metadata.is_file(),
                "invalid share database file {}",
                path.display()
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
                ensure!(
                    metadata.nlink() == 1,
                    "share database file has hard links: {}",
                    path.display()
                );
                if metadata.permissions().mode() & 0o7777 != 0o600 {
                    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
                }
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt as _;
                use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
                ensure!(
                    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
                    "share database file is a reparse point"
                );
            }
            Ok(true)
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}
