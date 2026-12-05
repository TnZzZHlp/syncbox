use std::collections::BTreeMap;

use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, Row, params};

use crate::{
    manifest::{
        DirectoryEntry, MAX_MANIFEST_ENTRIES, Manifest, ManifestEntry, SymlinkEntry, Tombstone,
        causal::State,
    },
    types::{HlcTimestamp, ShareId},
};

use super::super::causal::{CausalStore, STORE_LIMIT};

pub(super) const fn sql_int(value: u64) -> i64 {
    i64::from_ne_bytes(value.to_ne_bytes())
}

fn uint(row: &Row<'_>, index: usize) -> rusqlite::Result<u64> {
    Ok(u64::from_ne_bytes(row.get::<_, i64>(index)?.to_ne_bytes()))
}

fn version(row: &Row<'_>, index: usize) -> rusqlite::Result<HlcTimestamp> {
    Ok(HlcTimestamp {
        wall_ms: uint(row, index)?,
        counter: row.get(index + 1)?,
        author: row.get(index + 2)?,
    })
}

fn load_paths<T>(
    db: &Connection,
    sql: &str,
    mut decode: impl FnMut(&Row<'_>) -> Result<T>,
) -> Result<BTreeMap<String, T>> {
    let mut stmt = db.prepare_cached(sql)?;
    let mut rows = stmt.query([i64::try_from(MAX_MANIFEST_ENTRIES + 1)?])?;
    let mut values = BTreeMap::new();
    while let Some(row) = rows.next()? {
        ensure!(
            values.len() < MAX_MANIFEST_ENTRIES,
            "too many paths in share database"
        );
        let path = bounded_text(row, 0, 4096)?;
        values.insert(path.to_owned(), decode(row)?);
    }
    Ok(values)
}

pub(super) fn bounded_text<'a>(row: &'a Row<'_>, index: usize, max: usize) -> Result<&'a str> {
    let value = row.get_ref(index)?.as_str()?;
    ensure!(value.len() <= max, "oversized text value in share database");
    Ok(value)
}

fn diff_paths<T: PartialEq>(
    db: &Connection,
    old: &BTreeMap<String, T>,
    new: &BTreeMap<String, T>,
    delete_sql: &str,
    mut upsert: impl FnMut(&str, &T) -> Result<()>,
) -> Result<()> {
    let mut delete = db.prepare_cached(delete_sql)?;
    for path in old.keys().filter(|path| !new.contains_key(*path)) {
        delete.execute([path])?;
    }
    for (path, value) in new
        .iter()
        .filter(|(path, value)| old.get(*path) != Some(*value))
    {
        upsert(path, value)?;
    }
    Ok(())
}

pub(super) fn load_causal(db: &Connection, share: ShareId) -> Result<Option<CausalStore>> {
    let (writer, ready, migration_pending, rank, installing) = db.query_row(
        "SELECT causal_writer, causal_ready, causal_migration_pending, causal_rank, length(causal_installing) FROM meta",
        [],
        |row| Ok((row.get::<_, Option<[u8; 32]>>(0)?, row.get::<_, bool>(1)?, row.get::<_, bool>(2)?, uint(row, 3)?, row.get::<_, Option<i64>>(4)?)),
    )?;
    let Some(writer) = writer else {
        return Ok(None);
    };
    let installing = if let Some(size) = installing {
        ensure!(
            u64::try_from(size)? <= STORE_LIMIT,
            "causal installation exceeds its byte limit"
        );
        let bytes: Vec<u8> =
            db.query_row("SELECT causal_installing FROM meta", [], |row| row.get(0))?;
        Some(serde_json::from_slice(&bytes).context("invalid causal installation")?)
    } else {
        None
    };
    let mut stmt = db.prepare_cached("SELECT writer, counter FROM causal_clock LIMIT ?1")?;
    let seen = stmt
        .query_map(
            [i64::try_from(crate::manifest::causal::MAX_WRITERS + 1)?],
            |row| Ok((ShareId(row.get(0)?), uint(row, 1)?)),
        )?
        .collect::<rusqlite::Result<_>>()?;
    let mut remaining = crate::manifest::causal::MAX_STATE_BYTES;
    let entries = load_paths(
        db,
        "SELECT path, versions_json FROM causal_entries LIMIT ?1",
        |row| {
            let path = row.get_ref(0)?.as_str()?;
            let json = row.get_ref(1)?.as_str()?;
            remaining = remaining
                .checked_sub(path.len() + json.len())
                .context("causal entries exceed their byte limit")?;
            Ok(serde_json::from_str(json)?)
        },
    )?;
    let store = CausalStore {
        format: 1,
        writer: ShareId(writer),
        ready,
        migration_pending,
        installing,
        state: State {
            share_id: share,
            rank,
            seen,
            entries,
        },
    };
    store.validate(share)?;
    Ok(Some(store))
}

pub(super) fn save_causal(
    db: &Connection,
    old: Option<&CausalStore>,
    new: &CausalStore,
) -> Result<()> {
    if old.is_none_or(|old| {
        (old.writer, old.ready, old.migration_pending, old.state.rank)
            != (new.writer, new.ready, new.migration_pending, new.state.rank)
    }) {
        db.execute("UPDATE meta SET causal_writer = ?1, causal_ready = ?2, causal_migration_pending = ?3, causal_rank = ?4", params![new.writer.0, new.ready, new.migration_pending, sql_int(new.state.rank)])?;
    }
    if old.and_then(|old| old.installing.as_ref()) != new.installing.as_ref() {
        let bytes = new
            .installing
            .as_ref()
            .map(serde_json::to_vec)
            .transpose()?;
        ensure!(
            bytes
                .as_ref()
                .is_none_or(|bytes| bytes.len() as u64 <= STORE_LIMIT),
            "causal installation exceeds its byte limit"
        );
        db.execute("UPDATE meta SET causal_installing = ?1", [bytes])?;
    }
    let empty = State::empty(new.state.share_id);
    let before = old.map_or(&empty, |store| &store.state);
    let mut upsert = db.prepare_cached("INSERT INTO causal_clock VALUES (?1, ?2) ON CONFLICT(writer) DO UPDATE SET counter = excluded.counter")?;
    let mut delete = db.prepare_cached("DELETE FROM causal_clock WHERE writer = ?1")?;
    for writer in before
        .seen
        .keys()
        .filter(|writer| !new.state.seen.contains_key(*writer))
    {
        delete.execute([writer.0])?;
    }
    for (writer, counter) in new
        .state
        .seen
        .iter()
        .filter(|(writer, count)| before.seen.get(*writer) != Some(*count))
    {
        upsert.execute(params![writer.0, sql_int(*counter)])?;
    }
    let mut upsert = db.prepare_cached("INSERT INTO causal_entries VALUES (?1, ?2) ON CONFLICT(path) DO UPDATE SET versions_json = excluded.versions_json")?;
    diff_paths(
        db,
        &before.entries,
        &new.state.entries,
        "DELETE FROM causal_entries WHERE path = ?1",
        |path, versions| {
            upsert.execute(params![path, serde_json::to_string(versions)?])?;
            Ok(())
        },
    )
}

pub(super) fn load_manifest(db: &Connection, share: ShareId) -> Result<Manifest> {
    let (format_version, scanned_at_ms, epoch_writer, epoch) = db.query_row(
        "SELECT manifest_format, manifest_updated_at_ms, manifest_epoch_writer, manifest_epoch FROM meta", [],
        |row| Ok((row.get(0)?, uint(row, 1)?, row.get::<_, Option<[u8; 32]>>(2)?, row.get::<_, Option<i64>>(3)?)),
    )?;
    ensure!(
        epoch_writer.is_some() == epoch.is_some(),
        "invalid manifest epoch"
    );
    let entries = load_paths(db, "SELECT * FROM manifest_files LIMIT ?1", |row| {
        Ok(ManifestEntry {
            size: uint(row, 1)?,
            modified_at_ns: uint(row, 2)?,
            sha256: bounded_text(row, 3, 64)?.to_owned(),
            permissions: row.get(4)?,
            version: version(row, 5)?,
        })
    })?;
    let directories = load_paths(db, "SELECT * FROM manifest_dirs LIMIT ?1", |row| {
        Ok(DirectoryEntry {
            permissions: row.get(1)?,
            version: version(row, 2)?,
        })
    })?;
    let symlinks = load_paths(db, "SELECT * FROM manifest_symlinks LIMIT ?1", |row| {
        Ok(SymlinkEntry {
            target: bounded_text(row, 1, 4096)?.to_owned(),
            version: version(row, 2)?,
        })
    })?;
    let tombstones = load_paths(db, "SELECT * FROM manifest_tombstones LIMIT ?1", |row| {
        Ok(Tombstone {
            version: version(row, 1)?,
        })
    })?;
    let manifest = Manifest {
        format_version,
        share_id: share,
        scanned_at_ms,
        entries,
        directories,
        symlinks,
        tombstones,
        management_epoch: epoch_writer
            .zip(epoch)
            .map(|(writer, epoch)| (ShareId(writer), u64::from_ne_bytes(epoch.to_ne_bytes()))),
    };
    manifest.validate(share)?;
    Ok(manifest)
}

pub(super) fn save_manifest(db: &Connection, old: Option<&Manifest>, new: &Manifest) -> Result<()> {
    if old.is_none_or(|old| {
        (old.format_version, old.scanned_at_ms, old.management_epoch)
            != (new.format_version, new.scanned_at_ms, new.management_epoch)
    }) {
        db.execute("UPDATE meta SET manifest_format = ?1, manifest_updated_at_ms = ?2, manifest_epoch_writer = ?3, manifest_epoch = ?4",
            params![new.format_version, sql_int(new.scanned_at_ms), new.management_epoch.map(|(writer, _)| writer.0), new.management_epoch.map(|(_, epoch)| sql_int(epoch))])?;
    }
    let empty = Manifest::empty(new.share_id, 0);
    let old = old.unwrap_or(&empty);
    let mut files = db.prepare_cached(
        "INSERT OR REPLACE INTO manifest_files VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
    )?;
    diff_paths(
        db,
        &old.entries,
        &new.entries,
        "DELETE FROM manifest_files WHERE path = ?1",
        |path, entry| {
            let v = entry.version;
            files.execute(params![
                path,
                sql_int(entry.size),
                sql_int(entry.modified_at_ns),
                entry.sha256,
                entry.permissions,
                sql_int(v.wall_ms),
                v.counter,
                v.author
            ])?;
            Ok(())
        },
    )?;
    let mut dirs =
        db.prepare_cached("INSERT OR REPLACE INTO manifest_dirs VALUES (?1, ?2, ?3, ?4, ?5)")?;
    diff_paths(
        db,
        &old.directories,
        &new.directories,
        "DELETE FROM manifest_dirs WHERE path = ?1",
        |path, entry| {
            let v = entry.version;
            dirs.execute(params![
                path,
                entry.permissions,
                sql_int(v.wall_ms),
                v.counter,
                v.author
            ])?;
            Ok(())
        },
    )?;
    let mut links =
        db.prepare_cached("INSERT OR REPLACE INTO manifest_symlinks VALUES (?1, ?2, ?3, ?4, ?5)")?;
    diff_paths(
        db,
        &old.symlinks,
        &new.symlinks,
        "DELETE FROM manifest_symlinks WHERE path = ?1",
        |path, entry| {
            let v = entry.version;
            links.execute(params![
                path,
                entry.target,
                sql_int(v.wall_ms),
                v.counter,
                v.author
            ])?;
            Ok(())
        },
    )?;
    let mut tombstones =
        db.prepare_cached("INSERT OR REPLACE INTO manifest_tombstones VALUES (?1, ?2, ?3, ?4)")?;
    diff_paths(
        db,
        &old.tombstones,
        &new.tombstones,
        "DELETE FROM manifest_tombstones WHERE path = ?1",
        |path, entry| {
            let v = entry.version;
            tombstones.execute(params![path, sql_int(v.wall_ms), v.counter, v.author])?;
            Ok(())
        },
    )?;
    Ok(())
}
