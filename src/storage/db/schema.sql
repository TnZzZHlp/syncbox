CREATE TABLE meta (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    schema_version INTEGER NOT NULL CHECK (schema_version = 1),
    share_id BLOB NOT NULL,
    causal_writer BLOB,
    causal_ready INTEGER NOT NULL DEFAULT 0 CHECK (causal_ready IN (0, 1)),
    causal_migration_pending INTEGER NOT NULL DEFAULT 0 CHECK (causal_migration_pending IN (0, 1)),
    causal_rank INTEGER NOT NULL DEFAULT 0,
    causal_installing BLOB,
    causal_upgrade_pending INTEGER NOT NULL DEFAULT 0 CHECK (causal_upgrade_pending IN (0, 1)),
    manifest_format INTEGER,
    manifest_updated_at_ms INTEGER,
    manifest_epoch_writer BLOB,
    manifest_epoch INTEGER,
    legacy_manifest_bytes INTEGER,
    migration_complete INTEGER NOT NULL CHECK (migration_complete IN (0, 1))
) STRICT;
CREATE TABLE causal_clock (
    writer BLOB PRIMARY KEY,
    counter INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TABLE causal_entries (
    path TEXT PRIMARY KEY,
    versions_json TEXT NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TABLE manifest_files (
    path TEXT PRIMARY KEY,
    size INTEGER NOT NULL,
    modified_at_ns INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    permissions INTEGER,
    version_wall_ms INTEGER NOT NULL,
    version_counter INTEGER NOT NULL,
    version_author BLOB NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TABLE manifest_dirs (
    path TEXT PRIMARY KEY,
    permissions INTEGER,
    version_wall_ms INTEGER NOT NULL,
    version_counter INTEGER NOT NULL,
    version_author BLOB NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TABLE manifest_symlinks (
    path TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    version_wall_ms INTEGER NOT NULL,
    version_counter INTEGER NOT NULL,
    version_author BLOB NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TABLE manifest_tombstones (
    path TEXT PRIMARY KEY,
    version_wall_ms INTEGER NOT NULL,
    version_counter INTEGER NOT NULL,
    version_author BLOB NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TABLE scan_hashes (
    path TEXT PRIMARY KEY,
    stamp_blob BLOB NOT NULL,
    sha256 TEXT NOT NULL
) STRICT, WITHOUT ROWID;
