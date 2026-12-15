//! Manifest model, scanning, and path validation.
//!
//! - `model`: serialized manifest records, and their validation.
//! - `scan`: filesystem discovery and cached content hashing.
//! - `path`: manifest-relative path validation and mapping.

pub use model::{DirectoryEntry, Manifest, ManifestEntry, SymlinkEntry, Tombstone};
pub use path::{current_time_ms, path_for_manifest, validate_manifest_path};

pub const MAX_MANIFEST_ENTRIES: usize = 150_000;
pub const MANIFEST_FORMAT_VERSION: u16 = 3;

pub(crate) const PREVIOUS_MANIFEST_FORMAT_VERSION: u16 = 2;
pub(crate) const LEGACY_MANIFEST_FORMAT_VERSION: u16 = 1;

pub(crate) mod causal;
pub(crate) mod ignore;
mod local_file;
mod model;
mod path;
pub(crate) mod scan;
mod scan_cache;

pub(crate) use local_file::LocalRoot;
pub(crate) use path::relative_manifest_path;
pub(crate) use scan::{scan_dirty_paths_using, scan_live_manifest, scan_live_manifest_using};
pub(crate) use scan_cache::ScanHashes;

#[cfg(test)]
pub(crate) use model::{MAX_CACHED_AUTHORS, VALID_AUTHORS, validate_timestamp};

#[cfg(test)]
mod tests;
