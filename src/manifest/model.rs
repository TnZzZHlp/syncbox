use std::{cell::RefCell, collections::BTreeMap};

use anyhow::{Result, anyhow, bail};
use iroh::EndpointId;
use serde::{Deserialize, Serialize};

use crate::types::{HlcTimestamp, ShareId};

use super::{
    LEGACY_MANIFEST_FORMAT_VERSION, MANIFEST_FORMAT_VERSION, MAX_MANIFEST_ENTRIES,
    PREVIOUS_MANIFEST_FORMAT_VERSION, path::validate_manifest_path,
};

/// Cache of HLC authors already validated as compressed endpoint IDs.
pub const MAX_CACHED_AUTHORS: usize = 256;

thread_local! {
    pub(crate) static VALID_AUTHORS: RefCell<Vec<[u8; 32]>> = const { RefCell::new(Vec::new()) };
}

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub format_version: u16,
    pub share_id: ShareId,
    pub scanned_at_ms: u64,
    pub entries: BTreeMap<String, ManifestEntry>,
    #[serde(default)]
    pub directories: BTreeMap<String, DirectoryEntry>,
    #[serde(default)]
    pub symlinks: BTreeMap<String, SymlinkEntry>,
    pub tombstones: BTreeMap<String, Tombstone>,
    #[serde(default, skip_serializing)]
    pub(crate) management_epoch: Option<(ShareId, u64)>,
}

impl Manifest {
    pub const fn empty(share_id: ShareId, now_ms: u64) -> Self {
        Self {
            format_version: MANIFEST_FORMAT_VERSION,
            share_id,
            scanned_at_ms: now_ms,
            entries: BTreeMap::new(),
            directories: BTreeMap::new(),
            symlinks: BTreeMap::new(),
            tombstones: BTreeMap::new(),
            management_epoch: None,
        }
    }

    pub fn validate(&self, expected_share_id: ShareId) -> Result<()> {
        if !matches!(
            self.format_version,
            LEGACY_MANIFEST_FORMAT_VERSION
                | PREVIOUS_MANIFEST_FORMAT_VERSION
                | MANIFEST_FORMAT_VERSION
        ) {
            bail!(
                "unsupported manifest format version {}",
                self.format_version
            );
        }
        if self.share_id != expected_share_id {
            bail!("manifest share ID does not match its directory");
        }
        if self.management_epoch.is_some_and(|(_, epoch)| epoch == 0) {
            bail!("manifest has an invalid management epoch");
        }
        let total = self.entry_count();
        if total > MAX_MANIFEST_ENTRIES {
            bail!(
                "manifest exceeds the maximum supported entry count ({total} > {MAX_MANIFEST_ENTRIES})"
            );
        }
        for (path, entry) in &self.entries {
            validate_manifest_path(path)?;
            entry.validate()?;
            if self.directories.contains_key(path) {
                bail!("manifest has both a file and a directory for {path}");
            }
            if self.tombstones.contains_key(path) {
                bail!("manifest has both an entry and a tombstone for {path}");
            }
        }
        for (path, entry) in &self.directories {
            validate_manifest_path(path)?;
            entry.validate()?;
            if self.tombstones.contains_key(path) {
                bail!("manifest has both an entry and a tombstone for {path}");
            }
        }
        for (path, entry) in &self.symlinks {
            validate_manifest_path(path)?;
            entry.validate()?;
            if self.entries.contains_key(path) || self.directories.contains_key(path) {
                bail!("manifest has both a live path and a symlink for {path}");
            }
            if self.tombstones.contains_key(path) {
                bail!("manifest has both an entry and a tombstone for {path}");
            }
        }
        for (path, tombstone) in &self.tombstones {
            validate_manifest_path(path)?;
            tombstone.validate()?;
        }
        validate_manifest_hierarchy(self)?;
        Ok(())
    }

    pub fn entry_count(&self) -> usize {
        self.entries
            .len()
            .saturating_add(self.directories.len())
            .saturating_add(self.symlinks.len())
            .saturating_add(self.tombstones.len())
    }

    pub(crate) fn paths(&self) -> impl Iterator<Item = &String> {
        self.entries
            .keys()
            .chain(self.directories.keys())
            .chain(self.symlinks.keys())
            .chain(self.tombstones.keys())
    }
}

fn validate_manifest_hierarchy(manifest: &Manifest) -> Result<()> {
    if manifest.entries.is_empty() && manifest.symlinks.is_empty() && manifest.tombstones.is_empty()
    {
        return Ok(());
    }
    let mut previous_path: &str = "";
    for path in manifest
        .entries
        .keys()
        .chain(manifest.directories.keys())
        .chain(manifest.symlinks.keys())
    {
        let mut shared_ancestors = true;
        for (separator, _) in path.match_indices('/') {
            if shared_ancestors {
                shared_ancestors = previous_path.as_bytes().get(..=separator)
                    == Some(&path.as_bytes()[..=separator]);
                if shared_ancestors {
                    continue;
                }
            }
            let ancestor = &path[..separator];
            if manifest.entries.contains_key(ancestor) || manifest.symlinks.contains_key(ancestor) {
                bail!("manifest live path has a descendant: {ancestor}");
            }
            if manifest.tombstones.contains_key(ancestor) {
                bail!("manifest has a live path below a tombstone: {ancestor}");
            }
        }
        previous_path = path;
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestEntry {
    pub size: u64,
    pub modified_at_ns: u64,
    pub sha256: String,
    #[serde(default)]
    pub permissions: Option<u16>,
    pub version: HlcTimestamp,
}

impl ManifestEntry {
    pub fn validate(&self) -> Result<()> {
        validate_file_hash(&self.sha256)?;
        validate_permissions(self.permissions)?;
        validate_timestamp(&self.version)
    }
}

pub(super) fn validate_file_hash(hash: &str) -> Result<()> {
    if hash.len() != 64
        || !hash
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        bail!("manifest file hash must be 64 lowercase hexadecimal characters");
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryEntry {
    #[serde(default)]
    pub permissions: Option<u16>,
    pub version: HlcTimestamp,
}

impl DirectoryEntry {
    pub fn validate(&self) -> Result<()> {
        validate_permissions(self.permissions)?;
        validate_timestamp(&self.version)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SymlinkEntry {
    pub target: String,
    pub version: HlcTimestamp,
}

impl SymlinkEntry {
    pub fn validate(&self) -> Result<()> {
        validate_symlink_target(&self.target)?;
        validate_timestamp(&self.version)
    }
}

pub fn validate_symlink_target(target: &str) -> Result<()> {
    if target.is_empty() || target.len() > 4096 || target.contains('\0') {
        bail!("manifest symlink target is invalid");
    }
    Ok(())
}

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tombstone {
    pub version: HlcTimestamp,
}

impl Tombstone {
    pub fn validate(&self) -> Result<()> {
        validate_timestamp(&self.version)
    }
}

pub fn validate_timestamp(timestamp: &HlcTimestamp) -> Result<()> {
    if VALID_AUTHORS.with(|authors| authors.borrow().contains(&timestamp.author)) {
        return Ok(());
    }
    EndpointId::from_bytes(&timestamp.author)
        .map_err(|_| anyhow!("manifest has an invalid HLC author"))?;
    VALID_AUTHORS.with(|authors| {
        let mut authors = authors.borrow_mut();
        if authors.len() < MAX_CACHED_AUTHORS {
            authors.push(timestamp.author);
        }
    });
    Ok(())
}

pub fn validate_permissions(permissions: Option<u16>) -> Result<()> {
    if permissions.is_some_and(|permissions| permissions > 0o7777) {
        bail!("manifest permissions contain unsupported bits");
    }
    Ok(())
}
