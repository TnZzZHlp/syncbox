use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::Read,
    path::Path,
    time::UNIX_EPOCH,
};

#[cfg(not(windows))]
use anyhow::anyhow;
use anyhow::{Context, Result, bail};
use iroh::EndpointId;
use sha2::{Digest as _, Sha256};
use walkdir::WalkDir;

#[cfg(not(windows))]
pub(super) use crate::types::FileStamp as ScanStamp;
use crate::types::{HlcTimestamp, ShareId};

#[cfg(windows)]
pub(super) mod windows;
#[cfg(windows)]
pub(super) use windows::ScanStamp;

#[cfg(not(windows))]
use super::model::{SymlinkEntry, validate_symlink_target};
use super::{
    LocalRoot, MAX_MANIFEST_ENTRIES,
    model::{DirectoryEntry, Manifest, ManifestEntry},
    path::relative_manifest_path,
    scan_cache::ScanHashes,
};

const HASH_BUFFER_SIZE: usize = 64 * 1024;

pub fn scan_live_manifest(
    root: &Path,
    share: ShareId,
    endpoint: &EndpointId,
    now_ms: u64,
    hashes: &mut ScanHashes,
) -> Result<Manifest> {
    let mut buffer = vec![0; HASH_BUFFER_SIZE];
    scan_live_manifest_using(root, share, endpoint, now_ms, hashes, |_, file, _| {
        hash_file(file, &mut buffer)
    })
}

pub fn scan_live_manifest_using(
    root: &Path,
    share: ShareId,
    endpoint: &EndpointId,
    now_ms: u64,
    hashes: &mut ScanHashes,
    mut hash: impl FnMut(&str, &mut File, u64) -> Result<String>,
) -> Result<Manifest> {
    let source = LocalRoot::open(root)?;
    #[cfg(windows)]
    let cache_supported = windows::hash_cache_supported(&source);
    let mut manifest = Manifest::empty(share, now_ms);
    let version = HlcTimestamp {
        wall_ms: 0,
        counter: 0,
        author: *endpoint.as_bytes(),
    };
    let mut cache_hits = 0;
    let mut hash_updates = BTreeMap::new();
    let mut hash_evictions = Vec::new();
    for entry in WalkDir::new(root)
        .follow_root_links(false)
        .follow_links(false)
    {
        let entry =
            entry.with_context(|| format!("unable to scan local directory {}", root.display()))?;
        if entry.path() == root {
            continue;
        }
        let file_type = entry.file_type();
        if !file_type.is_dir() && !file_type.is_file() && !file_type.is_symlink() {
            continue;
        }
        if manifest.entry_count() >= MAX_MANIFEST_ENTRIES {
            bail!("local directory exceeds the maximum supported file count");
        }
        let path = relative_manifest_path(root, entry.path())?;
        if file_type.is_symlink() {
            #[cfg(windows)]
            {
                continue;
            }
            #[cfg(not(windows))]
            {
                let target = fs::read_link(entry.path()).with_context(|| {
                    format!("unable to read symlink {}", entry.path().display())
                })?;
                let target = target
                    .to_str()
                    .ok_or_else(|| anyhow!("local symlink target is not valid UTF-8"))?
                    .to_owned();
                validate_symlink_target(&target)?;
                manifest
                    .symlinks
                    .insert(path, SymlinkEntry { target, version });
                continue;
            }
        }
        let metadata = entry
            .metadata()
            .with_context(|| format!("unable to inspect local path {}", entry.path().display()))?;
        if file_type.is_dir() {
            manifest.directories.insert(
                path,
                DirectoryEntry {
                    permissions: permissions_from_metadata(&metadata),
                    version,
                },
            );
        } else {
            #[cfg(not(windows))]
            let stamp = cfg!(unix).then(|| ScanStamp::new(&metadata)).flatten();
            #[cfg(windows)]
            let stamp = cache_supported
                .then(|| windows::read_stamp(&source, &path))
                .flatten()
                .filter(|stamp| stamp.matches_metadata(&metadata));
            let cacheable = ScanHashes::cacheable_stamp(stamp, now_ms);
            let cached = cacheable.and_then(|stamp| hashes.get(&path, stamp));
            let (size, modified_at_ns, sha256, permissions) = if let Some(hash) = cached {
                cache_hits += 1;
                (
                    metadata.len(),
                    modified_at_ns(&metadata),
                    hash.to_owned(),
                    permissions_from_metadata(&metadata),
                )
            } else {
                #[cfg(not(windows))]
                let stamp_matches = |_: &File, metadata: &fs::Metadata| {
                    stamp.is_none_or(|stamp| ScanStamp::new(metadata) == Some(stamp))
                };
                #[cfg(windows)]
                let stamp_matches = |file: &File, metadata: &fs::Metadata| {
                    stamp.is_none_or(|stamp| ScanStamp::read(file, metadata) == Some(stamp))
                };
                let result = hash_stable_file(
                    entry.path(),
                    &metadata,
                    || {
                        #[cfg(windows)]
                        if stamp.is_some() {
                            return source.open_stable_file(&path);
                        }
                        source.open_file(&path)
                    },
                    stamp_matches,
                    |file| hash(&path, file, metadata.len()),
                )?;
                #[cfg(not(windows))]
                if let Some(stamp) = stamp
                    && ScanStamp::new(&fs::symlink_metadata(entry.path())?) != Some(stamp)
                {
                    bail!(
                        "local file changed while it was being scanned: {}",
                        entry.path().display()
                    );
                }
                #[cfg(windows)]
                let cacheable =
                    cacheable.filter(|&stamp| windows::read_stamp(&source, &path) == Some(stamp));
                if let Some(stamp) = cacheable {
                    hash_updates.insert(path.clone(), (stamp, result.2.clone()));
                } else if hashes.contains(&path) {
                    hash_evictions.push(path.clone());
                }
                result
            };
            manifest.entries.insert(
                path,
                ManifestEntry {
                    size,
                    modified_at_ns,
                    sha256,
                    permissions,
                    version,
                },
            );
        }
    }
    manifest.validate(share)?;
    hashes.update(cache_hits, hash_updates, hash_evictions, &manifest.entries);
    Ok(manifest)
}

fn hash_stable_file(
    path: &Path,
    expected_metadata: &fs::Metadata,
    open: impl Fn() -> Result<File>,
    stamp_matches: impl Fn(&File, &fs::Metadata) -> bool,
    mut hash: impl FnMut(&mut File) -> Result<String>,
) -> Result<(u64, u64, String, Option<u16>)> {
    let first_size = expected_metadata.len();
    let first_modified = modified_at_ns(expected_metadata);
    let first_permissions = permissions_from_metadata(expected_metadata);
    for _ in 0..3 {
        let mut file =
            open().with_context(|| format!("unable to open local file {}", path.display()))?;
        #[cfg(windows)]
        if !stamp_matches(&file, &file.metadata()?) {
            continue;
        }
        let hash = hash(&mut file)
            .with_context(|| format!("unable to hash local file {}", path.display()))?;
        let after = file
            .metadata()
            .with_context(|| format!("unable to inspect local file {}", path.display()))?;
        if after.len() == first_size
            && modified_at_ns(&after) == first_modified
            && stamp_matches(&file, &after)
            && first_permissions == permissions_from_metadata(&after)
        {
            return Ok((first_size, first_modified, hash, first_permissions));
        }
    }
    bail!(
        "local file changed while it was being scanned: {}",
        path.display()
    )
}

pub fn hash_file(mut input: impl Read, buffer: &mut [u8]) -> Result<String> {
    let mut hasher = Sha256::new();
    loop {
        let count = input.read(buffer)?;
        if count == 0 {
            return Ok(hex::encode(hasher.finalize()));
        }
        hasher.update(&buffer[..count]);
    }
}

#[cfg(unix)]
#[allow(clippy::unnecessary_wraps)]
fn permissions_from_metadata(metadata: &fs::Metadata) -> Option<u16> {
    use std::os::unix::fs::PermissionsExt as _;

    Some((metadata.permissions().mode() & 0o7777) as u16)
}

#[cfg(not(unix))]
const fn permissions_from_metadata(_metadata: &fs::Metadata) -> Option<u16> {
    None
}

fn modified_at_ns(metadata: &fs::Metadata) -> u64 {
    let duration = metadata
        .modified()
        .unwrap_or(UNIX_EPOCH)
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let nanos = duration.as_nanos();
    u64::try_from(nanos.min(u128::from(u64::MAX))).unwrap_or(u64::MAX)
}
