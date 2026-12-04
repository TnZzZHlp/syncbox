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

use crate::types::{FileStamp, HlcTimestamp, ShareId};

#[cfg(not(windows))]
use super::model::{SymlinkEntry, validate_symlink_target};
use super::{
    LocalRoot, MAX_MANIFEST_ENTRIES,
    model::{DirectoryEntry, Manifest, ManifestEntry},
    path::relative_manifest_path,
};

const HASH_BUFFER_SIZE: usize = 64 * 1024;

#[derive(Default)]
pub struct ScanHashes(BTreeMap<String, (FileStamp, String)>);

pub fn scan_live_manifest(
    root: &Path,
    share: ShareId,
    endpoint: &EndpointId,
    now_ms: u64,
    hashes: &mut ScanHashes,
) -> Result<Manifest> {
    let source = LocalRoot::open(root)?;
    let hashes = cfg!(unix).then_some(hashes);
    let mut manifest = Manifest::empty(share, now_ms);
    let version = HlcTimestamp {
        wall_ms: 0,
        counter: 0,
        author: *endpoint.as_bytes(),
    };
    let mut hash_buffer = Vec::new();
    let mut next_hashes = BTreeMap::new();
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
            let stamp = hashes.as_ref().and_then(|_| FileStamp::new(&metadata));
            let cached = hashes
                .as_ref()
                .and_then(|hashes| hashes.0.get(&path))
                .filter(|(cached, _)| Some(*cached) == stamp);
            let (size, modified_at_ns, sha256, permissions) = if let Some((stamp, hash)) = cached {
                (
                    stamp.size,
                    modified_at_ns(&metadata),
                    hash.clone(),
                    permissions_from_metadata(&metadata),
                )
            } else {
                if hash_buffer.is_empty() {
                    hash_buffer.resize(HASH_BUFFER_SIZE, 0);
                }
                let result =
                    hash_stable_file(entry.path(), &metadata, stamp, &mut hash_buffer, || {
                        source.open_file(&path)
                    })?;
                if let Some(stamp) = stamp
                    && FileStamp::new(&fs::symlink_metadata(entry.path())?) != Some(stamp)
                {
                    bail!(
                        "local file changed while it was being scanned: {}",
                        entry.path().display()
                    );
                }
                result
            };
            if let Some(stamp) = stamp {
                next_hashes.insert(path.clone(), (stamp, sha256.clone()));
            }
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
    if let Some(hashes) = hashes {
        hashes.0 = next_hashes;
    }
    manifest.validate(share)?;
    Ok(manifest)
}

fn hash_stable_file(
    path: &Path,
    expected_metadata: &fs::Metadata,
    expected_stamp: Option<FileStamp>,
    buffer: &mut [u8],
    open: impl Fn() -> Result<File>,
) -> Result<(u64, u64, String, Option<u16>)> {
    let first_size = expected_metadata.len();
    let first_modified = modified_at_ns(expected_metadata);
    let first_permissions = permissions_from_metadata(expected_metadata);
    for _ in 0..3 {
        let mut file =
            open().with_context(|| format!("unable to open local file {}", path.display()))?;
        let mut hasher = Sha256::new();
        loop {
            let count = file
                .read(buffer)
                .with_context(|| format!("unable to read local file {}", path.display()))?;
            if count == 0 {
                break;
            }
            hasher.update(&buffer[..count]);
        }
        let after = file
            .metadata()
            .with_context(|| format!("unable to inspect local file {}", path.display()))?;
        if after.len() == first_size
            && modified_at_ns(&after) == first_modified
            && expected_stamp.is_none_or(|stamp| FileStamp::new(&after) == Some(stamp))
            && first_permissions == permissions_from_metadata(&after)
        {
            return Ok((
                first_size,
                first_modified,
                hex::encode(hasher.finalize()),
                first_permissions,
            ));
        }
    }
    bail!(
        "local file changed while it was being scanned: {}",
        path.display()
    )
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
