use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Read,
    path::Path,
    time::UNIX_EPOCH,
};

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
    scan_cache::{Entries, ScanHashes},
};

mod dirty;
mod partial;
use super::ignore;
pub use dirty::scan_dirty_paths_using;
pub use partial::{ScanOutput, UnstableFile, restore, transient};

pub(super) fn descendants<T>(entries: &BTreeMap<String, T>, path: &str) -> Vec<String> {
    entries
        .range(format!("{path}/")..format!("{path}0"))
        .map(|(path, _)| path.clone())
        .collect()
}

const HASH_BUFFER_SIZE: usize = 64 * 1024;

pub fn scan_live_manifest(
    root: &Path,
    share: ShareId,
    endpoint: &EndpointId,
    now_ms: u64,
    hashes: &mut ScanHashes,
) -> Result<Manifest> {
    let mut buffer = vec![0; HASH_BUFFER_SIZE];
    Ok(scan_live_manifest_using(
        root,
        &Manifest::empty(share, now_ms),
        endpoint,
        now_ms,
        hashes,
        |_, file, _| hash_file(file, &mut buffer),
    )?
    .manifest)
}

pub fn scan_live_manifest_using(
    root: &Path,
    baseline: &Manifest,
    endpoint: &EndpointId,
    now_ms: u64,
    hashes: &mut ScanHashes,
    hash: impl FnMut(&str, &mut File, u64) -> Result<String>,
) -> Result<ScanOutput> {
    let share = baseline.share_id;
    let source = LocalRoot::open(root)?;
    let mut scan = Scanner::new(
        Manifest::empty(share, now_ms),
        baseline,
        endpoint,
        &source,
        hashes,
        hash,
    );
    scan.load_rules(root, &source)?;
    let mut walk = WalkDir::new(root)
        .follow_root_links(false)
        .follow_links(false)
        .into_iter();
    while let Some(entry) = walk.next() {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                if let Some(disk) = error.path()
                    && disk != root
                    && error.io_error().is_some_and(partial::transient_io)
                {
                    let path = relative_manifest_path(root, disk)?;
                    scan.skip(&path, std::io::Error::from(error).into())?;
                    continue;
                }
                return Err(error)
                    .with_context(|| format!("unable to scan local directory {}", root.display()));
            }
        };
        if entry.path() == root {
            continue;
        }
        let file_type = entry.file_type();
        if !file_type.is_dir() && !file_type.is_file() && !file_type.is_symlink() {
            continue;
        }
        let path = relative_manifest_path(root, entry.path())?;
        if scan.ignore(&path, file_type.is_dir()) {
            if file_type.is_dir() {
                walk.skip_current_dir();
            }
            continue;
        }
        let result = (|| {
            if file_type.is_symlink() {
                #[cfg(not(windows))]
                scan.symlink(
                    path.clone(),
                    &fs::read_link(entry.path()).with_context(|| {
                        format!("unable to read symlink {}", entry.path().display())
                    })?,
                )?;
                return Ok(());
            }
            let metadata = fs::symlink_metadata(entry.path()).with_context(|| {
                format!("unable to inspect local path {}", entry.path().display())
            })?;
            if file_type.is_dir() {
                scan.directory(path.clone(), &metadata)?;
            } else {
                scan.file(
                    &path,
                    entry.path(),
                    &metadata,
                    |stable| {
                        #[cfg(windows)]
                        if stable {
                            return source.open_stable_file(&path);
                        }
                        let _ = stable;
                        source.open_file(&path)
                    },
                    || fs::symlink_metadata(entry.path()),
                )?;
            }
            Ok(())
        })();
        if let Err(error) = result {
            if file_type.is_dir() {
                walk.skip_current_dir();
            }
            scan.skip(&path, error)?;
        }
    }
    scan.manifest.validate(share)?;
    scan.hashes.update(
        scan.cache_hits,
        scan.hash_updates,
        scan.hash_evictions,
        &scan.manifest.entries,
    );
    #[cfg(unix)]
    scan.hashes.set_linked(scan.linked);
    Ok(ScanOutput {
        manifest: scan.manifest,
        skipped: scan.skipped,
        protected: scan.protected,
    })
}

struct Scanner<'a, H> {
    baseline: &'a Manifest,
    skipped: BTreeMap<String, String>,
    protected: BTreeSet<String>,
    manifest: Manifest,
    version: HlcTimestamp,
    hashes: &'a mut ScanHashes,
    hash: H,
    cache_hits: usize,
    hash_updates: Entries,
    hash_evictions: Vec<String>,
    #[cfg(unix)]
    linked: std::collections::BTreeSet<String>,
    #[cfg(windows)]
    source: &'a LocalRoot,
    #[cfg(windows)]
    cache_supported: bool,
}

impl<'a, H: FnMut(&str, &mut File, u64) -> Result<String>> Scanner<'a, H> {
    fn new(
        manifest: Manifest,
        baseline: &'a Manifest,
        endpoint: &EndpointId,
        source: &'a LocalRoot,
        hashes: &'a mut ScanHashes,
        hash: H,
    ) -> Self {
        let _ = source;
        Self {
            manifest,
            baseline,
            skipped: BTreeMap::new(),
            protected: BTreeSet::new(),
            version: HlcTimestamp {
                wall_ms: 0,
                counter: 0,
                author: *endpoint.as_bytes(),
            },
            hashes,
            hash,
            cache_hits: 0,
            hash_updates: BTreeMap::new(),
            hash_evictions: Vec::new(),
            #[cfg(unix)]
            linked: std::collections::BTreeSet::new(),
            #[cfg(windows)]
            source,
            #[cfg(windows)]
            cache_supported: windows::hash_cache_supported(source),
        }
    }

    fn check_capacity(&self) -> Result<()> {
        if self.manifest.entry_count() >= MAX_MANIFEST_ENTRIES {
            bail!("local directory exceeds the maximum supported file count");
        }
        Ok(())
    }

    fn directory(&mut self, path: String, metadata: &fs::Metadata) -> Result<()> {
        self.check_capacity()?;
        self.manifest.directories.insert(
            path,
            DirectoryEntry {
                permissions: permissions_from_metadata(metadata),
                version: self.version,
            },
        );
        Ok(())
    }

    #[cfg(not(windows))]
    fn symlink(&mut self, path: String, target: &Path) -> Result<()> {
        self.check_capacity()?;
        let target = target
            .to_str()
            .context("local symlink target is not valid UTF-8")?;
        validate_symlink_target(target)?;
        self.manifest.symlinks.insert(
            path,
            SymlinkEntry {
                target: target.to_owned(),
                version: self.version,
            },
        );
        Ok(())
    }

    fn file(
        &mut self,
        path: &str,
        disk: &Path,
        metadata: &fs::Metadata,
        open: impl Fn(bool) -> Result<File>,
        restat: impl FnOnce() -> std::io::Result<fs::Metadata>,
    ) -> Result<()> {
        self.check_capacity()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if metadata.nlink() > 1 {
                self.linked.insert(path.to_owned());
            }
        }
        #[cfg(not(windows))]
        let stamp = cfg!(unix).then(|| ScanStamp::new(metadata)).flatten();
        #[cfg(windows)]
        let stamp = self
            .cache_supported
            .then(|| windows::read_stamp(self.source, path))
            .flatten()
            .filter(|stamp| stamp.matches_metadata(metadata));
        let cacheable = ScanHashes::cacheable_stamp(stamp, self.manifest.scanned_at_ms);
        let cached = cacheable.and_then(|stamp| self.hashes.get(path, stamp));
        let (size, modified_at_ns, sha256, permissions) = if let Some(hash) = cached {
            self.cache_hits += 1;
            (
                metadata.len(),
                modified_at_ns(metadata),
                hash.to_owned(),
                permissions_from_metadata(metadata),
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
                disk,
                metadata,
                || open(stamp.is_some()),
                stamp_matches,
                |file| (self.hash)(path, file, metadata.len()),
            )?;
            #[cfg(not(windows))]
            if let Some(stamp) = stamp
                && ScanStamp::new(&restat()?) != Some(stamp)
            {
                bail!(UnstableFile);
            }
            #[cfg(windows)]
            let cacheable = {
                let _ = restat;
                cacheable.filter(|&stamp| windows::read_stamp(self.source, path) == Some(stamp))
            };
            if let Some(stamp) = cacheable {
                self.hash_updates
                    .insert(path.to_owned(), (stamp, result.2.clone()));
            } else if self.hashes.contains(path) {
                self.hash_evictions.push(path.to_owned());
            }
            result
        };
        self.manifest.entries.insert(
            path.to_owned(),
            ManifestEntry {
                size,
                modified_at_ns,
                sha256,
                permissions,
                version: self.version,
            },
        );
        Ok(())
    }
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
    bail!(UnstableFile)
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
