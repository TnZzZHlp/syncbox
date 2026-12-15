use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io,
    path::Path,
};

#[cfg(windows)]
use std::fs;

use anyhow::{Context, Result, ensure};
use iroh::EndpointId;

use super::{LocalRoot, Manifest, ScanHashes, Scanner, descendants, relative_manifest_path};
use crate::manifest::causal::validate_path;

pub fn scan_dirty_paths_using(
    root: &Path,
    baseline: &Manifest,
    endpoint: &EndpointId,
    now_ms: u64,
    paths: &BTreeSet<String>,
    hashes: &mut ScanHashes,
    hash: impl FnMut(&str, &mut File, u64) -> Result<String>,
) -> Result<super::ScanOutput> {
    ensure!(!paths.is_empty(), "no paths for targeted scan");
    #[cfg(any(windows, target_os = "macos"))]
    check_spellings(baseline, paths)?;
    let source = LocalRoot::open(root)?;
    #[cfg(unix)]
    let directory = source.scan_directory_handle();
    #[cfg(windows)]
    let directory = source
        .directory_handle()
        .context("missing shared directory handle")?;
    let local = Location {
        directory,
        disk: root,
    };
    let mut scan = Scanner::new(baseline.clone(), baseline, endpoint, &source, hashes, hash);
    scan.manifest.scanned_at_ms = now_ms;
    scan.load_rules(root, &source)?;
    let mut covered = BTreeSet::new();
    for path in paths {
        validate_path(path)?;
        if parents_inclusive(path).any(|prefix| covered.contains(prefix)) {
            continue;
        }
        local
            .scan_dirty(root, path, &mut scan, &mut covered)
            .with_context(|| format!("unable to scan dirty path {path}"))?;
    }
    #[cfg(unix)]
    ensure!(scan.linked.is_empty(), "dirty path has other hard links");
    scan.manifest.validate(scan.manifest.share_id)?;
    scan.hashes.update_dirty(
        scan.hash_updates,
        scan.hash_evictions,
        &scan.manifest.entries,
        &covered,
    );
    Ok(super::ScanOutput {
        manifest: scan.manifest,
        skipped: scan.skipped,
        protected: scan.protected,
    })
}

#[cfg(any(windows, target_os = "macos"))]
fn check_spellings(baseline: &Manifest, paths: &BTreeSet<String>) -> Result<()> {
    fn key(path: &str) -> String {
        #[cfg(target_os = "macos")]
        return crate::manifest::causal::local_spelling_key(&path.to_uppercase()).into_owned();
        #[cfg(windows)]
        return path.to_uppercase();
    }
    let spellings: BTreeMap<_, _> = baseline.paths().map(|path| (key(path), path)).collect();
    for path in paths {
        for name in parents_inclusive(path) {
            ensure!(
                spellings.get(&key(name)).is_none_or(|known| *known == name),
                "dirty path uses an alternate spelling"
            );
        }
    }
    Ok(())
}

fn parents_inclusive(path: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(path), |path| {
        path.rsplit_once('/').map(|(parent, _)| parent)
    })
}

pub(super) fn remove_subtree<T>(entries: &mut BTreeMap<String, T>, path: &str) {
    entries.remove(path);
    for child in descendants(entries, path) {
        entries.remove(&child);
    }
}

struct Location<'a> {
    directory: &'a File,
    disk: &'a Path,
}

impl Location<'_> {
    fn scan_dirty<H: FnMut(&str, &mut File, u64) -> Result<String>>(
        &self,
        root: &Path,
        path: &str,
        scan: &mut Scanner<'_, H>,
        covered: &mut BTreeSet<String>,
    ) -> Result<()> {
        let (name, child) = path
            .split_once('/')
            .map_or((path, None), |(name, child)| (name, Some(child)));
        let disk = self.disk.join(name);
        let relative = relative_manifest_path(root, &disk)?;
        if child.is_some()
            && scan.manifest.directories.contains_key(&relative)
            && scan.ignore(&relative, true)
        {
            covered.insert(relative);
            return Ok(());
        }
        if let Some(child) = child
            && scan.manifest.directories.contains_key(&relative)
        {
            match self.open_child_dir(name, &disk) {
                Ok(Some(directory)) => {
                    return Location {
                        directory: &directory,
                        disk: &disk,
                    }
                    .scan_dirty(root, child, scan, covered);
                }
                Ok(None) => {}
                Err(error) => {
                    scan.skip(&relative, error)?;
                    covered.insert(relative);
                    return Ok(());
                }
            }
        }
        #[cfg(unix)]
        ensure!(
            !scan.hashes.touches_hard_link(&relative),
            "dirty path previously had other hard links"
        );
        remove_subtree(&mut scan.manifest.entries, &relative);
        remove_subtree(&mut scan.manifest.directories, &relative);
        remove_subtree(&mut scan.manifest.symlinks, &relative);
        self.scan_node(root, name, &disk, &relative, false, scan)?;
        covered.insert(relative);
        Ok(())
    }

    fn scan_node<H: FnMut(&str, &mut File, u64) -> Result<String>>(
        &self,
        root: &Path,
        name: &str,
        disk: &Path,
        relative: &str,
        enumerated: bool,
        scan: &mut Scanner<'_, H>,
    ) -> Result<()> {
        let result = (|| {
            let kind = match self.kind(name, disk) {
                Ok(kind) => kind,
                Err(error)
                    if super::partial::transient_io(&error) && scan.ignore(relative, false) =>
                {
                    return Ok(());
                }
                Err(error) => return Err(error.into()),
            };
            if !matches!(kind, Node::Missing)
                && scan.ignore(relative, matches!(kind, Node::Directory))
            {
                return Ok(());
            }
            match kind {
                Node::Directory => {
                    let directory = self
                        .open_child_dir(name, disk)?
                        .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
                    scan.directory(relative.to_owned(), &directory.metadata()?)?;
                    let child = Location {
                        directory: &directory,
                        disk,
                    };
                    child.children(|name| {
                        let path = disk.join(name);
                        child.scan_node(
                            root,
                            name,
                            &path,
                            &relative_manifest_path(root, &path)?,
                            true,
                            scan,
                        )
                    })
                }
                Node::File => self.scan_file(name, disk, relative, scan),
                #[cfg(unix)]
                Node::Symlink => {
                    use std::os::unix::ffi::OsStrExt as _;
                    let target = rustix::fs::readlinkat(self.directory, name, Vec::new())
                        .map_err(io::Error::from)?;
                    scan.symlink(
                        relative.to_owned(),
                        Path::new(std::ffi::OsStr::from_bytes(target.as_bytes())),
                    )
                }
                Node::Missing if enumerated => Err(io::Error::from(io::ErrorKind::NotFound).into()),
                Node::Missing | Node::Other => Ok(()),
            }
        })();
        result.or_else(|error| scan.skip(relative, error))
    }

    #[cfg(unix)]
    fn scan_file<H: FnMut(&str, &mut File, u64) -> Result<String>>(
        &self,
        name: &str,
        disk: &Path,
        path: &str,
        scan: &mut Scanner<'_, H>,
    ) -> Result<()> {
        use rustix::fs::{Mode, OFlags, openat};
        let open = || {
            openat(
                self.directory,
                name,
                OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map(File::from)
        };
        let metadata = open().map_err(io::Error::from)?.metadata()?;
        ensure!(metadata.is_file(), "dirty path is no longer a regular file");
        scan.file(
            path,
            disk,
            &metadata,
            |_| Ok(open().map_err(io::Error::from)?),
            || open()?.metadata(),
        )
    }

    #[cfg(windows)]
    fn scan_file<H: FnMut(&str, &mut File, u64) -> Result<String>>(
        &self,
        _name: &str,
        disk: &Path,
        path: &str,
        scan: &mut Scanner<'_, H>,
    ) -> Result<()> {
        let source = scan.source;
        scan.file(
            path,
            disk,
            &fs::symlink_metadata(disk)?,
            |stable| {
                if stable {
                    source.open_stable_file(path)
                } else {
                    source.open_file(path)
                }
            },
            || fs::symlink_metadata(disk),
        )
    }
}

enum Node {
    Missing,
    Directory,
    File,
    #[cfg(unix)]
    Symlink,
    Other,
}

#[cfg(unix)]
impl Location<'_> {
    fn kind(&self, name: &str, _disk: &Path) -> io::Result<Node> {
        use rustix::fs::{AtFlags, FileType, statat};
        match statat(self.directory, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => Ok(match FileType::from_raw_mode(stat.st_mode) {
                FileType::Directory => Node::Directory,
                FileType::RegularFile => Node::File,
                FileType::Symlink => Node::Symlink,
                _ => Node::Other,
            }),
            Err(rustix::io::Errno::NOENT) => Ok(Node::Missing),
            Err(error) => Err(error.into()),
        }
    }

    fn open_child_dir(&self, name: &str, _disk: &Path) -> Result<Option<File>> {
        use rustix::fs::{Mode, OFlags, openat};
        match openat(
            self.directory,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(dir) => Ok(Some(dir.into())),
            Err(rustix::io::Errno::NOENT | rustix::io::Errno::NOTDIR | rustix::io::Errno::LOOP) => {
                Ok(None)
            }
            Err(error) => Err(io::Error::from(error).into()),
        }
    }

    fn children(&self, mut visit: impl FnMut(&str) -> Result<()>) -> Result<()> {
        for entry in rustix::fs::Dir::read_from(self.directory)? {
            let entry = entry?;
            let name = entry
                .file_name()
                .to_str()
                .context("local file name is not valid UTF-8")?;
            if !matches!(name, "." | "..") {
                visit(name)?;
            }
        }
        Ok(())
    }
}

#[cfg(windows)]
impl Location<'_> {
    fn kind(&self, _name: &str, disk: &Path) -> io::Result<Node> {
        use std::os::windows::fs::MetadataExt as _;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

        let _ = self.directory;
        match fs::symlink_metadata(disk) {
            Ok(metadata) if metadata.file_type().is_symlink() => Ok(Node::Other),
            Ok(metadata) if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 => {
                Err(io::Error::other("dirty path is a reparse point"))
            }
            Ok(metadata) if metadata.is_dir() => Ok(Node::Directory),
            Ok(metadata) if metadata.is_file() => Ok(Node::File),
            Ok(_) => Ok(Node::Other),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Node::Missing),
            Err(error) => Err(error),
        }
    }

    fn open_child_dir(&self, name: &str, disk: &Path) -> Result<Option<File>> {
        match self.kind(name, disk)? {
            Node::Directory => LocalRoot::open_scan_directory(disk).map(Some),
            _ => Ok(None),
        }
    }

    fn children(&self, mut visit: impl FnMut(&str) -> Result<()>) -> Result<()> {
        for entry in fs::read_dir(self.disk)? {
            let entry = entry?;
            visit(
                entry
                    .file_name()
                    .to_str()
                    .context("local file name is not valid UTF-8")?,
            )?;
        }
        Ok(())
    }
}
