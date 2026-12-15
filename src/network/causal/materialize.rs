use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io,
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Result, ensure};

use crate::{
    manifest::{
        LocalRoot, Manifest,
        causal::{LocalPaths, Value},
    },
    network::{
        batch::{MIN_DURABILITY_BATCH_FILES, TransferBatch},
        local::{manifest_path_depth, safe_local_path, set_permissions},
        state::ActiveShare,
    },
    storage::{Installation, PayloadBatch, flush_directory, replace_materialized},
    types::ShareId,
};

use super::{access::with_parent_access, content::copy_verified};

#[cfg(unix)]
use super::content::try_reflink;
#[cfg(unix)]
use {crate::types::FileStamp, std::io::Read as _};

#[cfg(all(test, target_os = "linux"))]
mod tests;

pub(super) fn snapshot(
    share: &Arc<ActiveShare>,
    pending: &Installation,
    target: &Manifest,
) -> Result<Manifest> {
    let changes = changed_paths(&pending.before, target)?;
    let root = share.local_root()?;
    cleanup_staging(share, &root, pending.id, &changes)?;
    let result = super::read_causal_tree(share, &root, &pending.before)?;
    check_protected(&pending.before, target, &result.protected)?;
    Ok(result.manifest)
}

pub(super) fn check_protected(
    before: &Manifest,
    target: &Manifest,
    protected: &BTreeSet<String>,
) -> Result<()> {
    if !protected.is_empty() {
        for (path, _, _) in changed_paths(before, target)? {
            ensure!(
                !protected.contains(path)
                    && !path
                        .match_indices('/')
                        .any(|(i, _)| protected.contains(&path[..i])),
                "cannot install over skipped local path {path}"
            );
        }
    }
    Ok(())
}

pub(super) fn flush_before_rebase(
    share: &ActiveShare,
    before: &Manifest,
    target: &Manifest,
) -> Result<()> {
    let root = share.local_root()?;
    let paths = changed_paths(before, target)?;
    let parents: BTreeSet<_> = paths
        .iter()
        .map(|(path, _, _)| path.rsplit_once('/').map_or("", |(parent, _)| parent))
        .collect();
    flush_parents(&root, parents)
}

pub(super) fn install(
    share: &Arc<ActiveShare>,
    pending: &Installation,
    target: &Manifest,
    actual: &Manifest,
) -> Result<()> {
    let changes = changed_paths(&pending.before, target)?;
    if changes.is_empty() {
        return Ok(());
    }
    let root = share.local_root()?;
    let mut removals = Vec::new();
    let mut dirs = Vec::new();
    let mut files = Vec::new();
    let mut changed_parents = BTreeSet::from([""]);
    let actual = LocalPaths::new(actual)?;
    for (path, old, wanted) in changes {
        if let Some((parent, _)) = path.rsplit_once('/') {
            changed_parents.insert(parent);
        }
        let mut existing = actual.value(path);
        if values_match(existing.as_ref(), wanted.as_ref()) {
            continue;
        }
        ensure!(
            values_match(existing.as_ref(), old.as_ref())
                || type_change_gap(
                    pending,
                    path,
                    existing.as_ref(),
                    old.as_ref(),
                    wanted.as_ref()
                ),
            "local path {path} changed during causal installation; retry to capture it"
        );
        if existing.is_some()
            && (wanted.is_none() || kind(existing.as_ref()) != kind(wanted.as_ref()))
        {
            removals.push((path, existing.take()));
        }
        match wanted {
            Some(Value::Directory { permissions }) => dirs.push((path, permissions, existing)),
            Some(value) => files.push((path, value, existing)),
            None => {}
        }
    }
    removals.sort_unstable_by_key(|(path, _)| std::cmp::Reverse(manifest_path_depth(path)));
    for (path, existing) in removals {
        with_parent_access(share, &root, path, || {
            guard_current(share, &root, path, existing.as_ref())?;
            remove_stage(&safe_local_path(&root, path)?)
        })?;
    }
    for (path, permissions, existing) in &dirs {
        if existing.is_none() {
            let stage = Staging::new(share, &root, path, pending.id)?;
            let in_parent = cfg!(unix) && permissions.is_some_and(|mode| mode & 0o200 == 0);
            stage.replace(None, in_parent, |path| create_directory(path, *permissions))?;
            changed_parents.insert(path);
        }
    }
    install_files(share, &root, pending.id, files)?;
    flush_parents(&root, changed_parents)?;
    for (path, permissions, existing) in dirs.into_iter().rev() {
        if existing.is_none() {
            continue;
        }
        if let Some(permissions) = permissions {
            with_parent_access(share, &root, path, || {
                guard_current(share, &root, path, existing.as_ref())?;
                let path = safe_local_path(&root, path)?;
                change_directory_mode(&path, permissions)
            })?;
        }
    }
    Ok(())
}

fn install_files(
    share: &ActiveShare,
    root: &Path,
    id: ShareId,
    files: Vec<(&str, Value, Option<Value>)>,
) -> Result<()> {
    let batch_payloads = cfg!(target_os = "linux")
        && files
            .iter()
            .filter(|(_, value, _)| matches!(value, Value::File { .. }))
            .take(MIN_DURABILITY_BATCH_FILES)
            .count()
            == MIN_DURABILITY_BATCH_FILES;
    let mut batch = None;
    let mut budget = TransferBatch::default();
    let mut prepared = Vec::new();
    for (path, value, existing) in files {
        let stage = Staging::new(share, root, path, id)?;
        match value {
            Value::File {
                sha256,
                permissions,
                size,
            } => {
                let file = MaterializedFile {
                    share,
                    sha256,
                    size,
                    permissions,
                };
                if !batch_payloads {
                    stage.replace(existing.as_ref(), false, |path| file.create(path, None))?;
                    continue;
                }
                let batch = match &batch {
                    Some(batch) => batch,
                    None => batch.insert(PayloadBatch::open(
                        &share.paths.share_tmp_dir(share.share_id),
                    )?),
                };
                if !budget.try_add(size) {
                    publish_files(batch, &mut prepared)?;
                    budget = TransferBatch::default();
                    assert!(budget.try_add(size));
                }
                stage.prepare_private(|path| file.create(path, Some(batch)))?;
                prepared.push((stage, existing, file));
            }
            Value::Symlink { target } => {
                stage.replace(existing.as_ref(), false, |path| {
                    create_symlink(path, &target)
                })?;
            }
            Value::Directory { .. } => unreachable!(),
        }
    }
    if let Some(batch) = batch {
        publish_files(&batch, &mut prepared)?;
    }
    Ok(())
}

fn publish_files(
    batch: &PayloadBatch,
    prepared: &mut Vec<(Staging<'_>, Option<Value>, MaterializedFile<'_>)>,
) -> Result<()> {
    batch.flush()?;
    for (stage, existing, file) in prepared.drain(..) {
        stage.replace_prepared(existing.as_ref(), |path| file.create(path, None))?;
    }
    Ok(())
}

fn flush_parents(root: &Path, parents: BTreeSet<&str>) -> Result<()> {
    for path in parents.into_iter().rev() {
        if existing_directory(root, path)? {
            flush_directory(&root.join(path))?;
        }
    }
    Ok(())
}

type PathChange<'a> = (&'a str, Option<Value>, Option<Value>);

pub(super) fn changed_paths<'a>(
    before: &'a Manifest,
    target: &'a Manifest,
) -> Result<Vec<PathChange<'a>>> {
    let before = LocalPaths::new(before)?;
    let target = LocalPaths::new(target)?;
    Ok(target
        .paths()
        .chain(before.paths().filter(|path| target.find(path).is_none()))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter_map(|path| {
            let old = before.value(path);
            let wanted = target.value(path);
            (old != wanted).then_some((path, old, wanted))
        })
        .collect())
}

pub(super) fn type_change_gap(
    pending: &Installation,
    path: &str,
    actual: Option<&Value>,
    before: Option<&Value>,
    target: Option<&Value>,
) -> bool {
    actual.is_none()
        && before.is_some()
        && target.is_some()
        && kind(before) != kind(target)
        && pending.type_removals.contains(path)
}

pub(super) fn arm_type_removals(
    pending: &mut Installation,
    target: &Manifest,
    actual: &Manifest,
) -> Result<bool> {
    let count = pending.type_removals.len();
    let actual = LocalPaths::new(actual)?;
    for (path, _, wanted) in changed_paths(&pending.before, target)? {
        if let Some(wanted) = wanted.as_ref()
            && let Some(existing) = actual.value(path).as_ref()
            && std::mem::discriminant(wanted) != std::mem::discriminant(existing)
        {
            pending.type_removals.insert(path.to_owned());
        }
    }
    Ok(count != pending.type_removals.len())
}

pub(super) fn values_match(left: Option<&Value>, right: Option<&Value>) -> bool {
    let permission_matches =
        |actual, expected: Option<u16>| !cfg!(unix) || expected.is_none() || actual == expected;
    match (left, right) {
        (
            Some(Value::File {
                size: a,
                sha256: af,
                permissions: ap,
            }),
            Some(Value::File {
                size: b,
                sha256: bf,
                permissions: bp,
            }),
        ) => a == b && af == bf && permission_matches(*ap, *bp),
        (
            Some(Value::Directory {
                permissions: actual,
            }),
            Some(Value::Directory {
                permissions: expected,
            }),
        ) => permission_matches(*actual, *expected),
        _ => left == right,
    }
}

fn guard_current(
    share: &ActiveShare,
    root: &Path,
    path: &str,
    expected: Option<&Value>,
) -> Result<()> {
    guard_leaf_name(root, path)?;
    let target = safe_local_path(root, path)?;
    let metadata = match fs::symlink_metadata(&target) {
        Ok(metadata) => Some(metadata),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    let same = match (expected, metadata) {
        (None, None) => true,
        (
            Some(Value::File {
                sha256,
                size,
                permissions,
            }),
            Some(metadata),
        ) if metadata.is_file() => {
            let cached = cached_current_file(share, path, &metadata, sha256)?;
            disk_mode_matches(&metadata, *permissions)
                && verified_current_file(share, &target, &metadata, *size, sha256, cached)?
        }
        (Some(Value::Directory { permissions }), Some(metadata)) if metadata.is_dir() => {
            disk_mode_matches(&metadata, *permissions)
        }
        (Some(Value::Symlink { target: expected }), Some(metadata))
            if metadata.file_type().is_symlink() =>
        {
            fs::read_link(target)?.to_str() == Some(expected.as_str())
        }
        _ => false,
    };
    ensure!(same, "local path {path} changed during causal installation");
    Ok(())
}

#[cfg(unix)]
fn cached_current_file(
    share: &ActiveShare,
    path: &str,
    metadata: &fs::Metadata,
    hash: &str,
) -> Result<bool> {
    Ok(super::scan_hashes(share)?.matches_file(path, metadata, hash))
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
const fn cached_current_file(
    _share: &ActiveShare,
    _path: &str,
    _metadata: &fs::Metadata,
    _hash: &str,
) -> Result<bool> {
    Ok(false)
}

fn verified_current_file(
    share: &ActiveShare,
    path: &Path,
    expected: &fs::Metadata,
    size: u64,
    hash: &str,
    cached: bool,
) -> Result<bool> {
    #[cfg(not(unix))]
    let _ = share;
    let mut file = File::open(path)?;
    if !same_file_snapshot(expected, &file.metadata()?) || expected.len() != size {
        return Ok(false);
    }
    if !cached && !verify_current_bytes(share, &mut file, size, hash)? {
        return Ok(false);
    }
    let current = fs::symlink_metadata(path)?;
    Ok(same_file_snapshot(expected, &file.metadata()?)
        && same_file_snapshot(expected, &current)
        && same_named_file(path, &file)?)
}

fn verify_current_bytes(
    share: &ActiveShare,
    input: &mut File,
    size: u64,
    hash: &str,
) -> Result<bool> {
    #[cfg(unix)]
    if size > crate::network::HASH_BUFFER_BYTES as u64
        && let Some(equal) = share
            .causal_object_checks
            .matches_verified(share, hash, size, input)?
    {
        return Ok(equal);
    }
    #[cfg(not(unix))]
    let _ = share;
    Ok(copy_verified(input, &mut io::sink(), size, hash).is_ok())
}

fn same_file_snapshot(before: &fs::Metadata, after: &fs::Metadata) -> bool {
    if !after.is_file()
        || before.len() != after.len()
        || before.modified().ok() != after.modified().ok()
    {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        before.dev() == after.dev()
            && before.ino() == after.ino()
            && before.ctime() == after.ctime()
            && before.ctime_nsec() == after.ctime_nsec()
            && before.mode() == after.mode()
    }
    #[cfg(not(unix))]
    {
        before.created().ok() == after.created().ok() && before.permissions() == after.permissions()
    }
}

#[cfg(windows)]
fn same_named_file(path: &Path, opened: &File) -> Result<bool> {
    use std::{mem::MaybeUninit, os::windows::io::AsRawHandle as _};
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };

    #[allow(unsafe_code)]
    fn identity(file: &File) -> io::Result<(u32, u32, u32)> {
        let mut info = MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::uninit();
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let info = unsafe { info.assume_init() };
        Ok((
            info.dwVolumeSerialNumber,
            info.nFileIndexHigh,
            info.nFileIndexLow,
        ))
    }

    Ok(identity(opened)? == identity(&File::open(path)?)?)
}

#[cfg(not(windows))]
#[allow(clippy::unnecessary_wraps)]
const fn same_named_file(_path: &Path, _opened: &File) -> Result<bool> {
    Ok(true)
}

#[cfg(unix)]
fn disk_mode_matches(metadata: &fs::Metadata, expected: Option<u16>) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    expected.is_none_or(|mode| metadata.permissions().mode() & 0o7777 == u32::from(mode))
}

#[cfg(not(unix))]
const fn disk_mode_matches(_metadata: &fs::Metadata, _expected: Option<u16>) -> bool {
    true
}

fn kind(value: Option<&Value>) -> Option<std::mem::Discriminant<Value>> {
    value.map(std::mem::discriminant)
}

#[cfg(any(windows, target_os = "macos"))]
fn guard_leaf_name(root: &Path, path: &str) -> Result<()> {
    let target = safe_local_path(root, path)?;
    match fs::symlink_metadata(&target) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
        Ok(_) => {}
    }
    let name = target.file_name().expect("validated leaf name");
    let mut entries = fs::read_dir(target.parent().expect("validated leaf has parent"))?;
    while let Some(entry) = entries.next().transpose()? {
        let entry_name = entry.file_name();
        if entry_name == name {
            return Ok(());
        }
        #[cfg(target_os = "macos")]
        if entry_name
            .to_str()
            .zip(name.to_str())
            .is_some_and(|(found, expected)| {
                use crate::manifest::causal::local_spelling_key;
                local_spelling_key(found) == local_spelling_key(expected)
            })
        {
            return Ok(());
        }
    }
    anyhow::bail!("local filesystem aliases the causal path {path}");
}

#[cfg(not(any(windows, target_os = "macos")))]
#[allow(clippy::unnecessary_wraps)]
const fn guard_leaf_name(_root: &Path, _path: &str) -> Result<()> {
    Ok(())
}

fn staging_name(path: &str, id: ShareId) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(id.as_bytes());
    hasher.update(path.as_bytes());
    format!(".syncbox-install-{}.tmp", hasher.finalize().to_hex())
}

fn existing_directory(root: &Path, relative: &str) -> Result<bool> {
    let mut current = root.to_path_buf();
    for part in relative.split('/').filter(|part| !part.is_empty()) {
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => return Ok(false),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error.into()),
        }
    }
    Ok(true)
}

fn cleanup_staging(
    share: &ActiveShare,
    root: &Path,
    id: ShareId,
    changes: &[PathChange<'_>],
) -> Result<()> {
    let names: BTreeSet<_> = changes
        .iter()
        .filter(|(_, _, value)| value.is_some())
        .map(|(path, _, _)| staging_name(path, id))
        .collect();
    if names.is_empty() {
        return Ok(());
    }
    let private_root = share.paths.share_tmp_dir(share.share_id);
    for name in &names {
        remove_stage(&private_root.join(name))?;
    }
    let mut entries = walkdir::WalkDir::new(root).min_depth(1).into_iter();
    while let Some(entry) = entries.next() {
        let entry = entry?;
        if entry
            .file_name()
            .to_str()
            .is_some_and(|name| names.contains(name))
        {
            if entry.file_type().is_dir() {
                entries.skip_current_dir();
            }
            let relative = crate::manifest::relative_manifest_path(root, entry.path())?;
            let parent = entry.path().parent().expect("staged child has a parent");
            with_parent_access(share, root, &relative, || {
                remove_stage(entry.path())?;
                flush_directory(parent)
            })?;
        }
    }
    Ok(())
}

fn remove_stage(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => fs::remove_dir(path)?,
        Ok(metadata) if metadata.is_file() || metadata.file_type().is_symlink() => {
            fs::remove_file(path)?;
        }
        Ok(_) => anyhow::bail!("unexpected filesystem type at {}", path.display()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

struct Staging<'a> {
    share: &'a ActiveShare,
    root: &'a Path,
    path: &'a str,
    target: PathBuf,
    private: PathBuf,
}

impl<'a> Staging<'a> {
    fn new(share: &'a ActiveShare, root: &'a Path, path: &'a str, id: ShareId) -> Result<Self> {
        Ok(Self {
            share,
            root,
            path,
            target: safe_local_path(root, path)?,
            private: share
                .paths
                .share_tmp_dir(share.share_id)
                .join(staging_name(path, id)),
        })
    }

    fn replace(
        &self,
        expected: Option<&Value>,
        in_parent: bool,
        prepare: impl Fn(&Path) -> Result<()>,
    ) -> Result<()> {
        if in_parent {
            return self.replace_from_parent(expected, prepare);
        }
        self.prepare_private(&prepare)?;
        self.replace_prepared(expected, prepare)
    }

    fn prepare_private(&self, prepare: impl FnOnce(&Path) -> Result<()>) -> Result<()> {
        let result = prepare(&self.private);
        if result.is_err() {
            remove_stage(&self.private)?;
        }
        result
    }

    fn replace_prepared(
        &self,
        expected: Option<&Value>,
        fallback: impl FnOnce(&Path) -> Result<()>,
    ) -> Result<()> {
        let result = with_parent_access(self.share, self.root, self.path, || {
            guard_current(self.share, self.root, self.path, expected)?;
            replace_materialized(&self.private, &self.target)
        });
        if let Err(ref error) = result
            && error
                .downcast_ref::<io::Error>()
                .is_some_and(|error| error.kind() == io::ErrorKind::CrossesDevices)
        {
            remove_stage(&self.private)?;
            return self.replace_from_parent(expected, fallback);
        }
        if result.is_err() {
            remove_stage(&self.private)?;
        }
        result
    }

    fn replace_from_parent(
        &self,
        expected: Option<&Value>,
        prepare: impl FnOnce(&Path) -> Result<()>,
    ) -> Result<()> {
        let name = self.private.file_name().expect("private staging filename");
        let fallback = self.target.with_file_name(name);
        with_parent_access(self.share, self.root, self.path, || {
            let result = (|| {
                prepare(&fallback)?;
                guard_current(self.share, self.root, self.path, expected)?;
                replace_materialized(&fallback, &self.target)
            })();
            if result.is_err() {
                remove_stage(&fallback)?;
            }
            result
        })
    }
}

fn create_directory(path: &Path, mode: Option<u16>) -> Result<()> {
    fs::create_dir(path)?;
    if let Some(mode) = mode {
        change_directory_mode(path, mode)?;
    }
    Ok(())
}

fn change_directory_mode(path: &Path, permissions: u16) -> Result<()> {
    #[cfg(unix)]
    let directory = File::open(path)?;
    set_permissions(path, permissions, true)?;
    #[cfg(unix)]
    directory.sync_all()?;
    Ok(())
}

#[cfg(unix)]
fn create_symlink(staging: &Path, target: &str) -> Result<()> {
    std::os::unix::fs::symlink(target, staging)?;
    Ok(())
}

#[cfg(not(unix))]
fn create_symlink(_staging: &Path, _target: &str) -> Result<()> {
    anyhow::bail!("symbolic links are not supported on this platform")
}

struct MaterializedFile<'a> {
    share: &'a ActiveShare,
    sha256: String,
    size: u64,
    permissions: Option<u16>,
}

impl MaterializedFile<'_> {
    fn create(&self, path: &Path, batch: Option<&PayloadBatch>) -> Result<()> {
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut output = options.open(path)?;
        let started = std::time::Instant::now();
        self.fill(&mut output)?;
        let copy = started.elapsed();
        #[cfg(unix)]
        if let Some(mode) = self.permissions {
            use std::os::unix::fs::PermissionsExt as _;
            output.set_permissions(fs::Permissions::from_mode(u32::from(mode)))?;
        }
        #[cfg(not(unix))]
        let _ = self.permissions;
        if let Some(batch) = batch {
            batch.stage(&output)?;
        } else {
            output.sync_all()?;
        }
        if self.size >= 4 * 1024 * 1024 {
            tracing::debug!(bytes = self.size, ?copy, elapsed = ?started.elapsed(), "object materialized to staging");
        }
        Ok(())
    }

    fn fill(&self, output: &mut File) -> Result<()> {
        let root = self.share.paths.object_root(self.share.share_id);
        let source = LocalRoot::open(&root)?.open_file(&self.sha256)?;
        #[cfg(unix)]
        if let Some(stamp) =
            self.share
                .causal_object_checks
                .verified_stamp(&self.sha256, self.size, &source)?
        {
            if !try_reflink(&source, output) {
                ensure!(
                    io::copy(&mut (&source).take(self.size), output)? == self.size,
                    "content object was truncated during materialization"
                );
            }
            ensure!(
                FileStamp::new(&source.metadata()?) == Some(stamp)
                    && output.metadata()?.len() == self.size,
                "content object changed during materialization"
            );
            return Ok(());
        }
        copy_verified(source, output, self.size, &self.sha256)
    }
}
