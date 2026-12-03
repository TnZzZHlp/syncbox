use std::path::Path;

use anyhow::Result;

use crate::network::state::ActiveShare;

#[cfg(unix)]
use std::{
    fs::{self, File, Metadata},
    io::ErrorKind,
    os::unix::fs::{MetadataExt as _, PermissionsExt as _},
};

#[cfg(unix)]
use crate::{network::local::directory_mode_allows_non_owner_writes, storage::ParentMode};

#[cfg(unix)]
pub(super) fn restore_parent_modes(share: &ActiveShare, root: &Path) -> Result<()> {
    let Some(modes) = share.paths.load_parent_modes(share.share_id)? else {
        return Ok(());
    };
    for mode in modes.iter().rev() {
        if let Some(dir) = inspected(root, mode, mode.mode | 0o300)? {
            dir.set_permissions(fs::Permissions::from_mode(mode.mode))?;
            dir.sync_all()?;
        } else if let Some(dir) = inspected(root, mode, mode.mode)? {
            dir.sync_all()?;
        }
    }
    share.paths.clear_parent_modes(share.share_id)
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
pub(super) const fn restore_parent_modes(_share: &ActiveShare, _root: &Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
pub(super) fn with_parent_access<T>(
    share: &ActiveShare,
    root: &Path,
    path: &str,
    operation: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let mut modes = Vec::new();
    let mut relative = String::new();
    let parent = path.rsplit_once('/').map_or("", |(parent, _)| parent);
    let mut target = root.to_path_buf();
    for component in std::iter::once("").chain(parent.split('/').filter(|part| !part.is_empty())) {
        if !component.is_empty() {
            target.push(component);
            if !relative.is_empty() {
                relative.push('/');
            }
            relative.push_str(component);
        }
        let metadata = fs::symlink_metadata(&target)?;
        anyhow::ensure!(metadata.is_dir(), "shared parent is not a directory");
        let mode = metadata.mode() & 0o7777;
        if mode & 0o300 != 0o300 {
            modes.push(ParentMode {
                path: relative.clone(),
                device: metadata.dev(),
                inode: metadata.ino(),
                mode,
            });
        }
    }
    if modes.is_empty() {
        return operation();
    }
    share.paths.save_parent_modes(share.share_id, &modes)?;
    let mut opened = Vec::new();
    let result = (|| {
        for mode in &modes {
            let dir = inspected(root, mode, mode.mode)?.ok_or_else(|| {
                anyhow::anyhow!("shared parent changed during causal installation")
            })?;
            match dir.set_permissions(fs::Permissions::from_mode(mode.mode | 0o300)) {
                Ok(()) => opened.push((dir, mode.mode)),
                Err(error) if !directory_mode_allows_non_owner_writes(mode.mode) => {
                    return Err(error.into());
                }
                Err(_) => {}
            }
        }
        operation()
    })();
    for (dir, original) in opened.into_iter().rev() {
        if dir.metadata()?.mode() & 0o7777 == original | 0o300 {
            dir.set_permissions(fs::Permissions::from_mode(original))?;
            dir.sync_all()?;
        }
    }
    restore_parent_modes(share, root)?;
    result
}

#[cfg(not(unix))]
pub(super) fn with_parent_access<T>(
    _share: &ActiveShare,
    _root: &Path,
    _path: &str,
    operation: impl FnOnce() -> Result<T>,
) -> Result<T> {
    operation()
}

#[cfg(unix)]
fn inspected(root: &Path, mode: &ParentMode, expected: u32) -> Result<Option<File>> {
    let mut path = root.to_path_buf();
    for component in mode.path.split('/').filter(|part| !part.is_empty()) {
        path.push(component);
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => return Ok(None),
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        }
    }
    let check = |metadata: &Metadata| {
        metadata.is_dir()
            && metadata.ino() == mode.inode
            && metadata.dev() == mode.device
            && metadata.mode() & 0o7777 == expected
    };
    match fs::symlink_metadata(&path) {
        Ok(metadata) if check(&metadata) => {}
        Ok(_) => return Ok(None),
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    let file = File::open(&path)?;
    Ok(check(&file.metadata()?).then_some(file))
}
