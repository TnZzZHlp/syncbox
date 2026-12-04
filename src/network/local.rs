use std::{
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};

use crate::manifest::path_for_manifest;

pub fn directory_root(directory: &str) -> Result<PathBuf> {
    let root = PathBuf::from(directory);
    let metadata = fs::metadata(&root)
        .with_context(|| format!("unable to inspect local directory {}", root.display()))?;
    if !metadata.is_dir() {
        bail!(
            "registered local path {} is not a directory",
            root.display()
        );
    }
    fs::canonicalize(&root)
        .with_context(|| format!("unable to normalize local directory {}", root.display()))
}

pub fn safe_local_path(root: &Path, manifest_path: &str) -> Result<PathBuf> {
    let target = path_for_manifest(root, manifest_path)?;
    let mut parent = root.to_path_buf();
    let components = manifest_path.split('/').collect::<Vec<_>>();
    for component in &components[..components.len().saturating_sub(1)] {
        parent.push(component);
        match fs::symlink_metadata(&parent) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                bail!("shared path contains a symbolic link: {}", parent.display())
            }
            Ok(metadata) if !metadata.is_dir() => {
                bail!(
                    "shared path parent is not a directory: {}",
                    parent.display()
                )
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("unable to inspect {}", parent.display()));
            }
        }
    }
    Ok(target)
}

pub fn manifest_path_depth(path: &str) -> usize {
    path.bytes().filter(|byte| *byte == b'/').count() + 1
}

#[cfg(unix)]
pub fn directory_mode_allows_non_owner_writes(permissions: u32) -> bool {
    [0o030, 0o003]
        .into_iter()
        .any(|required| permissions & required == required)
}

#[cfg(unix)]
pub fn set_permissions(target: &Path, permissions: u16, directory: bool) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let metadata = fs::symlink_metadata(target)
        .with_context(|| format!("unable to inspect shared path {}", target.display()))?;
    if metadata.file_type().is_symlink() {
        bail!(
            "refusing to change permissions on symbolic link {}",
            target.display()
        );
    }
    if directory != metadata.is_dir() || (!directory && !metadata.is_file()) {
        bail!("shared path has an unexpected type: {}", target.display());
    }
    if metadata.permissions().mode() & 0o7777 == u32::from(permissions) {
        return Ok(());
    }
    fs::set_permissions(target, fs::Permissions::from_mode(u32::from(permissions)))
        .with_context(|| format!("unable to set permissions on {}", target.display()))
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
pub const fn set_permissions(_target: &Path, _permissions: u16, _directory: bool) -> Result<()> {
    Ok(())
}
