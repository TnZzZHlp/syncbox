use std::{
    fs::File,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};

use super::{causal::validate_path, validate_manifest_path};

pub struct LocalRoot {
    path: PathBuf,
    #[cfg(unix)]
    dir: File,
    #[cfg(windows)]
    dirs: Vec<File>,
}

impl LocalRoot {
    pub(crate) fn open(path: &Path) -> Result<Self> {
        let path = std::path::absolute(path)?;
        #[cfg(unix)]
        let dir = unix::open_root(&path).with_context(|| {
            format!("unable to safely open shared directory {}", path.display())
        })?;
        #[cfg(windows)]
        let dirs = windows::open_root(&path)?;
        Ok(Self {
            path,
            #[cfg(unix)]
            dir,
            #[cfg(windows)]
            dirs,
        })
    }

    pub(crate) fn open_file(&self, relative: &str) -> Result<File> {
        validate_path(relative)?;
        validate_manifest_path(relative)?;
        #[cfg(unix)]
        let file = unix::open_file(&self.dir, relative);
        #[cfg(windows)]
        let file = windows::open_file(&self.path, relative, false);
        let file = file.with_context(|| {
            format!(
                "unable to safely open local file {}",
                self.path.join(relative).display()
            )
        })?;
        ensure!(
            file.metadata()?.is_file(),
            "local path is not a regular file: {relative}"
        );
        Ok(file)
    }

    #[cfg(unix)]
    pub(super) const fn scan_directory_handle(&self) -> &File {
        &self.dir
    }

    #[cfg(windows)]
    pub(super) fn open_scan_directory(path: &Path) -> Result<File> {
        windows::open(path, true, false)
    }

    #[cfg(windows)]
    pub(super) fn directory_handle(&self) -> Option<&File> {
        self.dirs.last()
    }

    #[cfg(windows)]
    pub(super) fn open_stable_file(&self, relative: &str) -> Result<File> {
        validate_path(relative)?;
        validate_manifest_path(relative)?;
        windows::open_file(&self.path, relative, true)
    }
}

#[cfg(unix)]
mod unix {
    use std::{
        fs::File,
        path::{Component, Path},
    };

    use anyhow::{Result, bail};
    use rustix::fs::{Mode, OFlags, open, openat};

    const DIR: OFlags = OFlags::RDONLY
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);
    const FILE: OFlags = OFlags::RDONLY
        .union(OFlags::NONBLOCK)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);

    pub(super) fn open_root(path: &Path) -> Result<File> {
        let mut dir = open("/", DIR, Mode::empty())?;
        for component in path.components() {
            match component {
                Component::RootDir => {}
                Component::Normal(name) => dir = openat(&dir, name, DIR, Mode::empty())?,
                _ => bail!("invalid shared directory component"),
            }
        }
        Ok(dir.into())
    }

    pub(super) fn open_file(root: &File, relative: &str) -> Result<File> {
        let mut parent = None;
        let mut parts = relative.split('/').peekable();
        while let Some(name) = parts.next() {
            let dir = parent.as_ref().unwrap_or(root);
            if parts.peek().is_none() {
                return Ok(openat(dir, name, FILE, Mode::empty())
                    .map_err(std::io::Error::from)?
                    .into());
            }
            parent = Some(
                openat(dir, name, DIR, Mode::empty())
                    .map_err(std::io::Error::from)?
                    .into(),
            );
        }
        bail!("missing local file name")
    }
}

#[cfg(windows)]
mod windows {
    use std::{
        fs::{File, OpenOptions},
        os::windows::fs::{MetadataExt as _, OpenOptionsExt as _},
        path::Path,
    };

    use anyhow::{Context, Result, ensure};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    pub(super) fn open(path: &Path, directory: bool, deny_write: bool) -> Result<File> {
        let flags = FILE_FLAG_OPEN_REPARSE_POINT
            | if directory {
                FILE_FLAG_BACKUP_SEMANTICS
            } else {
                0
            };
        let share_mode = if deny_write {
            FILE_SHARE_READ
        } else {
            FILE_SHARE_READ | FILE_SHARE_WRITE
        };
        let file = OpenOptions::new()
            .read(true)
            .share_mode(share_mode | FILE_SHARE_DELETE)
            .custom_flags(flags)
            .open(path)
            .with_context(|| format!("unable to open {}", path.display()))?;
        let metadata = file.metadata()?;
        ensure!(
            metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
                && metadata.is_dir() == directory,
            "unexpected shared path type: {}",
            path.display()
        );
        Ok(file)
    }

    pub(super) fn open_root(path: &Path) -> Result<Vec<File>> {
        let mut parents: Vec<_> = path
            .ancestors()
            .filter(|parent| parent.has_root())
            .collect();
        parents.reverse();
        parents
            .into_iter()
            .map(|parent| open(parent, true, false))
            .collect()
    }

    pub(super) fn open_file(root: &Path, relative: &str, deny_write: bool) -> Result<File> {
        let mut path = root.to_path_buf();
        let mut parents = Vec::new();
        let mut parts = relative.split('/').peekable();
        while let Some(part) = parts.next() {
            super::validate_manifest_path(part)?;
            path.push(part);
            if parts.peek().is_some() {
                parents.push(open(&path, true, false)?);
            }
        }
        let file = open(&path, false, deny_write);
        drop(parents);
        file
    }
}
