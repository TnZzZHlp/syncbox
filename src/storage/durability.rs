use std::{fs::File, path::Path};

#[cfg(target_os = "linux")]
use anyhow::Context as _;
use anyhow::Result;

pub struct PayloadBatch {
    #[cfg(target_os = "linux")]
    directory: File,
}

impl PayloadBatch {
    #[cfg(target_os = "linux")]
    pub(crate) fn open(directory: &Path) -> Result<Self> {
        let file = File::open(directory)
            .with_context(|| format!("unable to open payload directory {}", directory.display()))?;
        Ok(Self { directory: file })
    }

    #[cfg(not(target_os = "linux"))]
    #[allow(clippy::unnecessary_wraps)]
    pub(crate) const fn open(_directory: &Path) -> Result<Self> {
        Ok(Self {})
    }

    #[allow(clippy::unused_self)]
    pub(crate) fn stage(&self, file: &File) -> Result<()> {
        if !cfg!(target_os = "linux") {
            file.sync_all()?;
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn flush(&self) -> Result<()> {
        rustix::fs::syncfs(&self.directory).context("unable to flush staged file contents")
    }

    #[cfg(not(target_os = "linux"))]
    #[allow(clippy::unnecessary_wraps, clippy::unused_self)]
    pub(crate) const fn flush(&self) -> Result<()> {
        Ok(())
    }
}
