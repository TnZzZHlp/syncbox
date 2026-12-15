use super::{LocalRoot, Manifest, Scanner, descendants, dirty::remove_subtree, ignore};
use anyhow::Result;
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    path::Path,
};

pub struct ScanOutput {
    pub manifest: Manifest,
    pub skipped: BTreeMap<String, String>,
    pub protected: BTreeSet<String>,
}

#[derive(Debug, thiserror::Error)]
#[error("local file changed while it was being scanned")]
pub struct UnstableFile;

pub(super) fn transient_io(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound
        || (cfg!(windows) && matches!(error.raw_os_error(), Some(32 | 33)))
}

pub fn transient(error: &anyhow::Error) -> bool {
    error.is::<UnstableFile>()
        || error
            .chain()
            .any(|cause| cause.downcast_ref::<io::Error>().is_some_and(transient_io))
}

pub fn restore(actual: &mut Manifest, baseline: &Manifest, path: &str) {
    fn replace<T: Clone>(
        actual: &mut BTreeMap<String, T>,
        baseline: &BTreeMap<String, T>,
        path: &str,
    ) {
        remove_subtree(actual, path);
        if let Some(entry) = baseline.get(path) {
            actual.insert(path.to_owned(), entry.clone());
        }
        for name in descendants(baseline, path) {
            actual.insert(name.clone(), baseline[&name].clone());
        }
    }
    replace(&mut actual.entries, &baseline.entries, path);
    replace(&mut actual.directories, &baseline.directories, path);
    replace(&mut actual.symlinks, &baseline.symlinks, path);
}

impl<H> Scanner<'_, H> {
    pub(super) fn load_rules(&mut self, root: &Path, source: &LocalRoot) -> Result<()> {
        match ignore::Rules::load(root, source) {
            Ok(rules) => self.hashes.rules = rules,
            Err(error) => self.skip(ignore::NAME, error)?,
        }
        Ok(())
    }

    pub(super) fn ignore(&mut self, path: &str, directory: bool) -> bool {
        if self.skipped.contains_key(path) || self.hashes.rules.ignored(path, directory) {
            self.protect(path);
            return true;
        }
        false
    }

    fn protect(&mut self, path: &str) {
        restore(&mut self.manifest, self.baseline, path);
        self.protected.insert(path.to_owned());
    }

    pub(super) fn skip(&mut self, path: &str, error: anyhow::Error) -> Result<()> {
        if !transient(&error) {
            return Err(error);
        }
        tracing::warn!(path, error = %format_args!("{error:#}"), "deferring local path");
        self.skipped.insert(path.to_owned(), format!("{error:#}"));
        self.protect(path);
        Ok(())
    }
}
