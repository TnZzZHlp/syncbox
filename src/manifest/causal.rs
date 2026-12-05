use std::{borrow::Cow, collections::BTreeMap, io};

use anyhow::{Result, ensure};
use iroh::EndpointId;
use serde::{Deserialize, Serialize};

use crate::types::{HlcTimestamp, ShareId};

use super::{
    DirectoryEntry, MAX_MANIFEST_ENTRIES, Manifest, ManifestEntry, SymlinkEntry,
    model::{validate_file_hash, validate_permissions, validate_symlink_target},
};

pub const MAX_WRITERS: usize = 4096;
pub const MAX_STATE_BYTES: usize = 64 * 1024 * 1024;

#[cfg(target_os = "macos")]
mod macos;

#[cfg(target_os = "macos")]
pub(crate) fn local_spelling_key(path: &str) -> Cow<'_, str> {
    macos::compose(path)
}

pub struct LocalPaths<'a> {
    manifest: &'a Manifest,
    #[cfg(target_os = "macos")]
    spellings: BTreeMap<Cow<'a, str>, &'a str>,
}

impl<'a> LocalPaths<'a> {
    #[cfg_attr(
        not(target_os = "macos"),
        allow(clippy::missing_const_for_fn, clippy::unnecessary_wraps)
    )]
    pub(crate) fn new(manifest: &'a Manifest) -> Result<Self> {
        #[cfg(target_os = "macos")]
        let spellings = {
            let mut spellings = BTreeMap::new();
            for path in manifest.paths() {
                ensure!(
                    spellings
                        .insert(local_spelling_key(path), path.as_str())
                        .is_none(),
                    "the local filesystem exposes separate files with canonically equivalent names"
                );
            }
            spellings
        };
        Ok(Self {
            manifest,
            #[cfg(target_os = "macos")]
            spellings,
        })
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn find(&self, path: &str) -> Option<&'a str> {
        self.spellings
            .get(local_spelling_key(path).as_ref())
            .copied()
    }

    #[cfg(not(target_os = "macos"))]
    pub(crate) fn find(&self, path: &str) -> Option<&'a str> {
        self.manifest
            .entries
            .get_key_value(path)
            .map(|(name, _)| name.as_str())
            .or_else(|| {
                self.manifest
                    .directories
                    .get_key_value(path)
                    .map(|(name, _)| name.as_str())
            })
            .or_else(|| {
                self.manifest
                    .symlinks
                    .get_key_value(path)
                    .map(|(name, _)| name.as_str())
            })
    }

    pub(crate) fn value(&self, path: &str) -> Option<Value> {
        Value::at(self.manifest, self.find(path)?)
    }

    pub(crate) fn paths(&self) -> impl Iterator<Item = &'a str> {
        self.manifest.paths().map(String::as_str)
    }

    pub(crate) fn wire_path<'b>(&'b self, path: &'b str) -> Cow<'b, str> {
        self.wire_path_using(path, None)
    }

    pub(crate) fn reconciled_wire_path<'b>(
        &'b self,
        path: &'b str,
        target: &'b Self,
        value: &Value,
    ) -> Cow<'b, str> {
        if matches!(value, Value::Directory { .. })
            && let Some(found) = target.find_directory(path)
        {
            return Cow::Borrowed(found);
        }
        self.wire_path_using(path, Some(target))
    }

    fn wire_path_using<'b>(&'b self, path: &'b str, fallback: Option<&'b Self>) -> Cow<'b, str> {
        if let Some(found) = self
            .find(path)
            .or_else(|| fallback.and_then(|paths| paths.find(path)))
        {
            return Cow::Borrowed(found);
        }
        #[cfg(target_os = "macos")]
        {
            let mut ancestor = path;
            while let Some((parent, _)) = ancestor.rsplit_once('/') {
                if let Some(found) = fallback
                    .and_then(|paths| paths.find_directory(parent))
                    .or_else(|| self.find_directory(parent))
                {
                    return Cow::Owned(format!("{found}{}", &path[parent.len()..]));
                }
                ancestor = parent;
            }
        }
        Cow::Borrowed(path)
    }

    fn find_directory(&self, path: &str) -> Option<&'a str> {
        self.find(path)
            .filter(|spelling| self.manifest.directories.contains_key(*spelling))
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn with_wire_spellings(mut actual: Manifest, known: &[&Manifest]) -> Result<Manifest> {
    fn replace_keys<T>(
        entries: BTreeMap<String, T>,
        known: &[LocalPaths<'_>],
    ) -> BTreeMap<String, T> {
        entries
            .into_iter()
            .map(|(name, entry)| {
                let spelling = known.iter().find_map(|paths| paths.find(&name));
                (spelling.map_or(name, str::to_owned), entry)
            })
            .collect()
    }

    LocalPaths::new(&actual)?;
    let known = known
        .iter()
        .map(|manifest| LocalPaths::new(manifest))
        .collect::<Result<Vec<_>>>()?;
    actual.entries = replace_keys(actual.entries, &known);
    actual.directories = replace_keys(actual.directories, &known);
    actual.symlinks = replace_keys(actual.symlinks, &known);
    actual.validate(actual.share_id)?;
    Ok(actual)
}

#[cfg(not(target_os = "macos"))]
#[allow(clippy::unnecessary_wraps)]
pub const fn with_wire_spellings(actual: Manifest, _known: &[&Manifest]) -> Result<Manifest> {
    Ok(actual)
}

pub fn validate_path(path: &str) -> Result<()> {
    ensure!(
        path.len() <= 4096
            && !path.contains(['\\', '\0'])
            && path
                .split('/')
                .all(|component| !matches!(component, "" | "." | "..")),
        "causal paths must use canonical relative components"
    );
    Ok(())
}

#[cfg(windows)]
fn windows_path_is_usable(path: &str) -> bool {
    path.split('/').all(|part| {
        if part.ends_with([' ', '.']) || part.chars().any(|ch| ch < ' ' || "<>:\"|?*".contains(ch))
        {
            return false;
        }
        let first = part
            .split('.')
            .next()
            .unwrap_or_default()
            .trim_end()
            .to_uppercase();
        !matches!(
            first.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        ) && !["COM", "LPT"].iter().any(|&prefix| {
            first.strip_prefix(prefix).is_some_and(|digit| {
                matches!(
                    digit,
                    "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                )
            })
        })
    })
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dot {
    pub counter: u64,
    pub writer: ShareId,
}

#[derive(Clone, Copy)]
pub enum Resolution {
    Visible,
    Keep(Dot),
    Delete,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Value {
    File {
        size: u64,
        sha256: String,
        permissions: Option<u16>,
    },
    Directory {
        permissions: Option<u16>,
    },
    Symlink {
        target: String,
    },
}

impl Value {
    pub(crate) fn at(manifest: &Manifest, path: &str) -> Option<Self> {
        if let Some(file) = manifest.entries.get(path) {
            return Some(Self::File {
                size: file.size,
                sha256: file.sha256.clone(),
                permissions: file.permissions,
            });
        }
        if let Some(directory) = manifest.directories.get(path) {
            return Some(Self::Directory {
                permissions: directory.permissions,
            });
        }
        manifest.symlinks.get(path).map(|link| Self::Symlink {
            target: link.target.clone(),
        })
    }

    fn validate(&self) -> Result<()> {
        match self {
            Self::File {
                sha256,
                permissions,
                ..
            } => {
                validate_file_hash(sha256)?;
                validate_permissions(*permissions)
            }
            Self::Directory { permissions } => validate_permissions(*permissions),
            Self::Symlink { target } => validate_symlink_target(target),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Version {
    dot: Dot,
    rank: u64,
    value: Value,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub(crate) share_id: ShareId,
    pub(crate) rank: u64,
    pub(crate) seen: BTreeMap<ShareId, u64>,
    pub(crate) entries: BTreeMap<String, Vec<Version>>,
}

pub struct Projection {
    pub manifest: Manifest,
    pub visible: BTreeMap<String, Dot>,
}

struct SizeLimit(usize);

impl io::Write for SizeLimit {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .checked_sub(bytes.len())
            .ok_or_else(|| io::Error::other("causal state exceeds its byte limit"))?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl State {
    pub(crate) const fn empty(share_id: ShareId) -> Self {
        Self {
            share_id,
            rank: 0,
            seen: BTreeMap::new(),
            entries: BTreeMap::new(),
        }
    }

    pub(crate) fn validate(&self, share_id: ShareId) -> Result<()> {
        ensure!(
            self.share_id == share_id,
            "causal state belongs to another share"
        );
        ensure!(
            self.seen.len() <= MAX_WRITERS
                && self
                    .seen
                    .values()
                    .all(|counter| *counter > 0 && *counter <= self.rank),
            "invalid causal writer summary"
        );
        ensure!(
            self.version_count() <= MAX_MANIFEST_ENTRIES,
            "causal state has too many live versions"
        );
        for (path, versions) in &self.entries {
            validate_path(path)?;
            ensure!(
                !versions.is_empty() && versions.windows(2).all(|pair| pair[0].dot < pair[1].dot),
                "invalid causal path versions"
            );
            for version in versions {
                ensure!(
                    version.dot.counter > 0
                        && self.contains(version.dot)
                        && version.rank >= version.dot.counter
                        && version.rank <= self.rank,
                    "live version is outside its causal summary"
                );
                version.value.validate()?;
            }
        }
        self.by_dot()?;
        self.files()?;
        self.encoded_size()?;
        Ok(())
    }

    pub(crate) fn version_count(&self) -> usize {
        self.entries.values().map(Vec::len).sum()
    }

    pub(crate) fn encoded_size(&self) -> Result<u64> {
        let mut size = SizeLimit(MAX_STATE_BYTES);
        serde_json::to_writer(&mut size, self)?;
        Ok((MAX_STATE_BYTES - size.0) as u64)
    }

    pub(crate) fn unsupported_items(&self) -> usize {
        if cfg!(windows) {
            self.entries
                .values()
                .flatten()
                .filter(|version| matches!(version.value, Value::Symlink { .. }))
                .count()
        } else {
            0
        }
    }

    pub(crate) fn digest(&self) -> Result<[u8; 32]> {
        let mut hash = blake3::Hasher::new();
        hash.update(b"syncbox-causal-state-v1\0");
        serde_json::to_writer(&mut hash, self)?;
        Ok(*hash.finalize().as_bytes())
    }

    fn contains(&self, dot: Dot) -> bool {
        self.counter(dot.writer) >= dot.counter
    }

    pub(crate) fn counter(&self, writer: ShareId) -> u64 {
        self.seen.get(&writer).copied().unwrap_or(0)
    }

    fn by_dot(&self) -> Result<BTreeMap<Dot, (&str, &Version)>> {
        let mut result = BTreeMap::new();
        for (path, versions) in &self.entries {
            for version in versions {
                ensure!(
                    result
                        .insert(version.dot, (path.as_str(), version))
                        .is_none(),
                    "duplicate causal version identity"
                );
            }
        }
        Ok(result)
    }

    pub(crate) fn merge(&self, remote: &Self) -> Result<Self> {
        ensure!(
            self.share_id == remote.share_id,
            "cannot merge different shares"
        );
        let left = self.by_dot()?;
        let right = remote.by_dot()?;
        let mut merged = Self::empty(self.share_id);
        merged.rank = self.rank.max(remote.rank);
        merged.seen = self.seen.clone();
        for (&writer, &counter) in &remote.seen {
            let old = merged.seen.entry(writer).or_default();
            *old = (*old).max(counter);
        }
        for (dot, (path, version)) in &left {
            if let Some(other) = right.get(dot) {
                ensure!(
                    (*path, *version) == *other,
                    "conflicting values for the same causal version"
                );
                merged.insert(path, (*version).clone());
            } else if !remote.contains(*dot) {
                merged.insert(path, (*version).clone());
            }
        }
        for (dot, (path, version)) in right {
            if !left.contains_key(&dot) && !self.contains(dot) {
                merged.insert(path, version.clone());
            }
        }
        for versions in merged.entries.values_mut() {
            versions.sort_unstable_by_key(|version| version.dot);
        }
        merged.validate(self.share_id)?;
        Ok(merged)
    }

    pub(crate) fn change(
        &mut self,
        writer: ShareId,
        path: &str,
        old: Option<Dot>,
        value: Option<Value>,
    ) -> Result<()> {
        self.change_with_observation(writer, path, old, value, None)
    }

    pub(crate) fn delete_observed(
        &mut self,
        writer: ShareId,
        path: &str,
        observed: &Self,
        reconciled_through: u64,
    ) -> Result<()> {
        self.change_with_observation(
            writer,
            path,
            None,
            None,
            Some((observed, reconciled_through)),
        )
    }

    pub(crate) fn reconciled_version_at(
        &self,
        path: &str,
        writer: ShareId,
        original: u64,
        reconciled_through: u64,
    ) -> Option<Dot> {
        self.entries.get(path)?.iter().rev().find_map(|version| {
            let dot = version.dot;
            (dot.writer == writer && dot.counter > original && dot.counter <= reconciled_through)
                .then_some(dot)
        })
    }

    fn change_with_observation(
        &mut self,
        writer: ShareId,
        path: &str,
        old: Option<Dot>,
        value: Option<Value>,
        observed: Option<(&Self, u64)>,
    ) -> Result<()> {
        let counter = self
            .counter(writer)
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("causal writer counter exhausted"))?;
        self.rank = self
            .rank
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("causal ranking clock exhausted"))?;
        self.seen.insert(writer, counter);
        if let Some(versions) = self.entries.get_mut(path) {
            versions.retain(|version| {
                if value.is_none() {
                    observed.is_some_and(|(state, reconciled_through)| {
                        let dot = version.dot;
                        !(state.contains(dot)
                            || (dot.writer == writer && dot.counter <= reconciled_through))
                    })
                } else {
                    old != Some(version.dot)
                }
            });
            if versions.is_empty() {
                self.entries.remove(path);
            }
        }
        if let Some(value) = value {
            let versions = self.entries.entry(path.to_owned()).or_default();
            let dot = Dot { counter, writer };
            let index = versions.partition_point(|version| version.dot < dot);
            versions.insert(
                index,
                Version {
                    dot,
                    rank: self.rank,
                    value,
                },
            );
        }
        Ok(())
    }

    fn insert(&mut self, path: &str, version: Version) {
        self.entries
            .entry(path.to_owned())
            .or_default()
            .push(version);
    }

    pub(crate) fn resolve(&mut self, writer: ShareId, path: &str, keep: Option<Dot>) -> Result<()> {
        let versions = self
            .entries
            .get(path)
            .ok_or_else(|| anyhow::anyhow!("no live versions for this path"))?;
        let value = if let Some(dot) = keep {
            Some(
                versions
                    .iter()
                    .find(|version| version.dot == dot)
                    .ok_or_else(|| anyhow::anyhow!("that conflict version is no longer available"))?
                    .value
                    .clone(),
            )
        } else {
            return self.change(writer, path, None, None);
        };
        self.change(writer, path, None, value)?;
        let dot = Dot {
            writer,
            counter: self.counter(writer),
        };
        let versions = self
            .entries
            .get_mut(path)
            .expect("existing conflict versions");
        versions.retain(|version| version.dot == dot);
        if versions.is_empty() {
            self.entries.remove(path);
        }
        Ok(())
    }

    pub(crate) fn project(&self, endpoint: EndpointId) -> Projection {
        let mut manifest = Manifest::empty(self.share_id, 0);
        let mut visible = BTreeMap::new();
        let stamp = HlcTimestamp {
            wall_ms: 0,
            counter: 0,
            author: *endpoint.as_bytes(),
        };
        #[cfg(any(windows, target_os = "macos"))]
        let mut names = std::collections::BTreeSet::new();
        for (path, versions) in &self.entries {
            #[cfg(windows)]
            if !windows_path_is_usable(path) {
                continue;
            }
            if path
                .rsplit_once('/')
                .is_some_and(|(parent, _)| !manifest.directories.contains_key(parent))
            {
                continue;
            }
            let Some(version) = versions
                .iter()
                .max_by_key(|version| (version.rank, version.dot))
            else {
                continue;
            };
            #[cfg(target_os = "macos")]
            if !names
                .insert(local_spelling_key(&local_spelling_key(path).to_uppercase()).into_owned())
            {
                continue;
            }
            #[cfg(windows)]
            if !matches!(version.value, Value::Symlink { .. }) && !names.insert(path.to_uppercase())
            {
                continue;
            }
            match &version.value {
                Value::File {
                    size,
                    sha256,
                    permissions,
                } => {
                    manifest.entries.insert(
                        path.clone(),
                        ManifestEntry {
                            size: *size,
                            modified_at_ns: u64::MAX,
                            sha256: sha256.clone(),
                            permissions: *permissions,
                            version: stamp,
                        },
                    );
                }
                Value::Directory { permissions } => {
                    manifest.directories.insert(
                        path.clone(),
                        DirectoryEntry {
                            permissions: *permissions,
                            version: stamp,
                        },
                    );
                }
                Value::Symlink { target } if !cfg!(windows) => {
                    manifest.symlinks.insert(
                        path.clone(),
                        SymlinkEntry {
                            target: target.clone(),
                            version: stamp,
                        },
                    );
                }
                Value::Symlink { .. } => continue,
            }
            visible.insert(path.clone(), version.dot);
        }
        Projection { manifest, visible }
    }

    pub(crate) fn file_versions(&self) -> impl Iterator<Item = (&str, &str, u64)> {
        self.entries.iter().flat_map(|(path, versions)| {
            versions
                .iter()
                .filter_map(move |version| match &version.value {
                    Value::File { sha256, size, .. } => {
                        Some((path.as_str(), sha256.as_str(), *size))
                    }
                    _ => None,
                })
        })
    }

    pub(crate) fn files(&self) -> Result<BTreeMap<&str, u64>> {
        let mut files = BTreeMap::new();
        for version in self.entries.values().flatten() {
            if let Value::File { size, sha256, .. } = &version.value
                && let Some(previous) = files.insert(sha256.as_str(), *size)
            {
                ensure!(
                    previous == *size,
                    "inconsistent sizes for the same content hash"
                );
            }
        }
        Ok(files)
    }

    pub(crate) fn conflicts<'a>(
        &'a self,
        projection: &'a Projection,
    ) -> impl Iterator<Item = (&'a str, Dot, &'a Value)> {
        self.entries.iter().flat_map(move |(path, versions)| {
            versions.iter().filter_map(move |version| {
                (projection.visible.get(path) != Some(&version.dot)).then_some((
                    path.as_str(),
                    version.dot,
                    &version.value,
                ))
            })
        })
    }
}
