use std::collections::{BTreeMap, BTreeSet};

use super::{
    ManifestEntry,
    scan::{ScanStamp, descendants},
};

pub(super) type Entries = BTreeMap<String, (ScanStamp, String)>;

#[derive(Default)]
pub struct ScanHashes {
    entries: Entries,
    #[cfg(unix)]
    linked: BTreeSet<String>,
    #[cfg(any(unix, windows))]
    dirty: bool,
}

const RACY_WINDOW_MS: u64 = 2_000;

impl ScanHashes {
    pub(super) fn cacheable_stamp(stamp: Option<ScanStamp>, now_ms: u64) -> Option<ScanStamp> {
        let cutoff = now_ms.checked_sub(RACY_WINDOW_MS)?;
        let seconds = i64::try_from(cutoff / 1_000).ok()?;
        let nanos = i64::try_from(cutoff % 1_000).ok()? * 1_000_000;
        stamp.filter(|stamp| stamp.is_before((seconds, nanos)))
    }

    pub(super) fn get(&self, path: &str, stamp: ScanStamp) -> Option<&str> {
        let (cached, hash) = self.entries.get(path)?;
        (*cached == stamp).then_some(hash)
    }

    #[cfg(unix)]
    pub(crate) fn matches_file(
        &self,
        path: &str,
        metadata: &std::fs::Metadata,
        hash: &str,
    ) -> bool {
        Self::cacheable_stamp(ScanStamp::new(metadata), super::current_time_ms())
            .and_then(|stamp| self.get(path, stamp))
            == Some(hash)
    }

    pub(super) fn update(
        &mut self,
        hits: usize,
        updates: Entries,
        evictions: Vec<String>,
        files: &BTreeMap<String, ManifestEntry>,
    ) {
        if hits == self.entries.len() && updates.is_empty() {
            return;
        }
        for path in evictions {
            self.entries.remove(&path);
        }
        self.entries.retain(|path, _| files.contains_key(path));
        self.entries.extend(updates);
        #[cfg(any(unix, windows))]
        {
            self.dirty = true;
        }
    }

    pub(super) fn update_dirty(
        &mut self,
        updates: Entries,
        mut evictions: Vec<String>,
        files: &BTreeMap<String, ManifestEntry>,
        scopes: &BTreeSet<String>,
    ) {
        for scope in scopes {
            if !files.contains_key(scope) {
                evictions.push(scope.clone());
            }
            evictions.extend(
                descendants(&self.entries, scope)
                    .into_iter()
                    .filter(|path| !files.contains_key(path)),
            );
        }
        for path in evictions {
            if self.entries.remove(&path).is_some() {
                #[cfg(any(unix, windows))]
                {
                    self.dirty = true;
                }
            }
        }
        for (name, value) in updates {
            if files.contains_key(&name) {
                self.entries.insert(name, value);
                #[cfg(any(unix, windows))]
                {
                    self.dirty = true;
                }
            }
        }
    }

    #[cfg(unix)]
    pub(super) fn set_linked(&mut self, paths: BTreeSet<String>) {
        self.linked = paths;
    }

    #[cfg(unix)]
    pub(super) fn touches_hard_link(&self, path: &str) -> bool {
        self.linked.contains(path)
            || self
                .linked
                .range(format!("{path}/")..format!("{path}0"))
                .next()
                .is_some()
    }

    pub(super) fn contains(&self, path: &str) -> bool {
        self.entries.contains_key(path)
    }
}

#[cfg(any(unix, windows))]
mod persisted {
    use anyhow::{Result, ensure};
    use serde::{Deserialize, Serialize};

    use crate::{
        manifest::{MAX_MANIFEST_ENTRIES, causal::validate_path, model::validate_file_hash},
        types::ShareId,
    };

    use super::{ScanHashes, ScanStamp};

    #[cfg(unix)]
    const FORMAT: u16 = 1;
    #[cfg(windows)]
    const FORMAT: u16 = 2;

    #[derive(Serialize)]
    struct Output<'a> {
        format: u16,
        share: ShareId,
        entries: Vec<(&'a str, ScanStamp, &'a str)>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        format: u16,
        share: ShareId,
        entries: Vec<(String, ScanStamp, String)>,
    }

    impl ScanHashes {
        pub(crate) fn encode(&self, share: ShareId) -> Result<Option<Vec<u8>>> {
            if !self.dirty {
                return Ok(None);
            }
            let output = Output {
                format: FORMAT,
                share,
                entries: self
                    .entries
                    .iter()
                    .map(|(path, (stamp, hash))| (path.as_str(), *stamp, hash.as_str()))
                    .collect(),
            };
            let mut bytes = vec![0; blake3::OUT_LEN];
            serde_json::to_writer(&mut bytes, &output)?;
            let checksum = blake3::hash(&bytes[blake3::OUT_LEN..]);
            bytes[..blake3::OUT_LEN].copy_from_slice(checksum.as_bytes());
            Ok(Some(bytes))
        }

        pub(crate) fn decode(share: ShareId, bytes: &[u8]) -> Result<Self> {
            let (checksum, payload) = bytes
                .split_at_checked(blake3::OUT_LEN)
                .ok_or_else(|| anyhow::anyhow!("truncated scan cache"))?;
            ensure!(
                checksum == blake3::hash(payload).as_bytes(),
                "invalid scan cache checksum"
            );
            let input: Input = serde_json::from_slice(payload)?;
            ensure!(
                input.format == FORMAT && input.share == share,
                "scan cache format or share mismatch"
            );
            ensure!(
                input.entries.len() <= MAX_MANIFEST_ENTRIES
                    && input.entries.windows(2).all(|pair| pair[0].0 < pair[1].0),
                "invalid scan cache entry count or order"
            );
            for (path, stamp, hash) in &input.entries {
                validate_path(path)?;
                validate_file_hash(hash)?;
                ensure!(stamp.valid(), "invalid scan cache file stamp");
            }
            Ok(Self {
                entries: input
                    .entries
                    .into_iter()
                    .map(|(path, stamp, hash)| (path, (stamp, hash)))
                    .collect(),
                #[cfg(unix)]
                linked: std::collections::BTreeSet::new(),
                dirty: false,
            })
        }

        pub(crate) const fn mark_saved(&mut self) {
            self.dirty = false;
        }
    }
}
