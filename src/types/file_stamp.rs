use std::fs::Metadata;

#[derive(Clone, Copy, Eq, PartialEq)]
#[cfg_attr(
    unix,
    derive(serde::Deserialize, serde::Serialize),
    serde(deny_unknown_fields)
)]
pub struct FileStamp {
    pub(crate) size: u64,
    #[cfg(unix)]
    modified: (i64, i64),
    #[cfg(unix)]
    changed: (i64, i64),
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
    #[cfg(not(unix))]
    modified: std::time::SystemTime,
    #[cfg(windows)]
    created: u64,
}

impl FileStamp {
    pub(crate) fn new(metadata: &Metadata) -> Option<Self> {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt as _;
        #[cfg(windows)]
        use std::os::windows::fs::MetadataExt as _;

        if !metadata.is_file() {
            return None;
        }
        Some(Self {
            size: metadata.len(),
            #[cfg(unix)]
            modified: (metadata.mtime(), metadata.mtime_nsec()),
            #[cfg(unix)]
            changed: (metadata.ctime(), metadata.ctime_nsec()),
            #[cfg(unix)]
            device: metadata.dev(),
            #[cfg(unix)]
            inode: metadata.ino(),
            #[cfg(not(unix))]
            modified: metadata.modified().ok()?,
            #[cfg(windows)]
            created: metadata.creation_time(),
        })
    }

    #[cfg(unix)]
    pub(crate) fn matches_after_rename(&self, renamed: &Self) -> bool {
        self.size == renamed.size
            && self.modified == renamed.modified
            && self.device == renamed.device
            && self.inode == renamed.inode
    }

    #[cfg(unix)]
    pub(crate) const fn valid(&self) -> bool {
        self.modified.1 >= 0
            && self.modified.1 < 1_000_000_000
            && self.changed.1 >= 0
            && self.changed.1 < 1_000_000_000
    }

    #[cfg(unix)]
    pub(crate) fn is_before(&self, cutoff: (i64, i64)) -> bool {
        self.valid() && self.modified < cutoff && self.changed < cutoff
    }

    #[cfg(not(any(unix, windows)))]
    pub(crate) const fn is_before(&self, _cutoff: (i64, i64)) -> bool {
        false
    }
}
