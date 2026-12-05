use std::{
    fs::{File, Metadata},
    os::windows::{fs::MetadataExt as _, io::AsRawHandle as _},
    ptr,
};

use serde::{Deserialize, Serialize};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_BASIC_INFO, FILE_ID_INFO, FileBasicInfo, FileIdInfo, GetFileInformationByHandleEx,
    GetVolumeInformationByHandleW,
};

use crate::manifest::LocalRoot;

const UNIX_EPOCH_TICKS: i128 = 116_444_736_000_000_000;
const TICKS_PER_SECOND: i128 = 10_000_000;
const FILE_SYSTEM_NAME_LEN: u32 = 16;

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::manifest) struct ScanStamp {
    size: u64,
    modified: i64,
    changed: i64,
    created: i64,
    volume: u64,
    id: [u8; 16],
}

impl ScanStamp {
    pub(in crate::manifest) fn read(file: &File, metadata: &Metadata) -> Option<Self> {
        if !metadata.is_file() {
            return None;
        }
        let (basic, identity) = query_file_info(file)?;
        let stamp = Self {
            size: metadata.len(),
            modified: basic.LastWriteTime,
            changed: basic.ChangeTime,
            created: basic.CreationTime,
            volume: identity.VolumeSerialNumber,
            id: identity.FileId.Identifier,
        };
        (stamp.valid() && stamp.matches_metadata(metadata)).then_some(stamp)
    }

    pub(in crate::manifest) fn matches_metadata(&self, metadata: &Metadata) -> bool {
        self.size == metadata.len()
            && i64::try_from(metadata.last_write_time()).ok() == Some(self.modified)
            && i64::try_from(metadata.creation_time()).ok() == Some(self.created)
    }

    pub(in crate::manifest) fn valid(&self) -> bool {
        self.modified > 0 && self.changed > 0 && self.created > 0 && self.id != [0; 16]
    }

    pub(in crate::manifest) fn is_before(&self, cutoff: (i64, i64)) -> bool {
        let ticks =
            UNIX_EPOCH_TICKS + i128::from(cutoff.0) * TICKS_PER_SECOND + i128::from(cutoff.1) / 100;
        [self.modified, self.changed, self.created]
            .into_iter()
            .all(|time| i128::from(time) < ticks)
    }
}

#[allow(unsafe_code)]
fn query_file_info(file: &File) -> Option<(FILE_BASIC_INFO, FILE_ID_INFO)> {
    let mut basic = FILE_BASIC_INFO::default();
    let mut identity = FILE_ID_INFO::default();
    let handle = file.as_raw_handle();
    let basic_size = u32::try_from(size_of::<FILE_BASIC_INFO>()).ok()?;
    let identity_size = u32::try_from(size_of::<FILE_ID_INFO>()).ok()?;
    if unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileBasicInfo,
            ptr::from_mut(&mut basic).cast(),
            basic_size,
        )
    } == 0
        || unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileIdInfo,
                ptr::from_mut(&mut identity).cast(),
                identity_size,
            )
        } == 0
    {
        return None;
    }
    Some((basic, identity))
}

#[allow(unsafe_code)]
pub(in crate::manifest) fn hash_cache_supported(root: &LocalRoot) -> bool {
    let Some(directory) = root.directory_handle() else {
        return false;
    };
    let mut file_system = [0_u16; FILE_SYSTEM_NAME_LEN as usize];
    let success = unsafe {
        GetVolumeInformationByHandleW(
            directory.as_raw_handle(),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            file_system.as_mut_ptr(),
            FILE_SYSTEM_NAME_LEN,
        )
    };
    success != 0
        && ["NTFS", "ReFS"].iter().any(|name| {
            file_system
                .iter()
                .copied()
                .take_while(|&unit| unit != 0)
                .eq(name.encode_utf16())
        })
}

pub(in crate::manifest) fn read_stamp(root: &LocalRoot, path: &str) -> Option<ScanStamp> {
    let file = root.open_stable_file(path).ok()?;
    ScanStamp::read(&file, &file.metadata().ok()?)
}
