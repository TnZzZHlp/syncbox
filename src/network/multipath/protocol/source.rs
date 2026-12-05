use std::{
    collections::VecDeque,
    fs::File,
    io,
    path::Path,
    sync::{Arc, Mutex, OnceLock},
};

use anyhow::{Result, ensure};

use crate::{chunk_hashes::CHUNK_BYTES, manifest::LocalRoot, network::wire::TransferFile};

use super::ChunkKey;

const MAX_OPEN_FILES: usize = 16;

#[derive(Default)]
pub(super) struct Sources {
    root: OnceLock<LocalRoot>,
    files: Mutex<VecDeque<(usize, Arc<File>)>>,
}

impl Sources {
    pub(super) fn read(
        &self,
        root: &Path,
        file: &TransferFile,
        key: ChunkKey,
        data: &mut Vec<u8>,
    ) -> Result<()> {
        data.resize(key.length as usize, 0);
        if file.size - file.offset > u64::from(CHUNK_BYTES) {
            let source = self.get(root, file, key.object)?;
            read_at(&source, data, key.offset)?;
        } else {
            let source = self.open(root, file)?;
            read_at(&source, data, key.offset)?;
        }
        Ok(())
    }

    fn get(&self, root: &Path, file: &TransferFile, index: usize) -> Result<Arc<File>> {
        let mut files = self.files.lock().expect("chunk sources lock poisoned");
        let source = if let Some(pos) = files.iter().position(|(cached, _)| *cached == index) {
            files.remove(pos).expect("cached file exists").1
        } else {
            let source = Arc::new(self.open(root, file)?);
            if files.len() == MAX_OPEN_FILES {
                files.pop_front();
            }
            source
        };
        files.push_back((index, Arc::clone(&source)));
        drop(files);
        Ok(source)
    }

    fn open(&self, root: &Path, file: &TransferFile) -> Result<File> {
        if self.root.get().is_none() {
            let _ = self.root.set(LocalRoot::open(root)?);
        }
        let source = self
            .root
            .get()
            .expect("chunk source root exists")
            .open_file(&file.path)?;
        ensure!(
            source.metadata()?.len() == file.size,
            "chunk source changed before transfer"
        );
        Ok(source)
    }
}

#[cfg(unix)]
fn read_at(file: &File, data: &mut [u8], offset: u64) -> io::Result<()> {
    use std::os::unix::fs::FileExt as _;

    file.read_exact_at(data, offset)
}

#[cfg(windows)]
fn read_at(file: &File, mut data: &mut [u8], mut offset: u64) -> io::Result<()> {
    use std::os::windows::fs::FileExt as _;

    while !data.is_empty() {
        match file.seek_read(data, offset) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(count) => {
                data = &mut data[count..];
                offset += count as u64;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
