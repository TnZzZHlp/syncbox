use std::{fs, fs::File, io::ErrorKind};

use anyhow::{Context, Result, anyhow, ensure};

use crate::{maintenance::Control, types::ShareId};

use super::{
    DataPaths,
    atomic::{atomic_write_json_bounded, create_secure_dir, read_json, set_file_permissions},
    locks::try_acquire_lock,
};

const CONTROL_MAX_BYTES: u64 = 32 * 1024 * 1024;

impl DataPaths {
    pub(crate) fn acquire_control_lock(&self, share_id: ShareId) -> Result<File> {
        let root = self.control_root().ok_or_else(|| {
            anyhow!("configure an independent SYNCBOX_CONTROL_DIR on this device")
        })?;
        create_secure_dir(root)?;
        let lock = try_acquire_lock(&root.join(format!("{share_id}.lock")))?
            .ok_or_else(|| anyhow!("P2P control state for share {share_id} is already in use"))?;
        set_file_permissions(&lock, true)?;
        Ok(lock)
    }

    fn control_device(&self) -> Result<String> {
        let bytes = self
            .load_identity_bytes()?
            .ok_or_else(|| anyhow!("P2P control state requires the original device identity"))?;
        Ok(iroh::SecretKey::from_bytes(&bytes).public().to_string())
    }

    pub(crate) fn load_management(&self, share_id: ShareId) -> Result<Option<Control>> {
        let Some(root) = self.control_root() else {
            return Ok(None);
        };
        let path = root.join(format!("{share_id}.p2p.json"));
        match fs::symlink_metadata(&path) {
            Ok(metadata) => {
                ensure!(
                    metadata.is_file(),
                    "P2P control state is not a regular file: {}",
                    path.display()
                );
                let (device, state): (String, Control) = read_json(&path, CONTROL_MAX_BYTES)?;
                ensure!(
                    device == self.control_device()?,
                    "P2P control state belongs to another device"
                );
                state.validate(share_id)?;
                Ok(Some(state))
            }
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => {
                Err(error).with_context(|| format!("unable to inspect {}", path.display()))
            }
        }
    }

    pub(crate) fn save_management(&self, state: &Control) -> Result<()> {
        state.validate(state.share)?;
        let root = self.control_root().ok_or_else(|| {
            anyhow!("configure an independent SYNCBOX_CONTROL_DIR on this device")
        })?;
        atomic_write_json_bounded(
            &root.join(format!("{}.p2p.json", state.share)),
            &(self.control_device()?, state),
            true,
            CONTROL_MAX_BYTES,
        )
    }
}
