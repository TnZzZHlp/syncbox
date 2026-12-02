use std::{fs, fs::File, io::ErrorKind, path::Path};

use anyhow::{Context, Result, anyhow, ensure};

use crate::{maintenance::Management, types::ShareId};

use super::{
    DataPaths, SMALL_STATE_MAX_BYTES,
    atomic::{atomic_write_json_bounded, create_secure_dir, read_json, set_file_permissions},
    locks::try_acquire_lock,
};

impl DataPaths {
    pub(crate) fn acquire_authority_lock(&self, share_id: ShareId) -> Result<File> {
        let root = self.authority_root().ok_or_else(|| {
            anyhow!("configure a separate SYNCBOX_AUTHORITY_DIR for the management owner")
        })?;
        create_secure_dir(root)?;
        let lock = try_acquire_lock(&root.join(format!("{share_id}.lock")))?.ok_or_else(|| {
            anyhow!("management authority for share {share_id} is already in use")
        })?;
        set_file_permissions(&lock, true)?;
        Ok(lock)
    }

    pub(crate) fn load_management(&self, share_id: ShareId) -> Result<Option<Management>> {
        let replica = read_state(&self.share_dir(share_id).join("management.json"), share_id)?;
        if let Some(state) = &replica {
            ensure!(
                state.authority.is_none(),
                "owner management state must be stored outside the data root"
            );
        }
        let authority = self
            .authority_root()
            .map(|root| read_state(&root.join(format!("{share_id}.json")), share_id))
            .transpose()?
            .flatten();
        if let Some(state) = &authority {
            ensure!(
                state.authority.is_some() && replica.is_none(),
                "conflicting authority and replica state"
            );
        }
        Ok(authority.or(replica))
    }

    pub(crate) fn save_management(&self, management: &Management) -> Result<()> {
        let share_id = management.share_id;
        management.validate(share_id)?;
        let path = if management.authority.is_some() {
            self.authority_root()
                .ok_or_else(|| {
                    anyhow!("configure a separate SYNCBOX_AUTHORITY_DIR for the management owner")
                })?
                .join(format!("{share_id}.json"))
        } else {
            self.share_dir(share_id).join("management.json")
        };
        atomic_write_json_bounded(&path, management, true, SMALL_STATE_MAX_BYTES)
    }
}

fn read_state(path: &Path, share_id: ShareId) -> Result<Option<Management>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            ensure!(
                metadata.is_file(),
                "management state is not a regular file: {}",
                path.display()
            );
            let management: Management = read_json(path, SMALL_STATE_MAX_BYTES)?;
            management.validate(share_id)?;
            Ok(Some(management))
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("unable to inspect {}", path.display())),
    }
}
