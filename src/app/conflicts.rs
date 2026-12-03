use std::path::PathBuf;

use anyhow::{Result, anyhow, ensure};
use serde::Serialize;

use crate::{
    manifest::causal::{Dot, Resolution, Value, validate_path},
    network,
    types::{ShareId, parse_endpoint_id},
};

use super::App;

#[derive(Serialize)]
pub struct ConflictVersion {
    path: String,
    version: String,
    #[serde(flatten)]
    content: ConflictContent,
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum ConflictContent {
    File { local_copy: PathBuf },
    Directory,
    Symlink { target: String },
}

impl App {
    pub fn resolve_conflict(
        &self,
        selector: &str,
        path: &str,
        keep: Option<&str>,
        delete: bool,
    ) -> Result<()> {
        validate_path(path)?;
        let how = match (keep, delete) {
            (Some(version), false) => {
                let (writer, count) = version
                    .split_once(':')
                    .ok_or_else(|| anyhow!("invalid conflict version"))?;
                let counter = count.parse::<u64>()?;
                ensure!(counter > 0, "invalid conflict version");
                Resolution::Keep(Dot {
                    writer: ShareId::parse(writer)?,
                    counter,
                })
            }
            (None, true) => Resolution::Delete,
            (None, false) => Resolution::Visible,
            (Some(_), true) => anyhow::bail!("choose --keep or --delete"),
        };
        let _registry = self.paths.acquire_registry_lock()?;
        let share = self.resolve_share_selector(selector)?;
        let _share_lock = self
            .paths
            .try_acquire_share_lock(share)?
            .ok_or_else(|| anyhow!("stop synchronization before resolving a conflict"))?;
        let config = self.paths.load_config(share)?;
        ensure!(
            config.causal,
            "conflict versions are only available for causal shares"
        );
        self.ensure_directory_isolated_from_data_root(&super::config_directory(&config)?)?;
        let endpoint = parse_endpoint_id(&self.inspection_endpoint_id(&[share])?)?;
        network::resolve_causal_offline(&self.paths, share, endpoint, path, how)
    }

    pub fn conflicts(&self, selector: &str) -> Result<Vec<ConflictVersion>> {
        let share = self.resolve_share_selector(selector)?;
        let config = self.paths.load_config(share)?;
        ensure!(
            config.causal,
            "conflict versions are only available for causal shares"
        );
        let endpoint = parse_endpoint_id(&self.inspection_endpoint_id(&[share])?)?;
        let stored = self.paths.load_causal(share)?;
        let projection = stored.state.project(endpoint);
        stored
            .state
            .conflicts(&projection)
            .map(|(path, dot, value)| {
                let content = match value {
                    Value::File { sha256, .. } => ConflictContent::File {
                        local_copy: self.paths.object_path(share, sha256)?,
                    },
                    Value::Directory { .. } => ConflictContent::Directory,
                    Value::Symlink { target } => ConflictContent::Symlink {
                        target: target.clone(),
                    },
                };
                Ok(ConflictVersion {
                    path: path.to_owned(),
                    version: format!("{}:{}", dot.writer, dot.counter),
                    content,
                })
            })
            .collect()
    }
}
