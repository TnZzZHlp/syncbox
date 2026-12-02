use std::fs;

use anyhow::{Result, anyhow, bail, ensure};

use crate::{
    maintenance::{Approval, INACTIVITY_MS, Management, capacity_warning},
    manifest::current_time_ms,
    types::{ShareId, parse_endpoint_id},
};

use super::{
    App,
    directory::{canonical_or_projected_path, config_directory},
};

pub enum MaintenanceCommand {
    Start { members: Vec<String>, solo: bool },
    Follow { owner: String, group: String },
    Add { peer: String },
    ProposeRetirement { peer: String },
    ApproveRetirement { peer: String, proposal: String },
    Retire { proposal: String },
    Status,
}

impl App {
    pub fn maintenance(&self, selector: &str, command: MaintenanceCommand) -> Result<String> {
        let _registry_lock = self.paths.acquire_registry_lock()?;
        let share = self.resolve_share_selector(selector)?;
        if matches!(command, MaintenanceCommand::Status) {
            return self.maintenance_status(share);
        }
        let Some(_share_lock) = self.paths.try_acquire_share_lock(share)? else {
            bail!("stop synchronization for this share before changing maintenance state");
        };
        let local = self.device_id()?;
        let stored = self.paths.load_management(share)?;
        let authority_lock = if matches!(command, MaintenanceCommand::Start { .. })
            || stored
                .as_ref()
                .is_some_and(|state| state.authority.is_some())
        {
            self.validate_authority_root()?;
            Some(self.paths.acquire_authority_lock(share)?)
        } else {
            None
        };
        let stored = if authority_lock.is_some() {
            self.paths.load_management(share)?
        } else {
            stored
        };
        let mut config = self.paths.load_config(share)?;
        let now = current_time_ms();
        match command {
            MaintenanceCommand::Start { members, solo } => {
                if stored.is_some() || config.managed {
                    bail!("share already has management configured");
                }
                if members.is_empty() != solo {
                    bail!("list all members or explicitly use --solo");
                }
                if !config.initial_sync_complete {
                    bail!("the management owner must have completed initial synchronization");
                }
                let mut management = Management::owner(share, local);
                for member in &members {
                    management.add(parse_endpoint_id(member)?, now, None)?;
                }
                self.paths.save_management(&management)?;
                config.managed = true;
                self.paths.save_config(&config)?;
                Ok(format!(
                    "Owner: {}\nGroup: {}",
                    management.owner, management.group
                ))
            }
            MaintenanceCommand::Follow { owner, group } => {
                if stored.is_some() || config.managed {
                    bail!("share already has management configured");
                }
                let owner = parse_endpoint_id(&owner)?;
                if owner == local {
                    bail!("the owner must use maintenance start");
                }
                if !config.initial_sync_complete {
                    let root = config_directory(&config)?;
                    self.ensure_directory_isolated_from_data_root(&root)?;
                    if fs::read_dir(&root)?.next().transpose()?.is_some()
                        || self.paths.load_manifest(share)?.entry_count() != 0
                    {
                        bail!(
                            "a new managed member must join with an empty directory and manifest"
                        );
                    }
                }
                let management = Management::replica(
                    share,
                    owner,
                    ShareId::parse(&group)?,
                    config.initial_sync_complete,
                );
                self.paths.save_management(&management)?;
                config.managed = true;
                self.paths.save_config(&config)?;
                Ok(format!("Following owner {owner}"))
            }
            command => {
                let mut management = stored.ok_or_else(|| anyhow!("share is not managed"))?;
                let owner = management.role(local)?;
                if management.installing {
                    bail!("run synchronization to finish installing the checkpoint first");
                }
                let output = match command {
                    MaintenanceCommand::Add { peer } => {
                        let code = ShareId::random();
                        management.add(parse_endpoint_id(&peer)?, now, Some(code))?;
                        format!("Enrolled {peer}\nAdmission: {code}")
                    }
                    MaintenanceCommand::ProposeRetirement { peer } => {
                        let proposal = management
                            .authority_mut()?
                            .propose(parse_endpoint_id(&peer)?, now)?;
                        format!("Peer: {peer}\nProposal: {proposal}")
                    }
                    MaintenanceCommand::ApproveRetirement { peer, proposal } => {
                        let peer = parse_endpoint_id(&peer)?;
                        if owner || peer == local || peer.to_string() == management.owner {
                            bail!("only a remaining non-owner member can submit an approval");
                        }
                        management.approval = Some(Approval {
                            peer: peer.to_string(),
                            proposal: ShareId::parse(&proposal)?,
                        });
                        "Approval saved; run synchronization to deliver it to the owner".to_owned()
                    }
                    MaintenanceCommand::Retire { proposal } => {
                        let peer = management
                            .authority_mut()?
                            .retire(ShareId::parse(&proposal)?, now)?;
                        format!("Retired {peer}")
                    }
                    _ => unreachable!(),
                };
                self.paths.save_management(&management)?;
                Ok(output)
            }
        }
    }

    pub(super) fn validate_authority_root(&self) -> Result<()> {
        let directory = self.paths.authority_root().ok_or_else(|| {
            anyhow!("configure a separate SYNCBOX_AUTHORITY_DIR for the management owner")
        })?;
        let authority = canonical_or_projected_path(directory)?;
        let data = canonical_or_projected_path(self.paths.root())?;
        ensure!(
            !authority.starts_with(&data) && !data.starts_with(&authority),
            "SYNCBOX_AUTHORITY_DIR must not overlap SYNCBOX_DATA_DIR"
        );
        ensure!(
            self.find_share_for_directory(&authority)?.is_none(),
            "SYNCBOX_AUTHORITY_DIR must not overlap any shared directory"
        );
        Ok(())
    }

    fn maintenance_status(&self, share: ShareId) -> Result<String> {
        let Some(management) = self.paths.load_management(share)? else {
            if self.paths.load_config(share)?.managed {
                bail!("management state is missing");
            }
            return Ok("Automatic tombstone reclamation is disabled for this share".to_owned());
        };
        let snapshot = self.paths.load_manifest(share)?;
        let bytes = self.paths.manifest_bytes(share)?;
        let mut lines = vec![
            format!("Owner: {}", management.owner),
            format!("Group: {}", management.group),
            format!("Epoch: {}", management.epoch),
            format!("Checkpoint pending: {}", management.installing),
            format!(
                "Capacity warning: {}",
                capacity_warning(snapshot.entry_count(), bytes)
            ),
        ];
        if let Some(authority) = management.authority {
            let digest = snapshot.sync_digest_after_validation();
            let now = current_time_ms();
            for (id, member) in authority.members {
                let state = if member.retired {
                    "retired"
                } else if now.saturating_sub(member.seen_at_ms) >= INACTIVITY_MS {
                    "eligible for retirement"
                } else {
                    "active"
                };
                let confirmed = member.ack.is_some_and(|ack| ack.digest == digest);
                lines.push(format!(
                    "Member: {id} ({state}; checkpoint confirmed: {confirmed})"
                ));
            }
            if let Some(retirement) = authority.retirement {
                lines.push(format!(
                    "Retirement proposal: {} for {} ({} approvals)",
                    retirement.approval.proposal,
                    retirement.approval.peer,
                    retirement.approved_by.len()
                ));
            }
        }
        Ok(lines.join("\n"))
    }
}
