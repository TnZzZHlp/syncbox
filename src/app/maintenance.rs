use std::collections::BTreeSet;

use anyhow::{Result, anyhow, bail, ensure};

use crate::{
    identity,
    maintenance::{Choice, Control, INACTIVITY_MS, MAX_HISTORY, capacity_warning},
    manifest::current_time_ms,
    types::{ShareId, parse_endpoint_id},
};

use super::{App, directory::canonical_or_projected_path};

pub enum MaintenanceCommand {
    Configure { members: Vec<String>, solo: bool },
    ApproveRetirement { peer: String },
    Reject,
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
            bail!("stop synchronization for this share before changing P2P control state");
        };
        self.validate_control_root()?;
        let _control_lock = self.paths.acquire_control_lock(share)?;
        let identity = identity::load_or_create(&self.paths)?;
        let local = identity.endpoint_id();
        let stored = self.paths.load_management(share)?;
        let mut config = self.paths.load_config(share)?;
        ensure!(
            !config.causal,
            "causal shares do not use fixed maintenance rosters"
        );
        let now = current_time_ms();
        match command {
            MaintenanceCommand::Configure { members, solo } => {
                ensure!(
                    stored.is_none() && !config.managed,
                    "share already has a maintenance configuration"
                );
                ensure!(
                    members.is_empty() == solo,
                    "list every member including this device, or explicitly use --solo"
                );
                let roster: BTreeSet<String> = if solo {
                    BTreeSet::from([local.to_string()])
                } else {
                    let roster = members.iter().cloned().collect::<BTreeSet<_>>();
                    ensure!(
                        roster.len() == members.len()
                            && roster.len() >= 2
                            && roster.contains(&local.to_string()),
                        "P2P configuration needs the same complete roster including this device"
                    );
                    roster
                };
                let manifest = self.paths.load_manifest(share)?;
                ensure!(
                    manifest.management_epoch.is_none(),
                    "existing checkpoint data cannot be enrolled as a new group"
                );
                ensure!(
                    config.initial_sync_complete,
                    "all members must complete ordinary synchronization before configuring P2P reclamation"
                );
                let state = Control::new(share, roster, now)?;
                self.paths.save_management(&state)?;
                config.managed = true;
                self.paths.save_config(&config)?;
                Ok(format!("P2P roster: {}", state.group))
            }
            command => {
                let mut state = stored.ok_or_else(|| anyhow!("share has no P2P control state"))?;
                ensure!(
                    state.active(local) && state.installing.is_none(),
                    "this member cannot vote in its current state"
                );
                let output = match command {
                    MaintenanceCommand::ApproveRetirement { peer } => {
                        state.approve_retirement(
                            &identity.secret_key(),
                            parse_endpoint_id(&peer)?,
                            now,
                        )?;
                        format!(
                            "Approved retirement of {peer}; restart synchronization to exchange ballots"
                        )
                    }
                    MaintenanceCommand::Reject => {
                        state.vote(&identity.secret_key(), Choice::Reject)?;
                        "Rejection recorded; restart synchronization to exchange ballots".to_owned()
                    }
                    _ => unreachable!(),
                };
                self.paths.save_management(&state)?;
                Ok(output)
            }
        }
    }

    pub(super) fn validate_control_root(&self) -> Result<()> {
        let path = self.paths.control_root().ok_or_else(|| {
            anyhow!("configure an independent SYNCBOX_CONTROL_DIR on this device")
        })?;
        let control = canonical_or_projected_path(path)?;
        let data = canonical_or_projected_path(self.paths.root())?;
        ensure!(
            !control.starts_with(&data) && !data.starts_with(&control),
            "SYNCBOX_CONTROL_DIR must not overlap SYNCBOX_DATA_DIR"
        );
        ensure!(
            self.find_share_for_directory(&control)?.is_none(),
            "SYNCBOX_CONTROL_DIR must not overlap any shared directory"
        );
        Ok(())
    }

    fn maintenance_status(&self, share: ShareId) -> Result<String> {
        let Some(state) = self.paths.load_management(share)? else {
            if self.paths.load_config(share)?.managed {
                bail!("P2P control state is missing or this is a legacy v1.5.0 managed share");
            }
            return Ok("Automatic tombstone reclamation is disabled for this share".to_owned());
        };
        let snapshot = self.paths.load_manifest(share)?;
        let bytes = self.paths.manifest_bytes(share)?;
        let mut lines = vec![
            format!("P2P roster: {}", state.group),
            format!("Epoch: {}", state.epoch),
            format!("Decision round: {}/{MAX_HISTORY}", state.round()),
            format!(
                "Capacity warning: {}",
                capacity_warning(snapshot.entry_count(), bytes)
            ),
        ];
        let now = current_time_ms();
        for member in &state.seed {
            let value = if !state.members.contains(member) {
                "retired"
            } else if state
                .seen
                .get(member)
                .is_some_and(|seen| now.saturating_sub(*seen) >= INACTIVITY_MS)
            {
                "eligible for retirement"
            } else {
                "active"
            };
            lines.push(format!("Member: {member} ({value})"));
        }
        for ballot in state.ballots.values() {
            let choice = match &ballot.choice {
                Choice::Compact(_) => "checkpoint".to_owned(),
                Choice::Reject => "reject".to_owned(),
                Choice::Retire(peer) => format!("retire {peer}"),
            };
            lines.push(format!("Ballot: {} ({choice})", ballot.voter));
        }
        Ok(lines.join("\n"))
    }
}
