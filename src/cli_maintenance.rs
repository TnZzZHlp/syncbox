use clap::Subcommand;
use syncbox::app::MaintenanceCommand;

#[derive(Subcommand)]
pub enum Action {
    /// Configure the same full P2P roster on each member of the share.
    Configure {
        #[arg(long = "member")]
        members: Vec<String>,
        #[arg(long)]
        solo: bool,
    },
    /// Vote to retire a peer that has not been seen for at least 30 days.
    ApproveRetirement { peer: String },
    /// Reject the current ballot round if this device has not voted yet.
    Reject,
    /// Show local P2P roster, checkpoint and ballots.
    Status,
}

impl From<Action> for MaintenanceCommand {
    fn from(action: Action) -> Self {
        match action {
            Action::Configure { members, solo } => Self::Configure { members, solo },
            Action::ApproveRetirement { peer } => Self::ApproveRetirement { peer },
            Action::Reject => Self::Reject,
            Action::Status => Self::Status,
        }
    }
}
