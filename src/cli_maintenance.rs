use clap::Subcommand;
use syncbox::app::MaintenanceCommand;

#[derive(Subcommand)]
pub enum Action {
    /// Become the owner of a managed share.
    Start {
        #[arg(long = "member")]
        members: Vec<String>,
        #[arg(long)]
        solo: bool,
    },
    /// Configure this device to sync a managed share only with its owner.
    Follow { owner: String, group: String },
    /// Enroll a new device identity on the owner.
    Add { peer: String },
    /// Propose retiring an inactive device on the owner.
    ProposeRetirement { peer: String },
    /// Approve a retirement on a remaining member.
    ApproveRetirement { peer: String, proposal: String },
    /// Commit an approved retirement on the owner.
    Retire { proposal: String },
    /// Show local membership and checkpoint state.
    Status,
}

impl From<Action> for MaintenanceCommand {
    fn from(action: Action) -> Self {
        match action {
            Action::Start { members, solo } => Self::Start { members, solo },
            Action::Follow { owner, group } => Self::Follow { owner, group },
            Action::Add { peer } => Self::Add { peer },
            Action::ProposeRetirement { peer } => Self::ProposeRetirement { peer },
            Action::ApproveRetirement { peer, proposal } => {
                Self::ApproveRetirement { peer, proposal }
            }
            Action::Retire { proposal } => Self::Retire { proposal },
            Action::Status => Self::Status,
        }
    }
}
