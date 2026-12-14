use std::{path::PathBuf, process::ExitCode};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use syncbox::{
    app::{App, SyncShareMode},
    network::InitialSyncStatus,
};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "syncbox",
    version,
    about = "Multi-share peer-to-peer file synchronization"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Register a local directory as a new shared directory.
    Init {
        directory: PathBuf,
        #[arg(long)]
        name: Option<String>,
    },
    /// Register a local directory using a `ShareTicket`.
    Join {
        share_ticket: String,
        directory: PathBuf,
    },
    /// Run synchronization for all shares or one share.
    Run {
        share_id: Option<String>,
        #[arg(long, hide = true)]
        once: bool,
    },
    /// Remove a local share registration without deleting synchronized files.
    Remove { share_id: String },
    /// Show local state without starting a synchronization engine or connecting to the network.
    Status {
        share_id: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Show peer information from local state without connecting to the network.
    Peers {
        share_id: Option<String>,
        #[arg(long)]
        json: bool,
    },
    #[command(about = "List retained conflict versions as JSON")]
    Conflicts { share_id: String },
    #[command(about = "Resolve one conflict while synchronization is stopped")]
    Resolve {
        share_id: String,
        path: String,
        #[arg(
            long,
            conflicts_with = "delete",
            help = "Keep this version ID instead of the displayed version"
        )]
        keep: Option<String>,
        #[arg(long, help = "Discard all observed versions of this path")]
        delete: bool,
    },
    #[command(about = "Add a peer by endpoint ID while synchronization is stopped")]
    AddPeer {
        share_id: String,
        endpoint_id: String,
    },
    /// Print this device's global Iroh Endpoint ID.
    Id,
    /// Scan one registered shared directory and update its local manifest.
    Scan { share_id: String },
    #[command(about = "Request background sync or scan offline for one or all shares")]
    Sync { share_id: Option<String> },
    /// Generate a standalone development `ShareTicket` without registering a share.
    GenerateWorkspace,
    /// Reprint a registered share's access credential.
    Ticket { share_id: String },
}

fn main() -> ExitCode {
    init_tracing();
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn init_tracing() {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("syncbox=info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
}

fn run_async<T>(future: impl std::future::Future<Output = Result<T>>) -> Result<T> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("unable to start asynchronous runtime")?
        .block_on(future)
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let app = App::discover()?;
    match cli.command {
        Command::Init { directory, name } => {
            let result = app.init(&directory, name.as_deref())?;
            println!("Shared directory registered");
            println!();
            println!("Name: {}", result.name);
            println!("Share ID: {}", result.share_id);
            println!("Local directory: {}", result.local_directory.display());
            println!("Endpoint ID: {}", result.endpoint_id);
            println!("Files: {}", result.files);
            println!();
            println!("Join ticket:");
            println!("{}", result.ticket);
        }
        Command::Join {
            share_ticket,
            directory,
        } => {
            let result = run_async(app.join(&share_ticket, &directory))?;
            println!("Shared directory registered");
            println!();
            println!("Name: {}", result.name);
            println!("Share ID: {}", result.share_id);
            println!("Local directory: {}", result.local_directory.display());
            println!("Endpoint ID: {}", result.endpoint_id);
            match result.initial_sync_status {
                InitialSyncStatus::Complete => println!("\nInitial synchronization completed"),
                InitialSyncStatus::Pending => {
                    println!("\nInitial synchronization is pending");
                    println!("Run `syncbox run` to continue synchronization");
                }
                InitialSyncStatus::Offline => {
                    println!("\nNo known peer is currently online");
                    println!("Run `syncbox run` to keep retrying automatically");
                }
            }
        }
        Command::Run { share_id, once } => {
            let result = run_async(app.run(share_id.as_deref(), once))?;
            if result.shares_started == 0 {
                println!("No shared directories registered");
            }
        }
        Command::Remove { share_id } => {
            let result = app.remove(&share_id)?;
            println!("Shared directory registration removed");
            println!("Share ID: {}", result.share_id);
            println!("Local directory and files were left unchanged");
        }
        Command::Status { share_id, json } => {
            let report = app.status(share_id.as_deref())?;
            if json {
                println!("{}", serde_json::to_string(&report)?);
            } else {
                print!("{}", report.human_text());
            }
        }
        Command::Peers { share_id, json } => {
            let report = app.peers(share_id.as_deref())?;
            if json {
                println!("{}", serde_json::to_string(&report)?);
            } else {
                print!("{}", report.human_text());
            }
        }
        Command::Conflicts { share_id } => {
            println!("{}", serde_json::to_string(&app.conflicts(&share_id)?)?);
        }
        Command::Resolve {
            share_id,
            path,
            keep,
            delete,
        } => {
            app.resolve_conflict(&share_id, &path, keep.as_deref(), delete)?;
            println!("Conflict resolved");
        }
        Command::AddPeer {
            share_id,
            endpoint_id,
        } => {
            app.add_peer(&share_id, &endpoint_id)?;
            println!("Peer queued for synchronization");
        }
        Command::Id => {
            println!("{}", app.device_id()?);
        }
        Command::Sync { share_id } => {
            let result = app.sync(share_id.as_deref())?;
            if result.shares.is_empty() {
                println!("No shared directories registered");
            }
            let mut failures = 0;
            for share in result.shares {
                let id = share.share_id;
                match share.outcome {
                    Ok(SyncShareMode::Triggered) => println!("{id}: Background sync requested"),
                    Ok(SyncShareMode::Offline(scan)) => println!(
                        "{id}: Offline scan complete. Files: {}. Changes detected: {}",
                        scan.files, scan.changed
                    ),
                    Err(error) => {
                        failures += 1;
                        eprintln!("{id}: Sync failed: {error:#}");
                    }
                }
            }
            if failures > 0 {
                anyhow::bail!("Failed to sync {failures} shared directories");
            }
        }
        Command::Scan { share_id } => {
            let result = app.scan(&share_id)?;
            println!("Manifest updated");
            println!("Share ID: {}", result.share_id);
            println!("Files: {}", result.files);
            println!("Changes detected: {}", result.changed);
        }
        Command::GenerateWorkspace => {
            let result = app.generate_workspace_ticket()?;
            println!("Development ShareTicket generated without registering a shared directory");
            println!("Share ID: {}", result.share_id);
            println!("Endpoint ID: {}", result.endpoint_id);
            println!();
            println!("Join ticket:");
            println!("{}", result.ticket);
        }
        Command::Ticket { share_id } => {
            let result = app.ticket(&share_id)?;
            println!("Warning: this ShareTicket grants access to the shared directory.");
            println!("Do not place it in logs, diagnostics, or untrusted channels.");
            println!("Share ID: {}", result.share_id);
            println!();
            println!("Join ticket:");
            println!("{}", result.ticket);
        }
    }
    Ok(())
}
