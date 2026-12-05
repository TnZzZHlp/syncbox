mod actor;

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use anyhow::{Context, Result};
use iroh::{EndpointId, endpoint::Connection};
use tokio::sync::{Semaphore, mpsc, oneshot};

use crate::network::wire::TransferFile;

pub(in crate::network) use super::objects::{Inventory, REQUEST_BYTES};
use super::{BatchId, DeltaPlan, Session, objects::Recovery, scheduler::SourceId};

const MAX_SHARE_DIRECT_PATHS: u32 = 12;

pub(in crate::network) struct DownloadCoordinator {
    commands: Mutex<Option<mpsc::UnboundedSender<Command>>>,
    next_source: AtomicUsize,
    direct_paths: Arc<Semaphore>,
    recovery: Mutex<Recovery>,
}

impl Default for DownloadCoordinator {
    fn default() -> Self {
        Self {
            commands: Mutex::default(),
            next_source: AtomicUsize::default(),
            direct_paths: Arc::new(Semaphore::new(MAX_SHARE_DIRECT_PATHS as usize)),
            recovery: Mutex::default(),
        }
    }
}

impl DownloadCoordinator {
    pub(in crate::network) async fn plan_batch(
        session: Session<'_>,
        inventory: Inventory,
    ) -> Result<(Inventory, Vec<TransferFile>, BatchGuard)> {
        let coordinator = &session.share.downloads;
        let id = coordinator.next_source.fetch_add(1, Ordering::Relaxed);
        let (reply, planned) = oneshot::channel();
        let guard = {
            let mut sender = coordinator
                .commands
                .lock()
                .expect("download command lock poisoned");
            if sender
                .as_ref()
                .is_some_and(mpsc::UnboundedSender::is_closed)
            {
                *sender = None;
            }
            let commands = sender.get_or_insert_with(|| {
                let (commands, receiver) = mpsc::unbounded_channel();
                tokio::spawn(actor::run(
                    session.endpoint.clone(),
                    Arc::clone(session.share),
                    receiver,
                ));
                commands
            });
            let queued = commands.send(Command::Plan {
                id,
                peer: session.connection.remote_id(),
                inventory,
                reply,
            });
            let commands = commands.clone();
            drop(sender);
            queued.ok().context("download coordinator stopped")?;
            BatchGuard { id, commands }
        };
        let (inventory, files) = planned.await.context("download coordinator stopped")??;
        Ok((inventory, files, guard))
    }

    pub(in crate::network) async fn drain(&self) {
        self.drain_tasks().await;
        let _drained = self.direct_paths.acquire_many(MAX_SHARE_DIRECT_PATHS).await;
    }

    pub(in crate::network) async fn drain_tasks(&self) {
        let commands = self
            .commands
            .lock()
            .expect("download command lock poisoned")
            .clone();
        if let Some(commands) = commands {
            commands.closed().await;
        }
    }
}

pub(in crate::network) struct BatchGuard {
    id: SourceId,
    commands: mpsc::UnboundedSender<Command>,
}

impl BatchGuard {
    pub(in crate::network) async fn attach_source(
        self,
        batch: BatchId,
        connection: Connection,
        addresses: Vec<SocketAddr>,
        deltas: HashMap<String, DeltaPlan>,
    ) -> Result<()> {
        let (done, completed) = oneshot::channel();
        self.commands
            .send(Command::Attach {
                id: self.id,
                batch,
                connection,
                addresses,
                deltas,
                done,
            })
            .ok()
            .context("download coordinator stopped")?;
        completed.await.context("download coordinator stopped")?
    }
}

impl Drop for BatchGuard {
    fn drop(&mut self) {
        let _ = self.commands.send(Command::Detach(self.id));
    }
}

#[derive(Debug)]
pub(in crate::network) struct FreshGrantRequired;

impl std::fmt::Display for FreshGrantRequired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("object needs a new chunk grant from offset zero")
    }
}

impl std::error::Error for FreshGrantRequired {}

enum Command {
    Plan {
        id: SourceId,
        peer: EndpointId,
        inventory: Inventory,
        reply: oneshot::Sender<Result<(Inventory, Vec<TransferFile>)>>,
    },
    Attach {
        id: SourceId,
        batch: BatchId,
        connection: Connection,
        addresses: Vec<SocketAddr>,
        deltas: HashMap<String, DeltaPlan>,
        done: oneshot::Sender<Result<()>>,
    },
    Detach(SourceId),
}
