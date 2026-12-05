mod coordinator;
mod delta;
mod objects;
mod paths;
mod protocol;
mod scheduler;
mod staging;
mod transfers;

#[cfg(test)]
mod tests;

use std::sync::Arc;

use iroh::{Endpoint, endpoint::Connection};

use super::state::ActiveShare;

pub(super) use coordinator::{DownloadCoordinator, FreshGrantRequired, Inventory, REQUEST_BYTES};
pub(super) use delta::DeltaPlan;
pub(super) use paths::{direct_addrs, validate_direct_addrs};
pub(super) use protocol::{BatchId, Grants, serve_chunk_stream};

#[derive(Clone, Copy)]
pub(super) struct Session<'a> {
    pub(super) endpoint: &'a Endpoint,
    pub(super) share: &'a Arc<ActiveShare>,
    pub(super) connection: &'a Connection,
}
