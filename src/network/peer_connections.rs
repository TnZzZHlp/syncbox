use std::{
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    time::Instant,
};

use iroh::{
    EndpointId,
    endpoint::{Connection, WeakConnectionHandle},
};

use crate::types::PeerConnectionSnapshot;

use super::{
    diagnostics::connection_snapshot,
    download_rates::{DownloadCounter, DownloadRates},
};

#[derive(Default)]
pub(super) struct PeerConnections {
    handles: BTreeMap<usize, WeakConnectionHandle>,
    downloads: DownloadRates,
}

impl PeerConnections {
    pub(super) fn observe(&mut self, connection: &Connection) {
        self.handles
            .entry(connection.stable_id())
            .or_insert_with(|| connection.weak_handle());
    }

    pub(super) fn download_counter(&mut self, peer: EndpointId) -> DownloadCounter {
        self.downloads.counter(peer)
    }

    pub(super) fn connected_ids(&self) -> BTreeSet<EndpointId> {
        self.handles
            .values()
            .filter_map(live_connection)
            .map(|connection| connection.remote_id())
            .collect()
    }

    pub(super) fn snapshots(&mut self, heartbeat: bool) -> Vec<PeerConnectionSnapshot> {
        if heartbeat {
            self.downloads.sample(Instant::now());
        }
        let mut peers = BTreeMap::new();
        self.handles.retain(|_, handle| {
            let Some(connection) = live_connection(handle) else {
                return false;
            };
            let peer = connection.remote_id();
            let snapshot = connection_snapshot(&connection, self.downloads.bytes_per_second(&peer));
            match peers.entry(peer) {
                Entry::Vacant(entry) => {
                    entry.insert(snapshot);
                }
                Entry::Occupied(mut entry)
                    if entry.get().remote_addr.is_none() && snapshot.remote_addr.is_some() =>
                {
                    entry.insert(snapshot);
                }
                Entry::Occupied(_) => {}
            }
            true
        });
        peers.into_values().collect()
    }

    pub(super) fn clear(&mut self) {
        *self = Self::default();
    }
}

fn live_connection(handle: &WeakConnectionHandle) -> Option<Connection> {
    handle
        .upgrade()
        .filter(|connection| connection.close_reason().is_none())
}
