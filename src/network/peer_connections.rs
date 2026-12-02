use std::collections::{BTreeMap, btree_map::Entry};

use iroh::endpoint::{Connection, WeakConnectionHandle};

use crate::types::PeerConnectionSnapshot;

use super::diagnostics::connection_snapshot;

#[derive(Default)]
pub(super) struct PeerConnections {
    handles: BTreeMap<usize, WeakConnectionHandle>,
}

impl PeerConnections {
    pub(super) fn observe(&mut self, connection: &Connection) {
        self.handles
            .entry(connection.stable_id())
            .or_insert_with(|| connection.weak_handle());
    }

    pub(super) fn snapshots(&mut self) -> Vec<PeerConnectionSnapshot> {
        let mut peers = BTreeMap::new();
        self.handles.retain(|_, handle| {
            let Some(connection) = handle
                .upgrade()
                .filter(|conn| conn.close_reason().is_none())
            else {
                return false;
            };
            let snapshot = connection_snapshot(&connection);
            match peers.entry(connection.remote_id()) {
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
        self.handles.clear();
    }
}
