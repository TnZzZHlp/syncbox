use std::{
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use iroh::{
    Endpoint, EndpointId,
    address_lookup::{AddrFilter, DnsAddressLookup, PkarrPublisher, PkarrResolver},
    endpoint::{Connection, QuicTransportConfig, RecvStream, SendStream, VarInt, presets},
};
use tokio::{sync::Semaphore, time::timeout};

use super::{
    MAX_INCOMING_HANDLERS, SYNCBOX_ALPN,
    connection_cache::{ConnectionCache, PeerSlot, StreamLease},
    diagnostics::trace_connection,
    discovery::{DiscoveryMode, attach_local_discovery},
    incoming::{StreamLimits, handle_incoming},
    registry::WeakShares,
};

pub(super) use super::connection_cache::{CONNECTION_IDLE_TIMEOUT, MAX_CONNECTION_STREAMS};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_CONCURRENT_DIALS: usize = 8;
pub(super) struct ConnectionPool {
    connections: ConnectionCache,
    dial_permits: Semaphore,
    incoming_shares: OnceLock<WeakShares>,
    incoming_limits: Arc<StreamLimits>,
}

impl Default for ConnectionPool {
    fn default() -> Self {
        Self {
            connections: ConnectionCache::default(),
            dial_permits: Semaphore::new(MAX_CONCURRENT_DIALS),
            incoming_shares: OnceLock::new(),
            incoming_limits: Arc::default(),
        }
    }
}

impl ConnectionPool {
    pub(super) fn register_incoming_shares(&self, shares: WeakShares) {
        assert!(self.incoming_shares.set(shares).is_ok());
    }

    async fn connect(
        &self,
        endpoint: &Endpoint,
        peer: EndpointId,
    ) -> Result<(Connection, Arc<PeerSlot>)> {
        if endpoint.is_closed() {
            bail!("Iroh endpoint is closed");
        }
        let slot = self.connections.slot(peer).await?;
        let mut cached = slot.connection.lock().await;
        if let Some(connection) = cached
            .as_ref()
            .filter(|connection| connection.close_reason().is_none())
        {
            let connection = connection.clone();
            drop(cached);
            trace_connection(&connection, true, None);
            return Ok((connection, slot));
        }
        *cached = None;
        let _permit = self
            .dial_permits
            .acquire()
            .await
            .expect("dial semaphore is never closed");
        if endpoint.is_closed() {
            bail!("Iroh endpoint is closed");
        }
        let started = Instant::now();
        let connection = timeout(CONNECT_TIMEOUT, endpoint.connect(peer, SYNCBOX_ALPN))
            .await
            .context("timed out connecting to known Iroh endpoint")?
            .context("unable to connect to known Iroh endpoint")?;
        if connection.remote_id() != peer {
            connection.close(0_u8.into(), b"unexpected peer");
            bail!("connected Iroh endpoint does not match the expected peer");
        }
        if let Some(shares) = self.incoming_shares.get() {
            let endpoint = endpoint.clone();
            let connection = connection.clone();
            let shares = shares.clone();
            let limits = Arc::clone(&self.incoming_limits);
            tokio::spawn(async move {
                if let Err(error) =
                    handle_incoming(endpoint, connection, shares, limits, true).await
                {
                    tracing::debug!(%error, "outbound chunk stream handler failed");
                }
            });
        }
        *cached = Some(connection.clone());
        drop(cached);
        trace_connection(&connection, false, Some(started.elapsed()));
        Ok((connection, slot))
    }

    pub(super) async fn maintain(&self) {
        self.connections.maintain().await;
    }

    async fn invalidate(&self, peer: EndpointId, connection: &Connection) {
        let slot = self.connections.get(peer).await;
        if let Some(slot) = slot {
            let mut cached = slot.connection.lock().await;
            if cached
                .as_ref()
                .is_some_and(|cached| cached.stable_id() == connection.stable_id())
            {
                *cached = None;
            }
        }
    }

    pub(super) async fn open_stream(
        &self,
        endpoint: &Endpoint,
        peer: EndpointId,
    ) -> Result<(SendStream, RecvStream, StreamLease, Connection)> {
        for attempt in 0..2 {
            let (connection, slot) = self.connect(endpoint, peer).await?;
            let lease = tokio::select! {
                () = endpoint.closed() => bail!("Iroh endpoint is closed"),
                lease = timeout(CONNECT_TIMEOUT, slot.lease()) => {
                    lease.context("timed out waiting for peer stream capacity")?
                }
            };
            let result = timeout(CONNECT_TIMEOUT, connection.open_bi())
                .await
                .context("timed out opening sync stream")
                .and_then(|result| result.context("unable to open sync stream"));
            match result {
                Ok((send, recv)) => return Ok((send, recv, lease, connection)),
                Err(error) => {
                    if attempt == 1 || connection.close_reason().is_none() {
                        return Err(error);
                    }
                    self.invalidate(peer, &connection).await;
                }
            }
        }
        unreachable!("stream attempts always return")
    }
}

pub(super) fn quic_transport_config() -> QuicTransportConfig {
    const MIB: u32 = 1024 * 1024;

    QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(VarInt::from_u32(
            MAX_CONNECTION_STREAMS
                + u32::try_from(MAX_INCOMING_HANDLERS).expect("chunk stream limit fits QUIC"),
        ))
        .stream_receive_window(VarInt::from_u32(8 * MIB))
        .receive_window(VarInt::from_u32(32 * MIB))
        .send_window(32 * u64::from(MIB))
        .build()
}

pub(super) async fn bind_endpoint(
    secret_key: iroh::SecretKey,
    discovery: DiscoveryMode,
) -> std::result::Result<Endpoint, iroh::endpoint::BindError> {
    let endpoint = Endpoint::builder(presets::N0)
        .clear_address_lookup()
        .address_lookup(PkarrPublisher::n0_dns().addr_filter(AddrFilter::unfiltered()))
        .address_lookup(PkarrResolver::n0_dns())
        .address_lookup(DnsAddressLookup::n0_dns())
        .transport_config(quic_transport_config())
        .secret_key(secret_key)
        .alpns(vec![SYNCBOX_ALPN.to_vec()])
        .bind()
        .await?;
    attach_local_discovery(
        &endpoint,
        std::env::var_os("SYNCBOX_DISABLE_MDNS").is_none(),
        discovery,
    );
    Ok(endpoint)
}

#[cfg(test)]
mod tests {
    use iroh::address_lookup::memory::MemoryLookup;

    use super::*;

    #[tokio::test]
    async fn closed_connections_are_replaced_on_the_next_exchange() {
        let lookup = MemoryLookup::new();
        let client = Endpoint::builder(presets::Minimal)
            .address_lookup(lookup.clone())
            .alpns(vec![SYNCBOX_ALPN.to_vec()])
            .bind()
            .await
            .unwrap();
        let server = Endpoint::builder(presets::Minimal)
            .alpns(vec![SYNCBOX_ALPN.to_vec()])
            .bind()
            .await
            .unwrap();
        lookup.add_endpoint_info(server.addr());
        let receiver = server.clone();
        let handler = tokio::spawn(async move {
            let first = receiver.accept().await.unwrap().await.unwrap();
            first.close(0_u8.into(), b"retry");
            let next = receiver.accept().await.unwrap().await.unwrap();
            let (mut send, mut recv) = next.accept_bi().await.unwrap();
            let payload = recv.read_to_end(16).await.unwrap();
            send.write_all(&payload).await.unwrap();
            send.finish().unwrap();
            let _ = send.stopped().await;
        });
        let pool = ConnectionPool::default();
        timeout(Duration::from_secs(10), async {
            pool.connect(&client, server.id())
                .await
                .unwrap()
                .0
                .closed()
                .await;
            let (mut send, mut recv, _lease, _connection) =
                pool.open_stream(&client, server.id()).await.unwrap();
            send.write_all(b"reconnected").await.unwrap();
            send.finish().unwrap();
            assert_eq!(recv.read_to_end(16).await.unwrap(), b"reconnected");
        })
        .await
        .unwrap();
        handler.await.unwrap();
        client.close().await;
        server.close().await;
    }
}
