use std::{
    collections::HashSet,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use iroh::{
    Endpoint, EndpointAddr, RelayMode, TransportAddr,
    endpoint::{Connection, Path as IrohPath, presets},
};
use tokio::{task::JoinSet, time::timeout};
use tracing::debug;

use crate::types::ShareConfig;

use super::{
    super::{HANDSHAKE_TIMEOUT, SYNCBOX_ALPN},
    protocol::{BatchId, ChunkStream},
};

const MAX_DIRECT_ADDRS: usize = 16;
const MAX_DIRECT_PATHS: usize = 6;
const DIRECT_DIAL_TIMEOUT: Duration = Duration::from_secs(2);

pub(in crate::network) fn validate_direct_addrs(addrs: &[SocketAddr]) -> Result<()> {
    ensure!(addrs.len() <= MAX_DIRECT_ADDRS, "too many direct addresses");
    ensure!(addrs.iter().all(usable_addr), "invalid direct address");
    Ok(())
}

fn usable_addr(addr: &SocketAddr) -> bool {
    let ip = addr.ip().to_canonical();
    addr.port() != 0 && !ip.is_unspecified() && !ip.is_multicast() && ip != Ipv4Addr::BROADCAST
}

pub(in crate::network) fn direct_addrs(endpoint: &Endpoint) -> Vec<SocketAddr> {
    let mut seen = HashSet::new();
    endpoint
        .addr()
        .ip_addrs()
        .copied()
        .filter(|addr| usable_addr(addr) && (cfg!(test) || !addr.ip().is_loopback()))
        .filter(|&addr| seen.insert(addr))
        .take(MAX_DIRECT_ADDRS)
        .collect()
}

pub(super) struct PathPool {
    pub(super) paths: Vec<Option<Path>>,
    pub(super) dialing: JoinSet<(usize, Result<Path>)>,
}

impl PathPool {
    pub(super) fn new(
        endpoint: &Endpoint,
        main: &Connection,
        addrs: &[SocketAddr],
        config: &Arc<ShareConfig>,
        id: BatchId,
    ) -> Self {
        let local = endpoint.id();
        let mut paths = vec![Some(Path {
            local,
            connection: main.clone(),
            direct: None,
            idle: Vec::new(),
        })];
        let mut dialing = JoinSet::new();
        let peer = main.remote_id();
        let main_paths = main.paths();
        let main_addr = (main_paths.len() == 1)
            .then(|| selected_addr(main))
            .flatten();
        let mut seen = HashSet::new();
        for addr in addrs
            .iter()
            .copied()
            .filter(|addr| {
                (cfg!(test) || !addr.ip().is_loopback())
                    && main_addr != Some(*addr)
                    && seen.insert(*addr)
            })
            .take(MAX_DIRECT_PATHS)
        {
            let index = paths.len();
            paths.push(None);
            let secret = endpoint.secret_key().clone();
            let config = Arc::clone(config);
            dialing.spawn(async move {
                let result = async {
                    let (direct, connection) = timeout(DIRECT_DIAL_TIMEOUT, async {
                        let bind = if addr.is_ipv4() {
                            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
                        } else {
                            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
                        };
                        let endpoint = Endpoint::builder(presets::Minimal)
                            .clear_ip_transports().bind_addr(bind)?
                            .relay_mode(RelayMode::Disabled)
                            .secret_key(secret).alpns(vec![SYNCBOX_ALPN.to_vec()])
                            .bind().await?;
                        let direct = DirectEndpoint { endpoint: Some(endpoint), addr };
                        let connection = direct.endpoint.as_ref().expect("direct endpoint is bound")
                            .connect(EndpointAddr::new(peer).with_ip_addr(addr), SYNCBOX_ALPN).await?;
                        Ok::<_, anyhow::Error>((direct, connection))
                    }).await.context("direct chunk path dial timed out")??;
                    ensure!(connection.remote_id() == peer, "unexpected peer on direct chunk path");
                    let stream = open_chunk_stream(&connection, &config, local, id).await?;
                    validate_path(&connection, Some(addr))?;
                    Ok(Path { local, connection, direct: Some(direct), idle: vec![stream] })
                }.await;
                debug!(path_id = index, direct_addr = %addr, connected = result.is_ok(), "direct chunk path dial finished");
                (index, result)
            });
        }
        Self { paths, dialing }
    }
}

pub(super) struct Path {
    pub(super) local: iroh::EndpointId,
    pub(super) connection: Connection,
    pub(super) idle: Vec<ChunkStream>,
    direct: Option<DirectEndpoint>,
}

impl Path {
    pub(super) fn addr(&self) -> Option<SocketAddr> {
        self.direct.as_ref().map(|direct| direct.addr)
    }

    pub(super) fn trim_idle(&mut self, limit: usize, closing: &mut JoinSet<()>) {
        while self.idle.len() > limit {
            let stream = self.idle.pop().expect("idle stream is available");
            closing.spawn(stream.finish());
        }
    }
}

struct DirectEndpoint {
    endpoint: Option<Endpoint>,
    addr: SocketAddr,
}

impl Drop for DirectEndpoint {
    fn drop(&mut self) {
        if let Some(endpoint) = self.endpoint.take() {
            tokio::spawn(async move { endpoint.close().await });
        }
    }
}

pub(super) async fn open_chunk_stream(
    connection: &Connection,
    config: &ShareConfig,
    local: iroh::EndpointId,
    id: BatchId,
) -> Result<ChunkStream> {
    timeout(
        HANDSHAKE_TIMEOUT,
        ChunkStream::open(connection, config, local, id),
    )
    .await
    .context("chunk stream authentication timed out")?
}

pub(super) fn validate_path(connection: &Connection, addr: Option<SocketAddr>) -> Result<()> {
    if let Some(addr) = addr {
        ensure!(
            selected_addr(connection) == Some(addr),
            "direct chunk connection changed its selected path"
        );
    }
    Ok(())
}

fn selected_addr(connection: &Connection) -> Option<SocketAddr> {
    match connection
        .paths()
        .iter()
        .find(IrohPath::is_selected)?
        .remote_addr()
    {
        TransportAddr::Ip(addr) => Some(*addr),
        _ => None,
    }
}

pub(super) fn rtt(connection: &Connection) -> Duration {
    connection
        .paths()
        .iter()
        .find(IrohPath::is_selected)
        .map_or(Duration::ZERO, |path| path.rtt())
}
