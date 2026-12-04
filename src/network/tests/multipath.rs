use std::net::{Ipv4Addr, Ipv6Addr};

use iroh::{EndpointAddr, address_lookup::memory::MemoryLookup, endpoint::presets};

use super::*;
use crate::{app::App, identity, network::causal::scan_locked};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_upload_and_download_use_multiple_paths() {
    bidirectional_sync(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn causal_object_exchange_uses_multiple_paths() {
    bidirectional_sync(true).await;
}

async fn bidirectional_sync(causal: bool) {
    let peers = Peers::new(causal).await;
    let [owner, joiner] = &peers.shares;
    let [owner_root, joiner_root] = peers
        .shares
        .each_ref()
        .map(|share| share.local_root().unwrap());
    let mut down = vec![0x5a; 16 * 1024 * 1024];
    let mut up = vec![0xa5; down.len()];
    for (index, dst) in down.chunks_mut(256 * 1024).enumerate() {
        dst[..8].copy_from_slice(&(index as u64).to_be_bytes());
    }
    for (index, dst) in up.chunks_mut(256 * 1024).enumerate() {
        dst[..8].copy_from_slice(&(index as u64).to_be_bytes());
    }
    fs::write(owner_root.join("download"), &down).unwrap();
    fs::write(owner_root.join("empty"), []).unwrap();
    fs::write(joiner_root.join("upload"), &up).unwrap();
    for share in [owner, joiner] {
        if causal {
            scan_locked(share).unwrap();
        } else {
            scan_and_save(share, &share.config().unwrap()).unwrap();
        }
    }
    let down_hash = hex::encode(Sha256::digest(&down));
    let partial_name = if causal { &down_hash } else { "download" };
    let partial = partial_path(joiner, partial_name, &down_hash);
    fs::write(&partial, &down[..350_001]).unwrap();

    joiner.chunk_path_reports.lock().unwrap().clear();
    peers.sync().await.unwrap();

    for (path, expected) in [
        (owner_root.join("upload"), up),
        (joiner_root.join("download"), down),
    ] {
        let actual = fs::read(path).unwrap();
        assert_eq!(Sha256::digest(&actual), Sha256::digest(&expected));
        assert_eq!(actual, expected);
    }
    assert_eq!(fs::read(joiner_root.join("empty")).unwrap(), [] as [u8; 0]);
    assert!(!partial.exists());
    let batches = std::mem::take(&mut *joiner.chunk_path_reports.lock().unwrap());
    assert_eq!(batches.len(), if causal { 1 } else { 2 }, "{batches:?}");
    assert_eq!(batches.last().unwrap().iter().sum::<u64>(), 63);
    for batch in batches {
        let (main, direct) = batch.split_first().unwrap();
        assert!(*main > 0, "main path did not transfer chunks: {batch:?}");
        assert!(
            direct.iter().any(|&chunks| chunks > 0),
            "direct path did not transfer chunks: {batch:?}"
        );
    }
    peers.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corrupt_resume_is_not_installed_and_can_be_retried() {
    let peers = Peers::new(false).await;
    let [owner, joiner] = &peers.shares;
    let source = owner.local_root().unwrap().join("file");
    let target = joiner.local_root().unwrap().join("file");
    let payload = vec![0xf0; 4 * 256 * 1024];
    let hash = hex::encode(Sha256::digest(&payload));
    fs::write(&source, &payload).unwrap();
    scan_and_save(owner, &owner.config().unwrap()).unwrap();
    let partial = partial_path(joiner, "file", &hash);
    fs::write(&partial, [0; 73]).unwrap();

    let Err(error) = peers.sync().await else {
        panic!("corrupt resume was accepted")
    };
    assert_eq!(
        error.to_string(),
        "transfer partial hash does not match its manifest for file"
    );
    assert!(!target.exists());
    assert!(!partial.exists());
    peers.sync().await.unwrap();
    assert_eq!(fs::read(&target).unwrap(), payload);
    peers.close().await;
}

pub(super) struct Peers {
    endpoints: [Endpoint; 2],
    pub(super) shares: [Arc<ActiveShare>; 2],
    handlers: [tokio::task::JoinHandle<()>; 2],
    _locks: [fs::File; 2],
    temp: TempDir,
}

impl Peers {
    pub(super) async fn new(causal: bool) -> Self {
        let temp = TempDir::new().unwrap();
        let owner_root = temp.path().join("owner");
        let joiner_root = temp.path().join("joiner");
        fs::create_dir(&owner_root).unwrap();
        fs::write(owner_root.join("baseline"), b"baseline").unwrap();
        let owner = App::with_paths(DataPaths::from_root(temp.path().join("owner-state")));
        let joiner = App::with_paths(DataPaths::from_root(temp.path().join("joiner-state")));
        let registration = if causal {
            owner.init(&owner_root, None)
        } else {
            owner.init_legacy(&owner_root, None)
        }
        .unwrap();
        joiner
            .register_join(&registration.ticket, &joiner_root)
            .unwrap();
        let peers = Self::start(temp, registration.share_id, causal).await;
        peers.sync().await.unwrap();
        peers
    }

    pub(super) async fn restart_migrated(self) -> Self {
        let share_id = self.shares[0].share_id;
        let temp = self.stop().await;
        Self::start(temp, share_id, true).await
    }

    async fn start(temp: TempDir, share_id: ShareId, migrate_legacy: bool) -> Self {
        let lookup = MemoryLookup::new();
        let mut nodes = Vec::new();
        for name in ["owner-state", "joiner-state"] {
            let paths = DataPaths::from_root(temp.path().join(name));
            let key = identity::load_existing(&paths)
                .unwrap()
                .unwrap()
                .secret_key();
            let ep = Endpoint::builder(presets::Minimal)
                .clear_ip_transports()
                .bind_addr((Ipv4Addr::LOCALHOST, 0))
                .unwrap()
                .bind_addr((Ipv6Addr::LOCALHOST, 0))
                .unwrap()
                .secret_key(key)
                .address_lookup(lookup.clone())
                .alpns(vec![SYNCBOX_ALPN.to_vec()])
                .bind()
                .await
                .unwrap();
            let addr = ep
                .addr()
                .ip_addrs()
                .copied()
                .find(std::net::SocketAddr::is_ipv4)
                .unwrap();
            lookup.add_endpoint_info(EndpointAddr::new(ep.id()).with_ip_addr(addr));
            let lock = paths.acquire_share_lock(share_id).unwrap();
            let registry = if migrate_legacy {
                load_registry(&paths, ep.id(), &[share_id])
            } else {
                load_registered_shares(&paths, ep.id(), &[share_id], false)
            }
            .unwrap();
            let share = registry.get(share_id).unwrap();
            let handler = spawn_accept_loop(ep.clone(), registry);
            nodes.push((ep, share, handler, lock));
        }
        let [
            (owner_ep, owner_share, owner_handler, owner_lock),
            (joiner_ep, joiner_share, joiner_handler, joiner_lock),
        ] = nodes.try_into().ok().unwrap();
        Self {
            endpoints: [owner_ep, joiner_ep],
            shares: [owner_share, joiner_share],
            handlers: [owner_handler, joiner_handler],
            _locks: [owner_lock, joiner_lock],
            temp,
        }
    }

    pub(super) async fn sync(&self) -> anyhow::Result<PeerSyncOutcome> {
        timeout(
            Duration::from_secs(60),
            sync_with_peer(&self.endpoints[1], &self.shares[1], self.endpoints[0].id()),
        )
        .await
        .unwrap()
    }

    pub(super) async fn close(self) {
        drop(self.stop().await);
    }

    async fn stop(self) -> TempDir {
        for endpoint in self.endpoints {
            endpoint.close().await;
        }
        for handler in self.handlers {
            handler.await.unwrap();
        }
        self.temp
    }
}
