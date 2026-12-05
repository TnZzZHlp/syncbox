use std::net::{Ipv4Addr, Ipv6Addr};

use iroh::{EndpointAddr, address_lookup::memory::MemoryLookup, endpoint::presets};

use super::*;
use crate::{app::App, identity, network::causal::scan_locked};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn causal_object_exchange_uses_multiple_paths() {
    let peers = Peers::new().await;
    let [owner, joiner] = &peers.shares;
    let [owner_root, joiner_root] = peers
        .shares
        .each_ref()
        .map(|share| share.local_root().unwrap());
    let mut down = vec![0x5a; 8 * 1024 * 1024];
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
        scan_locked(share).unwrap();
    }
    let down_hash = hex::encode(Sha256::digest(&down));
    let partial = partial_path(joiner, &down_hash, &down_hash);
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
    assert_eq!(batches.len(), 1, "{batches:?}");
    assert_eq!(batches.last().unwrap().iter().sum::<u64>(), 31);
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
async fn small_download_uses_only_the_control_connection() {
    let peers = Peers::new().await;
    let owner = &peers.shares[0];
    fs::write(owner.local_root().unwrap().join("tiny"), b"content").unwrap();
    scan_locked(owner).unwrap();
    let joiner = &peers.shares[1];
    joiner.chunk_path_reports.lock().unwrap().clear();
    peers.sync().await.unwrap();
    joiner.downloads.drain_tasks().await;
    assert_eq!(*joiner.chunk_path_reports.lock().unwrap(), [vec![1]]);
    peers.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corrupt_resume_is_not_installed_and_can_be_retried() {
    let peers = Peers::new().await;
    let [owner, joiner] = &peers.shares;
    let source = owner.local_root().unwrap().join("file");
    let target = joiner.local_root().unwrap().join("file");
    let payload = vec![0xf0; 4 * 256 * 1024];
    let hash = hex::encode(Sha256::digest(&payload));
    fs::write(&source, &payload).unwrap();
    scan_locked(owner).unwrap();
    let partial = partial_path(joiner, &hash, &hash);
    fs::write(&partial, [0; 73]).unwrap();

    let Err(error) = peers.sync().await else {
        panic!("corrupt resume was accepted")
    };
    assert_eq!(
        error.to_string(),
        format!("transfer partial hash does not match its manifest for {hash}")
    );
    assert!(!target.exists());
    assert!(!partial.exists());
    peers.sync().await.unwrap();
    assert_eq!(fs::read(&target).unwrap(), payload);
    peers.close().await;
}

const CHUNK: usize = 256 * 1024;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn modified_object_requests_only_changed_chunks() {
    check_delta(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corrupt_delta_base_retries_the_full_object() {
    check_delta(true).await;
}

async fn check_delta(corrupt_base: bool) {
    let peers = Peers::new().await;
    let [owner, joiner] = &peers.shares;
    let source = owner.local_root().unwrap().join("delta");
    let target = joiner.local_root().unwrap().join("delta");
    let mut data = vec![0x5a; 16 * CHUNK];
    let base = hex::encode(Sha256::digest(&data));
    fs::write(&source, &data).unwrap();
    scan_locked(owner).unwrap();
    peers.sync().await.unwrap();
    joiner.downloads.drain_tasks().await;
    joiner.chunk_path_reports.lock().unwrap().clear();
    if corrupt_base {
        let path = joiner.paths.object_path(joiner.share_id, &base).unwrap();
        data[0] ^= 1;
        fs::write(path, &data).unwrap();
        data[0] ^= 1;
    }
    data[8 * CHUNK..9 * CHUNK].fill(0x21);
    fs::write(&source, &data).unwrap();
    scan_locked(owner).unwrap();
    peers.sync().await.unwrap();
    assert_eq!(fs::read(&target).unwrap(), data);
    let chunks = joiner
        .chunk_path_reports
        .lock()
        .unwrap()
        .iter()
        .flatten()
        .sum::<u64>();
    assert_eq!(chunks, if corrupt_base { 17 } else { 1 });
    peers.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fast_peer_finishes_the_slow_peers_batch() {
    let peers = Peers::<3>::create().await;
    let payload = vec![0x12; 32 * CHUNK];
    let hash = peers.publish("shared", &payload).await;
    let joiner = &peers.shares[1];
    let partial = partial_path(joiner, &hash, &hash);
    let slow = Arc::new(tokio::sync::Semaphore::new(1));
    *peers.shares[0].chunk_read_budget.lock().unwrap() = Some(Arc::clone(&slow));
    let fast = async {
        wait_for_prefix(&partial, CHUNK).await;
        timeout(Duration::from_secs(10), peers.exchange(1, 2))
            .await
            .unwrap()
            .unwrap();
    };

    let (slow_result, ()) = tokio::join!(peers.exchange(1, 0), fast);
    slow_result.unwrap();
    assert_eq!(
        fs::read(joiner.local_root().unwrap().join("shared")).unwrap(),
        payload
    );
    let mut counts: Vec<_> = joiner
        .chunk_path_reports
        .lock()
        .unwrap()
        .iter()
        .map(|paths| paths.iter().sum::<u64>())
        .collect();
    counts.sort_unstable();
    assert_eq!(counts, [1, 31]);
    peers.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn surviving_peer_takes_over_an_in_flight_batch() {
    let peers = Peers::<3>::create().await;
    let payload = vec![0x34; 12 * CHUNK];
    let hash = peers.publish("handoff", &payload).await;
    let joiner = &peers.shares[1];
    let partial = partial_path(joiner, &hash, &hash);
    let primary = Arc::new(tokio::sync::Semaphore::new(6));
    let backup = Arc::new(tokio::sync::Semaphore::new(1));
    *peers.shares[0].chunk_read_budget.lock().unwrap() = Some(Arc::clone(&primary));
    *peers.shares[2].chunk_read_budget.lock().unwrap() = Some(Arc::clone(&backup));
    let takeover = async {
        wait_for_prefix(&partial, 6 * CHUNK).await;
        let received = joiner.download_counter(peers.endpoints[2].id()).unwrap();
        let disconnect = async {
            timeout(Duration::from_secs(10), async {
                while received.received() == 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
            peers.endpoints[0].close().await;
            primary.close();
            backup.add_permits(12);
        };
        let (result, ()) = tokio::join!(peers.exchange(1, 2), disconnect);
        result.unwrap();
    };

    let (primary_result, ()) = tokio::join!(peers.exchange(1, 0), takeover);
    assert!(primary_result.is_err());
    let object = joiner.paths.object_path(joiner.share_id, &hash).unwrap();
    assert_eq!(fs::read(object).unwrap(), payload);
    assert!(!partial.exists());
    peers.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_batches_install_shared_and_exclusive_objects_without_staging_conflicts() {
    let peers = Peers::<3>::create().await;
    let owner = &peers.shares[0];
    let third = &peers.shares[2];
    let joiner = &peers.shares[1];
    let mut files = Vec::new();
    for index in 1..=20 {
        let name = format!("shared-{index}");
        let data = vec![index; CHUNK + 83];
        fs::write(owner.local_root().unwrap().join(&name), &data).unwrap();
        files.push((name, data));
    }
    scan_locked(owner).unwrap();
    peers.exchange(2, 0).await.unwrap();
    for (source, name, byte) in [(owner, "owner-only", 0xa0), (third, "third-only", 0xb0)] {
        let data = vec![byte; 4 * CHUNK];
        fs::write(source.local_root().unwrap().join(name), &data).unwrap();
        scan_locked(source).unwrap();
        files.push((name.to_owned(), data));
    }

    let (from_owner, from_third) = tokio::join!(peers.exchange(1, 0), peers.exchange(1, 2));
    from_owner.unwrap();
    from_third.unwrap();
    for (name, data) in files {
        let hash = hex::encode(Sha256::digest(&data));
        assert_eq!(
            fs::read(joiner.local_root().unwrap().join(name)).unwrap(),
            data
        );
        assert_eq!(
            fs::read(joiner.paths.object_path(joiner.share_id, &hash).unwrap()).unwrap(),
            data
        );
        let partial = partial_path(joiner, &hash, &hash);
        assert!(!partial.exists());
        assert!(!partial.with_extension("ranges").exists());
    }
    peers.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn corrupt_multisource_resume_restarts_with_a_fresh_single_source_grant() {
    let peers = Peers::<3>::create().await;
    let payload = vec![0x56; 12 * CHUNK];
    let hash = peers.publish("recover", &payload).await;
    let owner = &peers.shares[0];
    let joiner = &peers.shares[1];
    let partial = partial_path(joiner, &hash, &hash);
    let bad = owner.paths.object_path(owner.share_id, &hash).unwrap();
    fs::write(bad, vec![0xaa; payload.len()]).unwrap();
    fs::write(&partial, &payload[..73]).unwrap();
    let budget = Arc::new(tokio::sync::Semaphore::new(1));
    *owner.chunk_read_budget.lock().unwrap() = Some(Arc::clone(&budget));

    let clean = async {
        wait_for_prefix(&partial, CHUNK + 73).await;
        let received = joiner.download_counter(peers.endpoints[2].id()).unwrap();
        let unblock = async {
            timeout(Duration::from_secs(10), async {
                while received.received() == 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
            budget.add_permits(64);
        };
        tokio::join!(peers.exchange(1, 2), unblock).0
    };
    let (_corrupt_result, clean_result) = tokio::join!(peers.exchange(1, 0), clean);
    clean_result.unwrap();
    assert_eq!(
        fs::read(joiner.local_root().unwrap().join("recover")).unwrap(),
        payload
    );
    assert!(!partial.exists());
    assert!(!partial.with_extension("ranges").exists());
    peers.close().await;
}

async fn wait_for_prefix(path: &Path, minimum: usize) {
    timeout(Duration::from_secs(10), async {
        while fs::metadata(path).map_or(true, |metadata| metadata.len() < minimum as u64) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
}

pub(super) struct Peers<const N: usize = 2> {
    endpoints: [Endpoint; N],
    pub(super) shares: [Arc<ActiveShare>; N],
    handlers: [tokio::task::JoinHandle<()>; N],
    _locks: [fs::File; N],
    temp: TempDir,
}

impl Peers<2> {
    pub(super) async fn new() -> Self {
        Self::create().await
    }

    pub(super) async fn sync(&self) -> anyhow::Result<PeerSyncOutcome> {
        self.exchange(1, 0).await
    }

    pub(super) async fn restart_migrated(self, creator_available: bool) -> Self {
        let share_id = self.shares[0].share_id;
        let retired = SecretKey::generate().public().to_string();
        let temp = self.stop().await;
        for (name, managed) in [("owner-state", true), ("joiner-state", false)] {
            let paths = DataPaths::from_root(temp.path().join(name));
            let path = paths.share_config(share_id);
            let mut config: serde_json::Value =
                serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            config["causal"] = false.into();
            config["managed"] = managed.into();
            if !creator_available {
                config["initial_peers"] = serde_json::json!([retired]);
            }
            fs::write(path, serde_json::to_vec(&config).unwrap()).unwrap();
            let manifest = paths.load_manifest(share_id).unwrap();
            fs::write(
                paths.share_dir(share_id).join("manifest.json"),
                serde_json::to_vec(&manifest).unwrap(),
            )
            .unwrap();
            fs::remove_file(paths.share_database(share_id)).unwrap();
            fs::remove_dir_all(paths.share_dir(share_id).join("objects")).unwrap();
        }
        Self::start(temp, share_id).await
    }
}

impl Peers<3> {
    async fn publish(&self, name: &str, data: &[u8]) -> String {
        let owner = &self.shares[0];
        fs::write(owner.local_root().unwrap().join(name), data).unwrap();
        scan_locked(owner).unwrap();
        self.exchange(2, 0).await.unwrap();
        self.shares[1].chunk_path_reports.lock().unwrap().clear();
        hex::encode(Sha256::digest(data))
    }
}

impl<const N: usize> Peers<N> {
    async fn create() -> Self {
        let temp = TempDir::new().unwrap();
        let owner_root = temp.path().join("owner");
        fs::create_dir(&owner_root).unwrap();
        fs::write(owner_root.join("baseline"), b"baseline").unwrap();
        let owner = App::with_paths(DataPaths::from_root(temp.path().join("owner-state")));
        let registration = owner.init(&owner_root, None).unwrap();
        for name in ["joiner", "third"].into_iter().take(N - 1) {
            let joiner = App::with_paths(DataPaths::from_root(
                temp.path().join(format!("{name}-state")),
            ));
            joiner
                .register_join(&registration.ticket, &temp.path().join(name))
                .unwrap();
        }
        let peers = Self::start(temp, registration.share_id).await;
        for joiner in 1..N {
            peers.exchange(joiner, 0).await.unwrap();
        }
        peers
    }

    async fn start(temp: TempDir, share_id: ShareId) -> Self {
        let lookup = MemoryLookup::new();
        let mut nodes = Vec::new();
        for name in ["owner-state", "joiner-state", "third-state"]
            .into_iter()
            .take(N)
        {
            let paths = DataPaths::from_root(temp.path().join(name));
            let key = identity::load_existing(&paths)
                .unwrap()
                .unwrap()
                .secret_key();
            let builder = Endpoint::builder(presets::Minimal)
                .clear_ip_transports()
                .bind_addr((Ipv4Addr::LOCALHOST, 0))
                .unwrap();
            let builder = if N == 2 {
                builder.bind_addr((Ipv6Addr::LOCALHOST, 0)).unwrap()
            } else {
                builder
            };
            let ep = builder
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
            let registry = load_registry(&paths, ep.id(), &[share_id]).unwrap();
            let share = registry.get(share_id).unwrap();
            let handler = spawn_accept_loop(ep.clone(), registry);
            nodes.push((ep, share, handler, lock));
        }
        let mut endpoints = Vec::new();
        let mut shares = Vec::new();
        let mut handlers = Vec::new();
        let mut locks = Vec::new();
        for (endpoint, share, handler, lock) in nodes {
            endpoints.push(endpoint);
            shares.push(share);
            handlers.push(handler);
            locks.push(lock);
        }
        Self {
            endpoints: endpoints.try_into().ok().unwrap(),
            shares: shares.try_into().ok().unwrap(),
            handlers: handlers.try_into().ok().unwrap(),
            _locks: locks.try_into().ok().unwrap(),
            temp,
        }
    }

    async fn exchange(&self, receiver: usize, source: usize) -> anyhow::Result<PeerSyncOutcome> {
        timeout(
            Duration::from_secs(60),
            sync_with_peer(
                &self.endpoints[receiver],
                &self.shares[receiver],
                self.endpoints[source].id(),
            ),
        )
        .await
        .unwrap()
    }

    pub(super) async fn close(self) {
        drop(self.stop().await);
    }

    async fn stop(self) -> TempDir {
        for share in &self.shares {
            if let Some(budget) = share.chunk_read_budget.lock().unwrap().as_ref() {
                budget.close();
            }
        }
        for endpoint in self.endpoints {
            endpoint.close().await;
        }
        for handler in self.handlers {
            handler.await.unwrap();
        }
        for share in &self.shares {
            share.downloads.drain().await;
        }
        self.temp
    }
}
