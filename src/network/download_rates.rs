use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use iroh::EndpointId;

const RATE_EXPIRY: Duration = Duration::from_secs(90);

pub(super) struct DownloadCounter(Arc<AtomicU64>);

impl DownloadCounter {
    pub(super) fn add(&self, bytes: usize) {
        self.0.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(super) fn received(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

#[derive(Default)]
struct PeerDownloadRate {
    received: Arc<AtomicU64>,
    bytes_per_second: u64,
    last_active_rate: Option<(Instant, u64)>,
}

pub(super) struct DownloadRates {
    interval_started_at: Instant,
    peers: HashMap<EndpointId, PeerDownloadRate>,
}

impl Default for DownloadRates {
    fn default() -> Self {
        Self {
            interval_started_at: Instant::now(),
            peers: HashMap::new(),
        }
    }
}

impl DownloadRates {
    pub(super) fn counter(&mut self, peer: EndpointId) -> DownloadCounter {
        DownloadCounter(Arc::clone(&self.peers.entry(peer).or_default().received))
    }

    pub(super) fn sample(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.interval_started_at);
        if elapsed.is_zero() {
            return;
        }
        self.interval_started_at = now;
        self.peers.retain(|_, peer| {
            let (bytes, receiving) = if let Some(received) = Arc::get_mut(&mut peer.received) {
                (std::mem::take(received.get_mut()), false)
            } else {
                (peer.received.swap(0, Ordering::Relaxed), true)
            };
            let rate = u128::from(bytes) * 1_000_000_000 / elapsed.as_nanos();
            peer.bytes_per_second = u64::try_from(rate).unwrap_or(u64::MAX);
            if bytes > 0 {
                peer.last_active_rate = Some((now, peer.bytes_per_second));
            }
            receiving
                || peer
                    .last_active_rate
                    .is_some_and(|(at, _)| now.saturating_duration_since(at) < RATE_EXPIRY)
        });
    }

    pub(super) fn recent_speed(&self, peer: &EndpointId) -> u64 {
        self.peers
            .get(peer)
            .and_then(|rate| rate.last_active_rate)
            .filter(|(at, _)| at.elapsed() < RATE_EXPIRY)
            .map_or(0, |(_, speed)| speed)
    }

    pub(super) fn bytes_per_second(&self, peer: &EndpointId) -> u64 {
        self.peers.get(peer).map_or(0, |rate| rate.bytes_per_second)
    }
}
