use std::{cmp::Ordering, collections::BTreeSet, fmt, net::SocketAddr, str::FromStr};

use anyhow::{Context, Result, anyhow, bail};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use iroh::{EndpointId, RelayUrl};
use rand::RngExt as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

mod file_stamp;
pub(crate) use file_stamp::FileStamp;

const MIN_BINARY_SEARCH_PEERS: usize = 64;
const KNOWN_PEERS_FORMAT_VERSION: u16 = 2;
pub(crate) const MAX_KNOWN_PEERS: usize = 256;
const PEER_EXPIRY_MS: u64 = 30 * 24 * 60 * 60 * 1000;

pub const FORMAT_VERSION: u16 = 1;
pub const PROTOCOL_VERSION: u16 = 10;
/// `ShareTickets` only carry credentials and peer addresses. Their version remains stable across
/// wire-protocol upgrades so an existing ticket can still be used after both peers upgrade.
pub const TICKET_PROTOCOL_VERSION: u16 = 1;
pub(crate) const CAUSAL_TICKET_VERSION: u16 = 2;

#[derive(Clone, Copy, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct ShareId(pub [u8; 32]);

impl ShareId {
    pub const HEX_LENGTH: usize = 64;

    pub fn random() -> Self {
        Self(rand::rng().random())
    }

    pub fn parse(value: &str) -> Result<Self> {
        if value.len() != Self::HEX_LENGTH
            || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
            || value.bytes().any(|byte| byte.is_ascii_uppercase())
        {
            bail!("share ID must be 64 lowercase hexadecimal characters");
        }
        let decoded = hex::decode(value).context("invalid share ID")?;
        let bytes: [u8; 32] = decoded
            .try_into()
            .map_err(|_| anyhow!("share ID has an invalid length"))?;
        Ok(Self(bytes))
    }

    pub fn matches_prefix(&self, value: &str) -> bool {
        !value.is_empty()
            && value.len() <= Self::HEX_LENGTH
            && value.bytes().all(|byte| byte.is_ascii_hexdigit())
            && self.to_string().starts_with(value)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub(crate) fn hex_bytes(self) -> [u8; Self::HEX_LENGTH] {
        let mut bytes = [0_u8; Self::HEX_LENGTH];
        hex::encode_to_slice(self.0, &mut bytes).expect("share ID encodes to 64 hexadecimal bytes");
        bytes
    }
}

impl fmt::Display for ShareId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bytes = self.hex_bytes();
        formatter.write_str(std::str::from_utf8(&bytes).expect("hexadecimal encoding is ASCII"))
    }
}

impl fmt::Debug for ShareId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, formatter)
    }
}

impl Serialize for ShareId {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let bytes = self.hex_bytes();
        serializer
            .serialize_str(std::str::from_utf8(&bytes).expect("hexadecimal encoding is ASCII"))
    }
}

impl<'de> Deserialize<'de> for ShareId {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).map_err(de::Error::custom)
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct ShareSecret([u8; 32]);

impl ShareSecret {
    pub fn random() -> Self {
        Self(rand::rng().random())
    }

    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn parse_encoded(value: &str) -> Result<Self> {
        if value.len() != 43
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            bail!("share secret has an invalid encoding");
        }
        let decoded = URL_SAFE_NO_PAD
            .decode(value)
            .map_err(|_| anyhow!("share secret has an invalid encoding"))?;
        let bytes: [u8; 32] = decoded
            .try_into()
            .map_err(|_| anyhow!("share secret has an invalid length"))?;
        if URL_SAFE_NO_PAD.encode(bytes) != value {
            bail!("share secret must use canonical base64url encoding");
        }
        Ok(Self(bytes))
    }

    pub fn encoded(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }
}

impl fmt::Debug for ShareSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ShareSecret(REDACTED)")
    }
}

impl Serialize for ShareSecret {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.encoded())
    }
}

impl<'de> Deserialize<'de> for ShareSecret {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::parse_encoded(&value).map_err(de::Error::custom)
    }
}

#[derive(Clone, Debug)]
pub struct ShareIdentity {
    pub share_id: ShareId,
    pub share_secret: ShareSecret,
}

impl ShareIdentity {
    pub fn random() -> Self {
        Self {
            share_id: ShareId::random(),
            share_secret: ShareSecret::random(),
        }
    }
}

pub fn endpoint_id_string(endpoint_id: &EndpointId) -> String {
    endpoint_id.to_string()
}

pub fn parse_endpoint_id(value: &str) -> Result<EndpointId> {
    let endpoint_id =
        EndpointId::from_str(value).map_err(|_| anyhow!("invalid Iroh endpoint ID"))?;
    if endpoint_id.to_string() != value {
        bail!("endpoint ID must use canonical lowercase hexadecimal encoding");
    }
    Ok(endpoint_id)
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareConfig {
    pub format_version: u16,
    pub share_id: ShareId,
    pub share_secret: ShareSecret,
    pub name: String,
    pub local_directory: String,
    pub created_at_ms: u64,
    pub initial_peers: Vec<String>,
    #[serde(default)]
    pub initial_sync_complete: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub managed: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub causal: bool,
}

impl ShareConfig {
    pub fn validate(&self, expected_share_id: ShareId) -> Result<()> {
        if self.format_version != FORMAT_VERSION {
            bail!(
                "unsupported share config format version {}",
                self.format_version
            );
        }
        if self.share_id != expected_share_id {
            bail!("share config ID does not match its directory");
        }
        if self.managed && self.causal {
            bail!("causal shares do not use fixed maintenance rosters");
        }
        validate_share_name(&self.name)?;
        if self.local_directory.is_empty() {
            bail!("share config has an empty local directory");
        }
        if self.initial_peers.len() > 64 {
            bail!("share config has too many initial peers");
        }
        for peer in &self.initial_peers {
            parse_endpoint_id(peer).context("share config contains an invalid initial peer")?;
        }
        Ok(())
    }
}

pub fn validate_share_name(value: &str) -> Result<()> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        bail!("share name must contain between 1 and 256 characters");
    }
    if trimmed != value {
        bail!("share name must not start or end with whitespace");
    }
    if value.chars().any(char::is_control) {
        bail!("share name must not contain control characters");
    }
    Ok(())
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnownPeers {
    pub format_version: u16,
    pub peers: Vec<PeerRecord>,
}

impl KnownPeers {
    pub const fn empty() -> Self {
        Self {
            format_version: KNOWN_PEERS_FORMAT_VERSION,
            peers: Vec::new(),
        }
    }

    pub(crate) fn upgrade_observations(&mut self) {
        if self.format_version == FORMAT_VERSION {
            for peer in &mut self.peers {
                if let Some(seen) = peer.last_seen_at_ms.take() {
                    peer.added_at_ms = peer.added_at_ms.max(seen);
                }
            }
            self.format_version = KNOWN_PEERS_FORMAT_VERSION;
        }
    }

    pub fn validate(&self) -> Result<()> {
        self.visit_endpoint_ids(|_| {})
    }

    fn visit_endpoint_ids(&self, mut visit: impl FnMut(EndpointId)) -> Result<()> {
        if !matches!(
            self.format_version,
            FORMAT_VERSION | KNOWN_PEERS_FORMAT_VERSION
        ) {
            bail!(
                "unsupported known peers format version {}",
                self.format_version
            );
        }
        if self.peers.len() > MAX_KNOWN_PEERS {
            bail!("known peers list exceeds its maximum size");
        }
        let mut seen = BTreeSet::new();
        for peer in &self.peers {
            let endpoint_id = parse_endpoint_id(&peer.endpoint_id)
                .context("known peers contains an invalid endpoint ID")?;
            if !seen.insert(&peer.endpoint_id) {
                bail!("known peers list contains a duplicate endpoint ID");
            }
            visit(endpoint_id);
        }
        Ok(())
    }

    pub fn endpoint_ids(&self) -> Result<Vec<EndpointId>> {
        let mut endpoint_ids = Vec::with_capacity(self.peers.len().min(MAX_KNOWN_PEERS));
        self.visit_endpoint_ids(|endpoint_id| endpoint_ids.push(endpoint_id))?;
        Ok(endpoint_ids)
    }

    pub fn add_or_touch(&mut self, endpoint_id: &EndpointId, now_ms: u64) {
        if self.add_or_touch_unsorted(endpoint_id, now_ms, 0) {
            self.peers
                .sort_by(|left, right| left.endpoint_id.cmp(&right.endpoint_id));
        }
    }

    fn add_or_touch_unsorted(
        &mut self,
        endpoint_id: &EndpointId,
        now_ms: u64,
        sorted_prefix: usize,
    ) -> bool {
        let value = endpoint_id_string(endpoint_id);
        let existing = if sorted_prefix == 0 {
            self.peers.iter_mut().find(|peer| peer.endpoint_id == value)
        } else {
            let (sorted, appended) = self.peers.split_at_mut(sorted_prefix);
            sorted
                .binary_search_by(|peer| peer.endpoint_id.cmp(&value))
                .map_or_else(
                    |_| appended.iter_mut().find(|peer| peer.endpoint_id == value),
                    |index| Some(&mut sorted[index]),
                )
        };
        if let Some(existing) = existing {
            existing.last_seen_at_ms = Some(now_ms);
            return false;
        }
        self.peers.push(PeerRecord {
            endpoint_id: value,
            added_at_ms: now_ms,
            last_seen_at_ms: Some(now_ms),
        });
        true
    }

    pub(crate) fn add_candidates<'a>(
        &mut self,
        endpoint_ids: impl IntoIterator<Item = &'a str>,
        now_ms: u64,
    ) -> bool {
        let before = self.peers.len();
        for endpoint_id in endpoint_ids {
            if self.peers.len() == MAX_KNOWN_PEERS {
                break;
            }
            if !self
                .peers
                .iter()
                .any(|peer| peer.endpoint_id == endpoint_id)
            {
                self.peers.push(PeerRecord {
                    endpoint_id: endpoint_id.to_owned(),
                    added_at_ms: now_ms,
                    last_seen_at_ms: None,
                });
            }
        }
        if self.peers.len() == before {
            return false;
        }
        self.peers
            .sort_unstable_by(|left, right| left.endpoint_id.cmp(&right.endpoint_id));
        true
    }

    pub(crate) fn add_manual_candidate(&mut self, endpoint_id: &str, now_ms: u64) -> bool {
        if self
            .peers
            .iter()
            .any(|peer| peer.endpoint_id == endpoint_id)
        {
            return true;
        }
        if self.peers.len() == MAX_KNOWN_PEERS {
            let Some((index, _)) = self
                .peers
                .iter()
                .enumerate()
                .filter(|(_, peer)| peer.last_seen_at_ms.is_none())
                .min_by(|(_, a), (_, b)| {
                    (a.added_at_ms, &a.endpoint_id).cmp(&(b.added_at_ms, &b.endpoint_id))
                })
            else {
                return false;
            };
            self.peers.remove(index);
        }
        self.add_candidates([endpoint_id], now_ms)
    }

    pub fn merge_endpoint_ids<I>(&mut self, endpoint_ids: I, now_ms: u64)
    where
        I: IntoIterator<Item = EndpointId>,
    {
        let endpoint_ids = endpoint_ids.into_iter();
        let sorted_prefix = if self.peers.len() >= MIN_BINARY_SEARCH_PEERS
            && endpoint_ids.size_hint().0 >= MIN_BINARY_SEARCH_PEERS
            && self
                .peers
                .is_sorted_by(|left, right| left.endpoint_id < right.endpoint_id)
        {
            self.peers.len()
        } else {
            0
        };
        let mut inserted = false;
        for endpoint_id in endpoint_ids {
            inserted |= self.add_or_touch_unsorted(&endpoint_id, now_ms, sorted_prefix);
        }
        if inserted {
            self.peers
                .sort_by(|left, right| left.endpoint_id.cmp(&right.endpoint_id));
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerRecord {
    pub endpoint_id: String,
    pub added_at_ms: u64,
    pub last_seen_at_ms: Option<u64>,
}

impl PeerRecord {
    pub(crate) fn is_expired(&self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.last_seen_at_ms.unwrap_or(self.added_at_ms)) > PEER_EXPIRY_MS
    }

    pub fn validate(&self) -> Result<()> {
        parse_endpoint_id(&self.endpoint_id)
            .context("known peers contains an invalid endpoint ID")?;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeState {
    Stopped,
    Starting,
    Running,
    WaitingForPeers,
    Synchronizing,
    Degraded,
    Error,
}

impl RuntimeState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stopped => "stopped",
            Self::Starting => "starting",
            Self::Running => "running",
            Self::WaitingForPeers => "waiting_for_peers",
            Self::Synchronizing => "synchronizing",
            Self::Degraded => "degraded",
            Self::Error => "error",
        }
    }
}

impl fmt::Display for RuntimeState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncHealth {
    Unknown,
    Synchronized,
    Pending,
    Offline,
    Error,
}

impl SyncHealth {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Synchronized => "synchronized",
            Self::Pending => "pending",
            Self::Offline => "offline",
            Self::Error => "error",
        }
    }
}

impl fmt::Display for SyncHealth {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerTransport {
    Ipv4,
    Ipv6,
    Relay,
    Pending,
    Other,
}

impl fmt::Display for PeerTransport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
            Self::Relay => "relay",
            Self::Pending => "pending",
            Self::Other => "other",
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerConnectionSnapshot {
    pub endpoint_id: String,
    pub transport: PeerTransport,
    pub remote_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_bytes_per_second: Option<u64>,
}

impl PeerConnectionSnapshot {
    fn validate(&self) -> Result<()> {
        parse_endpoint_id(&self.endpoint_id)
            .context("invalid runtime peer connection endpoint ID")?;
        let valid_address = match (self.transport, self.remote_addr.as_deref()) {
            (PeerTransport::Ipv4 | PeerTransport::Ipv6, Some(addr)) => addr
                .parse::<SocketAddr>()
                .is_ok_and(|socket| socket.is_ipv4() == (self.transport == PeerTransport::Ipv4)),
            (PeerTransport::Relay, Some(addr)) if addr.len() <= 512 => {
                addr.parse::<RelayUrl>()
                    .ok()
                    .and_then(|url| relay_origin(&url))
                    .as_deref()
                    == Some(addr)
            }
            (PeerTransport::Pending | PeerTransport::Other, None) => true,
            _ => false,
        };
        if !valid_address {
            bail!("invalid runtime peer connection address for transport");
        }
        Ok(())
    }
}

pub(crate) fn relay_origin(url: &RelayUrl) -> Option<String> {
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    let origin = url.origin().ascii_serialization();
    (origin.len() <= 512).then_some(origin)
}

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeStatus {
    pub format_version: u16,
    pub process_id: u32,
    pub started_at_ms: u64,
    pub heartbeat_at_ms: u64,
    pub state: RuntimeState,
    pub health: SyncHealth,
    pub connected_peers: usize,
    #[serde(default)]
    pub peer_connections: Vec<PeerConnectionSnapshot>,
    pub pending_downloads: usize,
    pub pending_updates: usize,
    pub last_scan_at_ms: Option<u64>,
    pub last_remote_update_at_ms: Option<u64>,
    pub last_sync_at_ms: Option<u64>,
    pub last_connection_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_error: Option<String>,
    pub last_error: Option<String>,
}

impl RuntimeStatus {
    pub const fn stopped(now_ms: u64) -> Self {
        Self {
            format_version: FORMAT_VERSION,
            process_id: 0,
            started_at_ms: now_ms,
            heartbeat_at_ms: now_ms,
            state: RuntimeState::Stopped,
            health: SyncHealth::Unknown,
            connected_peers: 0,
            peer_connections: Vec::new(),
            pending_downloads: 0,
            pending_updates: 0,
            last_scan_at_ms: None,
            last_remote_update_at_ms: None,
            last_sync_at_ms: None,
            last_connection_at_ms: None,
            scan_error: None,
            last_error: None,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.format_version != FORMAT_VERSION {
            bail!(
                "unsupported runtime status format version {}",
                self.format_version
            );
        }
        if self
            .last_error
            .as_ref()
            .is_some_and(|message| message.len() > 4096)
        {
            bail!("runtime status error message is too long");
        }
        if self.peer_connections.len() > 256 {
            bail!("runtime status has too many peer connections");
        }
        if !self.peer_connections.is_empty() && self.peer_connections.len() != self.connected_peers
        {
            bail!("runtime status peer connections do not match the connected count");
        }
        let mut seen = BTreeSet::new();
        for peer in &self.peer_connections {
            peer.validate()?;
            if !seen.insert(&peer.endpoint_id) {
                bail!("runtime status contains a duplicate peer connection endpoint ID");
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HlcTimestamp {
    pub wall_ms: u64,
    pub counter: u32,
    pub author: [u8; 32],
}

impl Ord for HlcTimestamp {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.wall_ms, self.counter, self.author).cmp(&(other.wall_ms, other.counter, other.author))
    }
}

impl PartialOrd for HlcTimestamp {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClockState {
    pub format_version: u16,
    pub last_wall_ms: u64,
    pub last_counter: u32,
}

impl ClockState {
    pub const fn new() -> Self {
        Self {
            format_version: FORMAT_VERSION,
            last_wall_ms: 0,
            last_counter: 0,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.format_version != FORMAT_VERSION {
            bail!("unsupported clock format version {}", self.format_version);
        }
        Ok(())
    }

    pub fn tick(&mut self, now_ms: u64, author: [u8; 32]) -> Result<HlcTimestamp> {
        self.validate()?;
        if now_ms > self.last_wall_ms {
            self.last_wall_ms = now_ms;
            self.last_counter = 0;
        } else {
            self.last_counter = self
                .last_counter
                .checked_add(1)
                .ok_or_else(|| anyhow!("hybrid logical clock counter overflow"))?;
        }
        Ok(HlcTimestamp {
            wall_ms: self.last_wall_ms,
            counter: self.last_counter,
            author,
        })
    }

    pub fn observe(&mut self, remote: HlcTimestamp, now_ms: u64) -> Result<()> {
        self.validate()?;
        let max_wall = self.last_wall_ms.max(remote.wall_ms).max(now_ms);
        let next_counter = if max_wall == self.last_wall_ms && max_wall == remote.wall_ms {
            self.last_counter
                .max(remote.counter)
                .checked_add(1)
                .ok_or_else(|| anyhow!("hybrid logical clock counter overflow"))?
        } else if max_wall == self.last_wall_ms {
            self.last_counter
                .checked_add(1)
                .ok_or_else(|| anyhow!("hybrid logical clock counter overflow"))?
        } else if max_wall == remote.wall_ms {
            remote
                .counter
                .checked_add(1)
                .ok_or_else(|| anyhow!("hybrid logical clock counter overflow"))?
        } else {
            0
        };
        self.last_wall_ms = max_wall;
        self.last_counter = next_counter;
        Ok(())
    }
}

impl Default for ClockState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests;
