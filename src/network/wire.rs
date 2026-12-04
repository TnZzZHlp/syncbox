use std::{collections::HashSet, net::SocketAddr};

use anyhow::{Result, anyhow, bail};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest as _, Sha256};

use crate::{
    frame,
    manifest::{Manifest, validate_manifest_path},
    types::{MAX_KNOWN_PEERS, PROTOCOL_VERSION, ShareId, parse_endpoint_id},
};

use super::{
    batch::{MAX_TRANSFER_FILES, TransferBatch},
    io::{RecvStream, SendStream, write_json},
    multipath::{BatchId, validate_direct_addrs},
};

pub const MAX_CONTROL_FRAME_BYTES: usize = 96 * 1024 * 1024;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncRequest {
    pub(crate) protocol_version: u16,
    pub(crate) share_id: ShareId,
    pub(crate) manifest_digest: [u8; 32],
    pub(crate) known_peers: Vec<String>,
    pub(crate) direct_addrs: Vec<SocketAddr>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncResponse {
    pub(crate) protocol_version: u16,
    pub(crate) share_id: ShareId,
    pub(crate) manifest_digest: [u8; 32],
    pub(crate) known_peers: Vec<String>,
    pub(crate) direct_addrs: Vec<SocketAddr>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestMessage<M = Manifest> {
    pub(crate) protocol_version: u16,
    pub(crate) share_id: ShareId,
    pub(crate) manifest: M,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransferRequest {
    pub(crate) protocol_version: u16,
    pub(crate) share_id: ShareId,
    pub(crate) download_paths: Vec<String>,
    pub(crate) download_resumes: Vec<TransferFile>,
    pub(crate) uploads: Vec<TransferFile>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransferReady<F = Vec<TransferFile>> {
    pub(crate) protocol_version: u16,
    pub(crate) share_id: ShareId,
    pub(crate) uploads: F,
    pub(crate) batch: BatchId,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransferResponse<M = Manifest, F = Vec<TransferFile>> {
    pub(crate) protocol_version: u16,
    pub(crate) share_id: ShareId,
    pub(crate) manifest_digest: [u8; 32],
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) manifest: Option<M>,
    pub(crate) files: F,
    pub(crate) batch: BatchId,
}

impl<'a> TransferResponse<&'a Manifest, &'a [TransferFile]> {
    pub fn new(
        share_id: ShareId,
        previous_digest: &[u8; 32],
        manifest_digest: [u8; 32],
        manifest: &'a Manifest,
        files: &'a [TransferFile],
        batch: BatchId,
    ) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            share_id,
            manifest_digest,
            manifest: (previous_digest != &manifest_digest).then_some(manifest),
            files,
            batch,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransferFile {
    pub(crate) path: String,
    pub(crate) sha256: String,
    pub(crate) size: u64,
    pub(crate) offset: u64,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilePayload {
    pub(crate) path: String,
    pub(crate) sha256: String,
    pub(crate) content: String,
}

pub fn validate_sync_request(request: &SyncRequest, share_id: ShareId) -> Result<()> {
    if request.protocol_version != PROTOCOL_VERSION || request.share_id != share_id {
        bail!("sync request has an incompatible protocol or share ID");
    }
    validate_direct_addrs(&request.direct_addrs)?;
    validate_wire_peers(&request.known_peers)
}

pub fn validate_sync_response(response: &SyncResponse, share_id: ShareId) -> Result<()> {
    if response.protocol_version != PROTOCOL_VERSION || response.share_id != share_id {
        bail!("sync response has an incompatible protocol or share ID");
    }
    validate_direct_addrs(&response.direct_addrs)?;
    validate_wire_peers(&response.known_peers)
}

#[derive(Clone, Copy)]
pub struct ValidatedManifest<'a> {
    manifest: &'a Manifest,
}

impl<'a> ValidatedManifest<'a> {
    pub(super) fn validate(manifest: &'a Manifest, share_id: ShareId) -> Result<Self> {
        manifest.validate(share_id)?;
        Ok(Self { manifest })
    }

    pub(super) fn for_share(self, share_id: ShareId) -> Result<&'a Manifest> {
        if self.manifest.share_id != share_id {
            bail!("manifest share ID does not match its directory");
        }
        Ok(self.manifest)
    }
}

pub fn validate_manifest_message<'a>(
    message: &'a ManifestMessage,
    share_id: ShareId,
    expected_digest: &[u8; 32],
) -> Result<ValidatedManifest<'a>> {
    if message.protocol_version != PROTOCOL_VERSION || message.share_id != share_id {
        bail!("manifest message has an incompatible protocol or share ID");
    }
    let validated = ValidatedManifest::validate(&message.manifest, share_id)?;
    if message.manifest.sync_digest_after_validation() != *expected_digest {
        bail!("manifest message does not match its advertised digest");
    }
    Ok(validated)
}

#[allow(dead_code)]
pub fn validate_transfer_request(
    request: &TransferRequest,
    share_id: ShareId,
    manifest: &Manifest,
) -> Result<()> {
    if request.protocol_version != PROTOCOL_VERSION || request.share_id != share_id {
        bail!("file transfer request has an incompatible protocol or share ID");
    }
    let validated = ValidatedManifest::validate(manifest, share_id)?;
    validate_transfer_request_with_validated_manifest(request, share_id, validated)
}

pub fn validate_transfer_request_with_validated_manifest(
    request: &TransferRequest,
    share_id: ShareId,
    manifest: ValidatedManifest<'_>,
) -> Result<()> {
    if request.protocol_version != PROTOCOL_VERSION || request.share_id != share_id {
        bail!("file transfer request has an incompatible protocol or share ID");
    }
    let manifest = manifest.for_share(share_id)?;
    let requested_downloads = validate_path_list_unique(&request.download_paths)?;
    validate_transfer_files(&request.uploads, manifest)?;
    validate_transfer_file_shapes(&request.download_resumes)?;
    for resume in &request.download_resumes {
        if !requested_downloads.contains(&resume.path) {
            bail!("network transfer resume path was not requested");
        }
    }
    Ok(())
}

pub fn validate_transfer_ready<F: AsRef<[TransferFile]>>(
    ready: &TransferReady<F>,
    share_id: ShareId,
    requested: &[TransferFile],
) -> Result<()> {
    if ready.protocol_version != PROTOCOL_VERSION || ready.share_id != share_id {
        bail!("file transfer ready message has an incompatible protocol or share ID");
    }
    let uploads = ready.uploads.as_ref();
    validate_transfer_file_shapes(uploads)?;
    if uploads.len() != requested.len() {
        bail!("file transfer ready message has an unexpected upload count");
    }
    for (actual, expected) in uploads.iter().zip(requested) {
        if actual.path != expected.path
            || actual.sha256 != expected.sha256
            || actual.size != expected.size
        {
            bail!("file transfer ready message does not match the request");
        }
    }
    Ok(())
}

pub fn validate_transfer_response<'a>(
    response: &'a TransferResponse,
    share_id: ShareId,
    previous: ValidatedManifest<'a>,
    previous_digest: &[u8; 32],
) -> Result<ValidatedManifest<'a>> {
    if response.protocol_version != PROTOCOL_VERSION || response.share_id != share_id {
        bail!("file transfer response has an incompatible protocol or share ID");
    }
    let validated = if let Some(manifest) = &response.manifest {
        let validated = ValidatedManifest::validate(manifest, share_id)?;
        if manifest.sync_digest_after_validation() != response.manifest_digest {
            bail!("file transfer response manifest does not match its digest");
        }
        validated
    } else {
        if &response.manifest_digest != previous_digest {
            bail!("file transfer response references an unknown manifest digest");
        }
        previous
    };
    validate_transfer_files(&response.files, validated.for_share(share_id)?)?;
    Ok(validated)
}

pub fn validate_transfer_file_shapes(files: &[TransferFile]) -> Result<()> {
    validate_transfer_file_shapes_iter(files.iter())
}

fn validate_transfer_file_shapes_iter<'a>(
    files: impl ExactSizeIterator<Item = &'a TransferFile>,
) -> Result<()> {
    if files.len() > MAX_TRANSFER_FILES {
        bail!("network transfer contains too many files");
    }
    let mut unique = HashSet::with_capacity(files.len());
    let mut batch = TransferBatch::default();
    for file in files {
        validate_manifest_path(&file.path)?;
        validate_sha256(&file.sha256)?;
        if file.offset > file.size {
            bail!("network transfer resume offset exceeds file size");
        }
        if !unique.insert(&file.path) {
            bail!("network transfer contains duplicate file paths");
        }
        if !batch.try_add(file.size) {
            bail!("network transfer exceeds its batch byte limit");
        }
    }
    Ok(())
}

pub fn validate_transfer_files(files: &[TransferFile], manifest: &Manifest) -> Result<()> {
    validate_transfer_files_iter(files.iter(), manifest)
}

pub fn validate_transfer_files_iter<'a>(
    files: impl ExactSizeIterator<Item = &'a TransferFile> + Clone,
    manifest: &Manifest,
) -> Result<()> {
    validate_transfer_file_shapes_iter(files.clone())?;
    for file in files {
        let entry = manifest
            .entries
            .get(&file.path)
            .ok_or_else(|| anyhow!("network transfer file is not present in its manifest"))?;
        if entry.sha256 != file.sha256 || entry.size != file.size {
            bail!("network transfer file metadata does not match its manifest");
        }
    }
    Ok(())
}

pub fn validate_sha256(value: &str) -> Result<()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        bail!("network transfer hash must be 64 lowercase hexadecimal characters");
    }
    Ok(())
}

pub fn validate_wire_peers(peers: &[String]) -> Result<()> {
    if peers.len() > MAX_KNOWN_PEERS {
        bail!("network peer list is too large");
    }
    let mut unique = HashSet::new();
    for peer in peers {
        parse_endpoint_id(peer)?;
        if !unique.insert(peer) {
            bail!("network peer list contains duplicates");
        }
    }
    Ok(())
}

pub fn validate_path_list(paths: &[String]) -> Result<()> {
    validate_path_list_unique(paths).map(drop)
}

fn validate_path_list_unique(paths: &[String]) -> Result<HashSet<&String>> {
    if paths.len() > MAX_TRANSFER_FILES {
        bail!("network file request contains too many paths");
    }
    let mut unique = HashSet::with_capacity(paths.len());
    for path in paths {
        validate_manifest_path(path)?;
        if !unique.insert(path) {
            bail!("network file request contains duplicate paths");
        }
    }
    Ok(unique)
}

#[allow(dead_code)]
pub fn validate_file_payloads(files: &[FilePayload], manifest: &Manifest) -> Result<()> {
    if files.len() > MAX_TRANSFER_FILES {
        bail!("network transfer contains too many files");
    }
    let mut unique = HashSet::new();
    for file in files {
        validate_manifest_path(&file.path)?;
        if !unique.insert(&file.path) {
            bail!("network transfer contains duplicate file paths");
        }
        let entry = manifest
            .entries
            .get(&file.path)
            .ok_or_else(|| anyhow!("network file is not present in its manifest"))?;
        if entry.sha256 != file.sha256 {
            bail!("network file hash does not match its manifest");
        }
        let data = URL_SAFE_NO_PAD
            .decode(&file.content)
            .map_err(|_| anyhow!("network file payload is not valid base64url"))?;
        if URL_SAFE_NO_PAD.encode(&data) != file.content {
            bail!("network file payload must use canonical base64url encoding");
        }
        if data.len() as u64 != entry.size {
            bail!("network file payload has an invalid length");
        }
        let hash = hex::encode(Sha256::digest(&data));
        if hash != entry.sha256 {
            bail!("network file payload has an invalid hash");
        }
    }
    Ok(())
}

pub async fn write_json_frame<T: Serialize + Sync>(send: &mut SendStream, value: &T) -> Result<()> {
    write_json(send, value, MAX_CONTROL_FRAME_BYTES).await
}

pub async fn read_json_frame<T: DeserializeOwned>(recv: &mut RecvStream) -> Result<T> {
    frame::read_json(recv, MAX_CONTROL_FRAME_BYTES).await
}
