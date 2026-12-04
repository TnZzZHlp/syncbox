use super::*;

#[test]
fn borrowed_transfer_ready_preserves_the_existing_wire_message() {
    let share_id = ShareId([85; 32]);
    let owned = TransferReady {
        protocol_version: PROTOCOL_VERSION,
        share_id,
        batch: [1; 16],
        uploads: vec![TransferFile {
            path: "file".to_owned(),
            sha256: "a".repeat(64),
            size: 8,
            offset: 3,
        }],
    };
    let borrowed = TransferReady {
        protocol_version: PROTOCOL_VERSION,
        share_id,
        uploads: owned.uploads.as_slice(),
        batch: owned.batch,
    };
    let encoded = serde_json::to_vec(&borrowed).unwrap();
    assert_eq!(encoded, serde_json::to_vec(&owned).unwrap());
    let decoded: TransferReady = serde_json::from_slice(&encoded).unwrap();
    validate_transfer_ready(&decoded, share_id, &owned.uploads).unwrap();
    assert_eq!(decoded.uploads[0].offset, 3);
}

#[test]
fn transfer_request_rejects_a_resume_outside_its_validated_paths() {
    let share_id = ShareId([103; 32]);
    let manifest = Manifest::empty(share_id, 1);
    let mut request = TransferRequest {
        protocol_version: PROTOCOL_VERSION,
        share_id,
        download_paths: vec!["file".to_owned()],
        download_resumes: vec![TransferFile {
            path: "file".to_owned(),
            sha256: "a".repeat(64),
            size: 8,
            offset: 3,
        }],
        uploads: Vec::new(),
    };
    validate_transfer_request(&request, share_id, &manifest).unwrap();
    request.download_resumes[0].path = "other".to_owned();
    assert_eq!(
        validate_transfer_request(&request, share_id, &manifest)
            .unwrap_err()
            .to_string(),
        "network transfer resume path was not requested"
    );
}

#[test]
fn validated_manifest_remains_bound_to_its_share() {
    let share_id = ShareId([106; 32]);
    let manifest = Manifest::empty(share_id, 1);
    let message = ManifestMessage {
        protocol_version: PROTOCOL_VERSION,
        share_id,
        manifest,
    };
    let digest = message.manifest.sync_digest(share_id).unwrap();
    let validated = validate_manifest_message(&message, share_id, &digest).unwrap();
    assert!(validated.for_share(share_id).is_ok());
    assert!(validated.for_share(ShareId([107; 32])).is_err());
}

#[test]
fn incorrect_advertised_digest_does_not_produce_a_validated_manifest() {
    let share_id = ShareId([108; 32]);
    let message = ManifestMessage {
        protocol_version: PROTOCOL_VERSION,
        share_id,
        manifest: Manifest::empty(share_id, 1),
    };
    let mut digest = message.manifest.sync_digest(share_id).unwrap();
    digest[0] ^= 1;
    assert!(validate_manifest_message(&message, share_id, &digest).is_err());
}

#[test]
fn validated_manifest_does_not_trust_new_upload_descriptors() {
    let share_id = ShareId([109; 32]);
    let manifest = Manifest::empty(share_id, 1);
    let validated = ValidatedManifest::validate(&manifest, share_id).unwrap();
    let request = TransferRequest {
        protocol_version: PROTOCOL_VERSION,
        share_id,
        download_paths: Vec::new(),
        download_resumes: Vec::new(),
        uploads: vec![TransferFile {
            path: "unexpected".to_owned(),
            sha256: "a".repeat(64),
            size: 8,
            offset: 0,
        }],
    };
    let error = validate_transfer_request_with_validated_manifest(&request, share_id, validated)
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "network transfer file is not present in its manifest"
    );
}

#[test]
fn transfer_response_reuses_the_verified_manifest_for_the_same_digest() {
    let share_id = ShareId([112; 32]);
    let manifest = Manifest::empty(share_id, 1);
    let digest = manifest.sync_digest(share_id).unwrap();
    let previous = ValidatedManifest::validate(&manifest, share_id).unwrap();

    let response = TransferResponse::new(share_id, &digest, digest, &manifest, &[], [0; 16]);
    let encoded = serde_json::to_value(response).unwrap();
    assert!(encoded.get("manifest").is_none());
    let decoded: TransferResponse = serde_json::from_value(encoded).unwrap();
    let validated = validate_transfer_response(&decoded, share_id, previous, &digest).unwrap();
    assert!(std::ptr::eq(
        validated.for_share(share_id).unwrap(),
        &raw const manifest
    ));
}

#[test]
fn transfer_response_transmits_a_changed_manifest() {
    let share_id = ShareId([113; 32]);
    let endpoint = SecretKey::from_bytes(&[114; 32]).public();
    let manifest = Manifest::empty(share_id, 1);
    let digest = manifest.sync_digest(share_id).unwrap();
    let previous = ValidatedManifest::validate(&manifest, share_id).unwrap();
    let mut changed = manifest.clone();
    changed.entries.insert(
        "file".to_owned(),
        ManifestEntry {
            size: 1,
            modified_at_ns: 0,
            sha256: "a".repeat(64),
            permissions: None,
            version: timestamp(2, endpoint),
        },
    );
    let updated_digest = changed.sync_digest(share_id).unwrap();

    let response = TransferResponse::new(share_id, &digest, updated_digest, &changed, &[], [0; 16]);
    let encoded = serde_json::to_vec(&response).unwrap();
    let decoded: TransferResponse = serde_json::from_slice(&encoded).unwrap();
    let validated = validate_transfer_response(&decoded, share_id, previous, &digest).unwrap();
    assert_eq!(
        validated.for_share(share_id).unwrap().entries["file"],
        changed.entries["file"]
    );
}

#[test]
fn transfer_response_rejects_a_digest_reference_without_its_manifest() {
    let share_id = ShareId([115; 32]);
    let manifest = Manifest::empty(share_id, 1);
    let digest = manifest.sync_digest(share_id).unwrap();
    let previous = ValidatedManifest::validate(&manifest, share_id).unwrap();
    let mut response = TransferResponse {
        protocol_version: PROTOCOL_VERSION,
        share_id,
        manifest_digest: digest,
        manifest: None,
        files: Vec::new(),
        batch: [0; 16],
    };
    response.manifest_digest[0] ^= 1;
    assert!(validate_transfer_response(&response, share_id, previous, &digest).is_err());
}

#[test]
fn transfer_description_rejects_multiple_files_over_the_byte_limit() {
    let files = [
        TransferFile {
            path: "full".to_owned(),
            sha256: "a".repeat(64),
            size: MAX_TRANSFER_BATCH_BYTES,
            offset: 0,
        },
        TransferFile {
            path: "extra".to_owned(),
            sha256: "b".repeat(64),
            size: 1,
            offset: 0,
        },
    ];
    assert!(validate_transfer_file_shapes(&files).is_err());
}

#[test]
fn sync_request_rejects_unusable_or_excess_direct_addresses() {
    let share_id = ShareId([116; 32]);
    let mut request = SyncRequest {
        protocol_version: PROTOCOL_VERSION,
        share_id,
        manifest_digest: [0; 32],
        known_peers: Vec::new(),
        direct_addrs: vec!["192.0.2.1:443".parse().unwrap(); 16],
    };
    validate_sync_request(&request, share_id).unwrap();
    request.direct_addrs.push("192.0.2.2:443".parse().unwrap());
    assert!(validate_sync_request(&request, share_id).is_err());
    for invalid in ["0.0.0.0:443", "[::]:443", "192.0.2.1:0"] {
        request.direct_addrs = vec![invalid.parse().unwrap()];
        assert!(validate_sync_request(&request, share_id).is_err());
    }
}

#[test]
fn sync_request_carries_only_the_manifest_digest() {
    let share_id = ShareId([42; 32]);
    let manifest = Manifest::empty(share_id, 1);
    let digest = manifest.sync_digest(share_id).unwrap();
    let request = SyncRequest {
        protocol_version: PROTOCOL_VERSION,
        share_id,
        manifest_digest: digest,
        known_peers: Vec::new(),
        direct_addrs: Vec::new(),
    };
    let encoded = serde_json::to_value(&request).unwrap();

    assert!(encoded.get("manifest").is_none());
    assert!(encoded.get("manifest_digest").is_some());
    validate_sync_request(&request, share_id).unwrap();
    validate_manifest_message(
        &ManifestMessage {
            protocol_version: PROTOCOL_VERSION,
            share_id,
            manifest,
        },
        share_id,
        &digest,
    )
    .unwrap();
}
