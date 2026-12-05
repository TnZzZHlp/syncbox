use std::time::{Duration, Instant};

use crate::chunk_hashes::CHUNK_BYTES as MULTIPATH_CHUNK_BYTES;

use super::{
    super::wire::TransferFile,
    scheduler::{Assignment, ChunkKey, ChunkScheduler},
    staging::StagedFile,
};

const RTT: Duration = Duration::from_millis(2);

fn file(chunks: u32) -> TransferFile {
    TransferFile {
        path: "test.bin".into(),
        sha256: "a".repeat(64),
        size: u64::from(chunks) * u64::from(MULTIPATH_CHUNK_BYTES),
        offset: 0,
    }
}

fn scheduler(files: &[TransferFile], paths: usize) -> ChunkScheduler {
    let mut scheduler = ChunkScheduler::default();
    for path in 0..paths {
        scheduler.add_path(path, path);
    }
    for (object, file) in files.iter().enumerate() {
        scheduler.start_object(object, file.clone(), None);
        scheduler.set_sources(object, (0..paths).collect(), paths);
    }
    scheduler
}

fn train(scheduler: &mut ChunkScheduler, now: Instant, speeds: &[u64]) {
    let samples: Vec<_> = speeds
        .iter()
        .enumerate()
        .map(|(path, &ms)| {
            (
                scheduler.next_assignment(path, now).unwrap(),
                Duration::from_millis(ms),
            )
        })
        .collect();
    for (assignment, elapsed) in samples {
        assert!(
            scheduler
                .mark_completed(assignment, elapsed, RTT)
                .unwrap()
                .is_empty()
        );
    }
}

#[test]
fn all_paths_work_and_faster_paths_complete_more_chunks() {
    let files = [file(60)];
    let now = Instant::now();
    let mut scheduler = scheduler(&files, 3);
    let service = [15, 30, 60].map(Duration::from_millis);
    let mut chunks: Vec<(Instant, Assignment)> = Vec::new();
    for millis in 0..=2500 {
        let time = now + Duration::from_millis(millis);
        for (end, assignment) in std::mem::take(&mut chunks) {
            if end <= time {
                scheduler.mark_completed(assignment, service[assignment.path], RTT);
            } else {
                chunks.push((end, assignment));
            }
        }
        for (path, service) in service.into_iter().enumerate() {
            while let Some(assignment) = scheduler.next_assignment(path, time) {
                chunks.push((time + service, assignment));
            }
        }
        if scheduler.done() {
            break;
        }
    }
    assert!(scheduler.done());
    let counts: Vec<_> = (0..3).map(|path| scheduler.stats(path).completed).collect();
    assert_eq!(counts.iter().sum::<u64>(), 60);
    assert!(
        counts[0] > counts[1] && counts[1] > counts[2] && counts[2] > 0,
        "{counts:?}"
    );
}

#[test]
fn free_window_takes_pending_resume_ranges_before_hedging() {
    let files = [TransferFile {
        offset: 73,
        ..file(4)
    }];
    let time = Instant::now();
    let mut scheduler = scheduler(&files, 2);
    let fast = scheduler.next_assignment(0, time).unwrap();
    let slow = scheduler.next_assignment(1, time).unwrap();
    assert_eq!(fast.key.offset, 73);
    assert_eq!(slow.key.offset, fast.key.end());
    assert!(scheduler.next_assignment(0, time).is_none());
    scheduler.mark_completed(fast, RTT, RTT).unwrap();
    let next = scheduler.next_assignment(0, time + RTT).unwrap();
    let last = scheduler.next_assignment(0, time + RTT).unwrap();
    assert_eq!(next.key.offset, slow.key.end());
    assert_eq!(last.key.offset, next.key.end());
    assert_eq!(last.key.length, MULTIPATH_CHUNK_BYTES - 73);
}

#[test]
fn fast_tail_hedge_wins_once_and_caps_concurrent_attempts() {
    let files = [file(4)];
    let now = Instant::now();
    let mut scheduler = scheduler(&files, 3);
    train(&mut scheduler, now, &[100, 20, 10]);
    let slow = scheduler.next_assignment(0, now).unwrap();
    let fast = scheduler.next_assignment(1, now + RTT).unwrap();
    assert_eq!(fast.key, slow.key);
    assert!(scheduler.next_assignment(1, now + RTT).is_none());
    assert!(scheduler.next_assignment(2, now + RTT).is_none());
    let losers = scheduler
        .mark_completed(fast, Duration::from_millis(20), RTT)
        .unwrap();
    assert_eq!(losers[0].id, slow.id);
    assert!(
        scheduler
            .mark_completed(slow, Duration::from_millis(100), RTT)
            .is_none()
    );
    assert!(scheduler.done());
}

#[test]
fn tail_hedge_rejects_an_incumbent_close_to_finishing() {
    let files = [file(3)];
    let now = Instant::now();
    let mut scheduler = scheduler(&files, 2);
    train(&mut scheduler, now, &[100, 20]);
    scheduler.next_assignment(0, now).unwrap();
    assert!(
        scheduler
            .next_assignment(1, now + Duration::from_millis(90))
            .is_none()
    );
}

#[test]
fn tail_hedge_rejects_slower_paths_until_the_incumbent_stalls() {
    let files = [file(3)];
    let now = Instant::now();
    let mut scheduler = scheduler(&files, 2);
    train(&mut scheduler, now, &[20, 100]);
    let fast = scheduler.next_assignment(0, now).unwrap();
    assert!(scheduler.next_assignment(1, now + RTT).is_none());
    let stalled = scheduler
        .next_assignment(1, now + Duration::from_millis(40))
        .unwrap();
    assert_eq!(stalled.key, fast.key);
}

#[test]
fn lost_path_disables_after_three_failures_and_main_takes_over() {
    let files = [file(3)];
    let now = Instant::now();
    let mut scheduler = scheduler(&files, 2);
    let mut failed = scheduler.next_assignment(1, now).unwrap();
    let first_key = failed.key;
    for retry in 0..3 {
        scheduler.mark_failed(failed);
        if retry < 2 {
            failed = scheduler.next_assignment(1, now).unwrap();
            assert_eq!(failed.key, first_key);
        }
    }
    assert!(scheduler.stats(1).disabled());
    assert!(scheduler.next_assignment(1, now).is_none());
    let reassigned = scheduler.next_assignment(0, now).unwrap();
    assert_eq!(reassigned.key, first_key);
    scheduler.mark_completed(reassigned, RTT, RTT).unwrap();
    while let Some(assignment) = scheduler.next_assignment(0, now) {
        scheduler.mark_completed(assignment, RTT, RTT).unwrap();
    }
    assert!(scheduler.done());
}

#[test]
fn failed_hedge_keeps_original_attempt_in_flight() {
    let files = [file(3)];
    let now = Instant::now();
    let mut scheduler = scheduler(&files, 2);
    train(&mut scheduler, now, &[100, 20]);
    let slow = scheduler.next_assignment(0, now).unwrap();
    let backup = scheduler.next_assignment(1, now + RTT).unwrap();
    scheduler.mark_failed(backup);
    assert_eq!(backup.key, slow.key);
    assert!(scheduler.next_assignment(1, now + RTT).is_none());
    assert!(
        scheduler
            .mark_completed(slow, Duration::from_millis(100), RTT)
            .unwrap()
            .is_empty()
    );
    assert!(scheduler.done());
}

#[test]
fn interrupted_out_of_order_staging_does_not_extend_resume_prefix() {
    use std::fs;

    use sha2::{Digest as _, Sha256};

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("share");
    fs::create_dir(&root).unwrap();
    let share_id = crate::types::ShareId([29; 32]);
    let share = super::super::tests::active_share(
        &root,
        crate::manifest::Manifest::empty(share_id, 0),
        iroh::SecretKey::from_bytes(&[31; 32]).public(),
    );
    let payload = vec![0xa5; 2 * MULTIPATH_CHUNK_BYTES as usize];
    let file = TransferFile {
        offset: 73,
        sha256: hex::encode(Sha256::digest(&payload)),
        ..file(2)
    };
    let partial = super::super::transfer::partial_path(&share, &file.path, &file.sha256);
    fs::write(&partial, &payload[..73]).unwrap();
    let first = ChunkKey::at(0, &file, 73).unwrap();
    let second = ChunkKey::at(0, &file, first.end()).unwrap();
    let mut writer = StagedFile::new(&share, file.clone()).unwrap();
    writer
        .write(second, &payload[usize::try_from(second.offset).unwrap()..])
        .unwrap();
    drop(writer);
    assert_eq!(fs::read(&partial).unwrap(), payload[..73]);

    let scratch = partial.with_extension("ranges");
    fs::write(&scratch, b"abandoned staging data").unwrap();
    let mut writer = StagedFile::new(&share, file).unwrap();
    assert!(!scratch.exists());
    writer
        .write(second, &payload[usize::try_from(second.offset).unwrap()..])
        .unwrap();
    writer
        .write(first, &payload[73..usize::try_from(first.end()).unwrap()])
        .unwrap();
    assert!(writer.complete());
    assert_eq!(writer.remaining(), 0);
    assert_eq!(fs::read(&partial).unwrap(), payload);
}

#[test]
fn more_than_32_paths_can_take_chunks_and_hedge() {
    let mut scheduler = scheduler(&[file(41)], 40);
    let now = Instant::now();
    train(
        &mut scheduler,
        now,
        &(1..=40).rev().map(|index| index * 10).collect::<Vec<_>>(),
    );
    let slow = scheduler.next_assignment(32, now).unwrap();
    let fast = scheduler
        .next_assignment(39, now + Duration::from_millis(200))
        .unwrap();
    assert_eq!(slow.key, fast.key);
    assert_eq!(
        scheduler.mark_completed(fast, RTT, RTT).unwrap()[0].id,
        slow.id
    );
    assert!(scheduler.done());
}

#[test]
fn rare_object_uses_its_only_source_and_common_object_uses_both() {
    let mut scheduler = scheduler(&[file(6), file(1)], 2);
    scheduler.set_sources(1, [0].into(), 1);
    let now = Instant::now();
    let exclusive = scheduler.next_assignment(0, now).unwrap();
    let common = scheduler.next_assignment(1, now).unwrap();
    assert_eq!(exclusive.key.object, 1);
    assert_eq!(common.key.object, 0);
    scheduler.mark_completed(exclusive, RTT, RTT).unwrap();
    let shared = scheduler.next_assignment(0, now).unwrap();
    assert_eq!(shared.key.object, common.key.object);
    assert_ne!(shared.key.offset, common.key.offset);
}

#[test]
fn detached_path_leaves_the_same_range_available_to_other_sources() {
    let mut scheduler = scheduler(&[file(3)], 2);
    let now = Instant::now();
    let first = scheduler.next_assignment(0, now).unwrap();
    let canceled = scheduler.remove_path(0);
    assert_eq!(canceled[0].id, first.id);
    let resumed = scheduler.next_assignment(1, now).unwrap();
    assert_eq!(resumed.key, first.key);
    assert!(scheduler.mark_completed(first, RTT, RTT).is_none());
}

#[test]
fn mixed_hash_failure_restarts_from_zero_and_only_excludes_a_proven_bad_peer() {
    use iroh::SecretKey;

    use super::objects::{DownloadMode, ObjectState, ObjectTask, Reuse};

    let first = SecretKey::from_bytes(&[1; 32]).public();
    let second = SecretKey::from_bytes(&[2; 32]).public();
    let mut task = ObjectTask {
        file: TransferFile {
            offset: 73,
            ..file(2)
        },
        batches: [0, 1].into(),
        contributors: [first, second].into(),
        mode: DownloadMode::MultiSource,
        reuse: Reuse::Eligible,
        state: ObjectState::Verifying,
    };

    assert_eq!(task.retry_corrupt("mismatch".into()), None);
    assert_eq!(task.file.offset, 0);
    assert!(matches!(task.state, ObjectState::Queued));
    let DownloadMode::SingleSourceFallback(fallback) = &mut task.mode else {
        panic!("corrupt object did not fall back to one source");
    };
    fallback.pinned = Some(first);
    assert!(!task.excluded(first));
    assert!(!task.excluded(second));

    task.contributors.insert(first);
    task.state = ObjectState::Verifying;
    assert_eq!(task.retry_corrupt("mismatch".into()), Some(first));
    assert!(task.excluded(first));
    assert!(!task.excluded(second));
    assert!(matches!(task.state, ObjectState::Queued));
}

#[test]
fn full_transfer_persists_the_verified_chunk_index() {
    use std::fs;

    use sha2::{Digest as _, Sha256};

    use crate::{
        chunk_hashes::CHUNK_BYTES, manifest::Manifest, network::tests::active_share, types::ShareId,
    };

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("share");
    fs::create_dir(&root).unwrap();
    let id = ShareId::random();
    let share = active_share(
        &root,
        Manifest::empty(id, 0),
        iroh::SecretKey::from_bytes(&[31; 32]).public(),
    );
    let mut data = vec![0; 4 * 1024 * 1024 + 7];
    for (i, chunk) in data.chunks_mut(CHUNK_BYTES as usize).enumerate() {
        chunk.fill(u8::try_from(i).unwrap());
    }
    let hash = hex::encode(Sha256::digest(&data));
    let file = TransferFile {
        path: hash.clone(),
        sha256: hash.clone(),
        size: data.len() as u64,
        offset: 0,
    };
    let mut staged = StagedFile::new(&share, file.clone()).unwrap();
    let chunks = data.chunks(CHUNK_BYTES as usize);
    for (number, chunk) in chunks.clone().enumerate().rev() {
        let key = ChunkKey::at(0, &file, number as u64 * u64::from(CHUNK_BYTES)).unwrap();
        staged.write(key, chunk).unwrap();
    }
    staged.prepare(&share, false).unwrap();
    let expected: Vec<_> = chunks
        .flat_map(|data| *blake3::hash(data).as_bytes())
        .collect();
    assert_eq!(
        share.paths.load_object_index(id, &hash, file.size),
        Some(expected)
    );
}

#[cfg(target_os = "linux")]
#[test]
fn verified_partials_are_published_together_by_the_durability_batch() {
    use std::{fs, os::unix::fs::PermissionsExt as _};

    use sha2::{Digest as _, Sha256};

    use crate::{
        manifest::Manifest, network::tests::active_share, storage::PayloadBatch, types::ShareId,
    };

    use super::staging::{InstallOutcome, publish_batch};

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("share");
    fs::create_dir(&root).unwrap();
    let share_id = ShareId::random();
    let share = active_share(
        &root,
        Manifest::empty(share_id, 0),
        iroh::SecretKey::from_bytes(&[31; 32]).public(),
    );
    let mut batch = Some(PayloadBatch::open(&share.paths.share_tmp_dir(share_id)).unwrap());
    let staged = [b"one", b"two"].map(|bytes| {
        let hash = hex::encode(Sha256::digest(bytes));
        let target = share.paths.object_path(share_id, &hash).unwrap();
        let file = TransferFile {
            path: hash.clone(),
            sha256: hash,
            size: bytes.len() as u64,
            offset: 0,
        };
        let key = ChunkKey::at(0, &file, 0).unwrap();
        let mut partial = StagedFile::new(&share, file).unwrap();
        partial.write(key, bytes).unwrap();
        let InstallOutcome::Pending(verified) = partial.prepare(&share, true).unwrap() else {
            panic!("fresh payload should wait for batch publication");
        };
        assert!(!target.exists());
        (verified, target, bytes)
    });
    for result in publish_batch(
        &share,
        &mut batch,
        staged.iter().map(|(object, _, _)| object),
    )
    .unwrap()
    {
        result.unwrap();
    }
    for (_, target, bytes) in staged {
        assert_eq!(fs::read(&target).unwrap(), bytes);
        assert_eq!(
            fs::metadata(target).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
