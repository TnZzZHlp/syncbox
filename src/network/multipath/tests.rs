use super::{
    scheduler::{Assignment, ChunkKey, MULTIPATH_CHUNK_BYTES},
    *,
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

fn train(scheduler: &mut ChunkScheduler<'_>, now: Instant, speeds: &[u64]) {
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
    let mut scheduler = ChunkScheduler::new(&files, 3);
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
    let counts: Vec<_> = scheduler.paths.iter().map(|path| path.completed).collect();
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
    let mut scheduler = ChunkScheduler::new(&files, 2);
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
    let mut scheduler = ChunkScheduler::new(&files, 3);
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
    let mut scheduler = ChunkScheduler::new(&files, 2);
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
    let mut scheduler = ChunkScheduler::new(&files, 2);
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
    let mut scheduler = ChunkScheduler::new(&files, 2);
    let mut failed = scheduler.next_assignment(1, now).unwrap();
    let first_key = failed.key;
    for retry in 0..3 {
        scheduler.mark_failed(failed);
        if retry < 2 {
            failed = scheduler.next_assignment(1, now).unwrap();
            assert_eq!(failed.key, first_key);
        }
    }
    assert!(scheduler.paths[1].disabled());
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
    let mut scheduler = ChunkScheduler::new(&files, 2);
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
    let mut writer = StagedWriter::new(&share, std::slice::from_ref(&file)).unwrap();
    writer
        .write(second, &payload[usize::try_from(second.offset).unwrap()..])
        .unwrap();
    drop(writer);
    assert_eq!(fs::read(&partial).unwrap(), payload[..73]);

    let scratch = partial.with_extension("ranges");
    fs::write(&scratch, b"abandoned staging data").unwrap();
    let mut writer = StagedWriter::new(&share, &[file]).unwrap();
    assert!(!scratch.exists());
    writer
        .write(second, &payload[usize::try_from(second.offset).unwrap()..])
        .unwrap();
    writer
        .write(first, &payload[73..usize::try_from(first.end()).unwrap()])
        .unwrap();
    writer.verify().unwrap();
    assert_eq!(fs::read(&partial).unwrap(), payload);
}
