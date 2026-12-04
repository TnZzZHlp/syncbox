use super::{Duration, Instant, SecretKey};
use crate::network::download_rates::DownloadRates;

#[test]
fn downloads_are_sampled_independently_even_if_a_transfer_finishes_between_heartbeats() {
    let first = SecretKey::from_bytes(&[116; 32]).public();
    let second = SecretKey::from_bytes(&[117; 32]).public();
    let mut rates = DownloadRates::default();
    let started = Instant::now();
    rates.sample(started);
    let first_counter = rates.counter(first);
    let second_counter = rates.counter(second);
    first_counter.add(6_000);
    second_counter.add(1_000);
    drop(first_counter);

    let heartbeat = Duration::from_secs(2);
    rates.sample(started + heartbeat);
    assert_eq!(rates.bytes_per_second(&first), 3_000);
    assert_eq!(rates.bytes_per_second(&second), 500);

    second_counter.add(4_000);
    rates.sample(started + heartbeat * 2);
    assert_eq!(rates.bytes_per_second(&first), 0);
    assert_eq!(rates.recent_speed(&first), 3_000);
    assert_eq!(rates.bytes_per_second(&second), 2_000);
}
