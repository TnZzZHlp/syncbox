use std::fs;

use assert_cmd::Command;
use predicates::str::contains;
use serde_json::{Value, json};
use syncbox::{
    manifest::Manifest,
    types::{FORMAT_VERSION, ShareId},
};
use tempfile::TempDir;

fn syncbox() -> Command {
    Command::cargo_bin("syncbox").unwrap()
}

#[test]
fn sync_reports_empty_registry() {
    let temporary = TempDir::new().unwrap();
    syncbox()
        .env("SYNCBOX_DATA_DIR", temporary.path().join("data"))
        .arg("sync")
        .assert()
        .success()
        .stdout("No shared directories registered\n");
}

#[test]
fn sync_reports_offline_and_background_modes() {
    let temporary = TempDir::new().unwrap();
    let data = temporary.path().join("data");
    let root = temporary.path().join("shared");
    fs::create_dir(&root).unwrap();
    let init = syncbox()
        .env("SYNCBOX_DATA_DIR", &data)
        .arg("init")
        .arg(&root)
        .assert()
        .success();
    let id = std::str::from_utf8(&init.get_output().stdout)
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix("Share ID: "))
        .unwrap();
    fs::write(root.join("new"), "value").unwrap();
    syncbox()
        .env("SYNCBOX_DATA_DIR", &data)
        .arg("sync")
        .assert()
        .success()
        .stdout(contains(format!(
            "{id}: Offline scan complete. Files: 1. Changes detected: true"
        )));
    syncbox()
        .env("SYNCBOX_DATA_DIR", &data)
        .args(["sync", &id[..8]])
        .assert()
        .success()
        .stdout(contains("Changes detected: false"));
    let lock = fs::File::options()
        .read(true)
        .write(true)
        .open(data.join("locks").join(format!("{id}.lock")))
        .unwrap();
    fs4::FileExt::lock(&lock).unwrap();
    syncbox()
        .env("SYNCBOX_DATA_DIR", &data)
        .args(["sync", id])
        .assert()
        .success()
        .stdout(contains(format!("{id}: Background sync requested")));
    assert!(data.join("triggers").join(format!("{id}.trigger")).exists());
}

#[test]
fn sync_continues_after_an_offline_failure_and_exits_unsuccessfully() {
    let temporary = TempDir::new().unwrap();
    let data = temporary.path().join("data");
    let mut shares = Vec::new();
    for name in ["one", "two"] {
        let root = temporary.path().join(name);
        fs::create_dir(&root).unwrap();
        let init = syncbox()
            .env("SYNCBOX_DATA_DIR", &data)
            .arg("init")
            .arg(&root)
            .assert()
            .success();
        let id = std::str::from_utf8(&init.get_output().stdout)
            .unwrap()
            .lines()
            .find_map(|line| line.strip_prefix("Share ID: "))
            .unwrap();
        shares.push((id.to_owned(), root));
    }
    shares.sort();
    fs::remove_dir(&shares[0].1).unwrap();
    syncbox()
        .env("SYNCBOX_DATA_DIR", &data)
        .arg("sync")
        .assert()
        .failure()
        .stderr(contains(format!("{}: Sync failed:", shares[0].0)))
        .stdout(contains(format!("{}: Offline scan complete", shares[1].0)));
}

#[test]
fn init_and_status_keep_state_outside_the_shared_directory() {
    let temporary = TempDir::new().unwrap();
    let shared_directory = temporary.path().join("shared");
    let data_directory = temporary.path().join("data");
    fs::create_dir_all(&shared_directory).unwrap();
    fs::write(shared_directory.join("config.txt"), "value").unwrap();

    let output = syncbox()
        .env("SYNCBOX_DATA_DIR", &data_directory)
        .args([
            "init",
            shared_directory.to_str().unwrap(),
            "--name",
            "config",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let output = String::from_utf8(output).unwrap();
    assert!(output.contains("Shared directory registered"));
    assert!(output.contains("Join ticket:\nsyncbox1:"));
    assert!(!shared_directory.join(".syncbox").exists());
    assert!(data_directory.join("identity/device.key").exists());
    assert!(data_directory.join("shares").is_dir());

    let output = syncbox()
        .env("SYNCBOX_DATA_DIR", &data_directory)
        .args(["status", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let value: Value = serde_json::from_slice(&output).unwrap();
    let shares = value["shares"].as_array().unwrap();
    assert_eq!(shares.len(), 1);
    assert_eq!(shares[0]["name"], "config");
    assert_eq!(shares[0]["files"], 1);
    assert_eq!(shares[0]["unsupported_items"], 0);
    assert_eq!(shares[0]["runtime"], "stopped");
    assert!(shares[0].get("share_secret").is_none());
}

#[test]
fn run_upgrades_managed_legacy_in_place_but_inspection_does_not() {
    let temporary = TempDir::new().unwrap();
    let data = temporary.path().join("data");
    let shared = temporary.path().join("shared");
    let control = temporary.path().join("control");
    fs::create_dir(&control).unwrap();
    let command = || {
        let mut command = syncbox();
        command
            .env("SYNCBOX_DATA_DIR", &data)
            .env("SYNCBOX_CONTROL_DIR", &control)
            .env_remove("SYNCBOX_AUTHORITY_DIR");
        command
    };
    command()
        .args(["init", shared.to_str().unwrap()])
        .assert()
        .success();
    fs::write(shared.join("local"), b"legacy file").unwrap();
    #[cfg(unix)]
    {
        fs::write(temporary.path().join("outside"), b"outside content").unwrap();
        std::os::unix::fs::symlink("../outside", shared.join("link")).unwrap();
    }
    let share = fs::read_dir(data.join("shares"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    let share_id = share.file_name();
    let share_id = share_id.to_str().unwrap();
    let config = share.path().join("config.json");
    let mut legacy: Value = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
    legacy["causal"] = json!(false);
    legacy["managed"] = json!(true);
    let original = serde_json::to_vec(&legacy).unwrap();
    fs::write(&config, &original).unwrap();
    fs::remove_dir_all(share.path().join("objects")).unwrap();
    let database = share.path().join("state.db");
    fs::remove_file(&database).unwrap();
    let manifest_path = share.path().join("manifest.json");
    let mut manifest =
        serde_json::to_value(Manifest::empty(ShareId::parse(share_id).unwrap(), 0)).unwrap();
    manifest["management_epoch"] = json!([share_id, 3]);
    fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    let obsolete = control.join(format!("{share_id}.p2p.json"));
    fs::write(&obsolete, b"obsolete control state").unwrap();
    command().args(["status", share_id]).assert().success();
    command().args(["ticket", share_id]).assert().success();
    assert!(fs::read(&config).unwrap() == original);
    assert!(!share.path().join("objects").exists());

    command()
        .args(["run", share_id, "--once"])
        .assert()
        .success();
    let updated: Value = serde_json::from_slice(&fs::read(config).unwrap()).unwrap();
    assert_eq!(updated["causal"], true);
    assert!(updated.get("managed").is_none());
    assert_eq!(updated["share_secret"], legacy["share_secret"]);
    assert!(!obsolete.exists());
    assert!(!manifest_path.exists());
    let connection = rusqlite::Connection::open(database).unwrap();
    let epoch: Option<i64> = connection
        .query_row("SELECT manifest_epoch FROM meta", [], |row| row.get(0))
        .unwrap();
    assert!(epoch.is_none());
    assert_eq!(updated["share_id"], share_id);
    assert_eq!(
        fs::read_dir(share.path().join("objects")).unwrap().count(),
        1
    );
    assert_eq!(fs::read(shared.join("local")).unwrap(), b"legacy file");
    #[cfg(unix)]
    assert_eq!(
        fs::read_link(shared.join("link")).unwrap(),
        std::path::Path::new("../outside")
    );
}

#[test]
fn remove_unregisters_share_and_preserves_local_files() {
    let temporary = TempDir::new().unwrap();
    let shared_directory = temporary.path().join("shared");
    let data_directory = temporary.path().join("data");
    fs::create_dir_all(&shared_directory).unwrap();
    fs::write(shared_directory.join("keep.txt"), "keep").unwrap();
    syncbox()
        .env("SYNCBOX_DATA_DIR", &data_directory)
        .args(["init", shared_directory.to_str().unwrap()])
        .assert()
        .success();
    let status = syncbox()
        .env("SYNCBOX_DATA_DIR", &data_directory)
        .args(["status", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let status: Value = serde_json::from_slice(&status).unwrap();
    let share_id = status["shares"][0]["share_id"].as_str().unwrap();

    let output = syncbox()
        .env("SYNCBOX_DATA_DIR", &data_directory)
        .args(["remove", &share_id[..8]])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let output = String::from_utf8(output).unwrap();
    assert!(output.contains("Shared directory registration removed"));
    assert!(output.contains("Local directory and files were left unchanged"));
    assert_eq!(
        fs::read_to_string(shared_directory.join("keep.txt")).unwrap(),
        "keep"
    );
    assert!(!data_directory.join("shares").join(share_id).exists());
    let status = syncbox()
        .env("SYNCBOX_DATA_DIR", &data_directory)
        .args(["status", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let status: Value = serde_json::from_slice(&status).unwrap();
    assert_eq!(status, serde_json::json!({ "shares": [] }));
}

#[test]
fn status_on_an_empty_data_directory_is_machine_readable() {
    let temporary = TempDir::new().unwrap();
    let data_directory = temporary.path().join("data");
    let output = syncbox()
        .env("SYNCBOX_DATA_DIR", &data_directory)
        .args(["status", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let value: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value, serde_json::json!({ "shares": [] }));
    assert!(!data_directory.exists());
}

#[test]
fn peers_on_empty_state_does_not_create_data() {
    let temporary = TempDir::new().unwrap();
    let data = temporary.path().join("data");
    syncbox()
        .env("SYNCBOX_DATA_DIR", &data)
        .arg("peers")
        .assert()
        .success()
        .stdout("No shared directories registered\n");
    syncbox()
        .env("SYNCBOX_DATA_DIR", &data)
        .args(["peers", "--json"])
        .assert()
        .success()
        .stdout("{\"shares\":[]}\n");
    assert!(!data.exists());
}

#[test]
fn peers_human_output_lists_configured_initial_peers() {
    let temporary = TempDir::new().unwrap();
    let data = temporary.path().join("data");
    let shared = temporary.path().join("workspace");
    fs::create_dir(&shared).unwrap();
    let init = syncbox()
        .env("SYNCBOX_DATA_DIR", &data)
        .args(["init", shared.to_str().unwrap()])
        .assert()
        .success();
    let endpoint_id = std::str::from_utf8(&init.get_output().stdout)
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix("Endpoint ID: "))
        .unwrap();

    syncbox()
        .env("SYNCBOX_DATA_DIR", &data)
        .arg("peers")
        .assert()
        .success()
        .stdout(contains("Share: workspace\n"))
        .stdout(contains(
            "Runtime: stopped\nConnected peers: 0\nKnown peers: 0\n",
        ))
        .stdout(contains(format!("Initial peers:\n  {endpoint_id}\n")));
}

#[test]
fn peers_json_filters_shares_by_id_prefix() {
    let temporary = TempDir::new().unwrap();
    let data = temporary.path().join("data");
    for name in ["first", "second"] {
        let shared = temporary.path().join(name);
        fs::create_dir(&shared).unwrap();
        syncbox()
            .env("SYNCBOX_DATA_DIR", &data)
            .args(["init", shared.to_str().unwrap()])
            .assert()
            .success();
    }
    let status = syncbox()
        .env("SYNCBOX_DATA_DIR", &data)
        .args(["status", "--json"])
        .assert()
        .success();
    let status: Value = serde_json::from_slice(&status.get_output().stdout).unwrap();
    let share = &status["shares"][0];
    let share_id = share["share_id"].as_str().unwrap();
    let endpoint_id = iroh::SecretKey::generate().public().to_string();
    fs::write(
        data.join("shares").join(share_id).join("known_peers.json"),
        json!({ "format_version": FORMAT_VERSION, "peers": [{
            "endpoint_id": endpoint_id,
            "added_at_ms": 0,
            "last_seen_at_ms": null,
        }] })
        .to_string(),
    )
    .unwrap();

    let output = syncbox()
        .env("SYNCBOX_DATA_DIR", &data)
        .args(["peers", "--json"])
        .assert()
        .success();
    let all: Value = serde_json::from_slice(&output.get_output().stdout).unwrap();
    assert_eq!(all["shares"].as_array().unwrap().len(), 2);

    let other = status["shares"][1]["share_id"].as_str().unwrap();
    let prefix_len = share_id
        .bytes()
        .zip(other.bytes())
        .take_while(|(a, b)| a == b)
        .count()
        + 1;
    let output = syncbox()
        .env("SYNCBOX_DATA_DIR", &data)
        .args(["peers", &share_id[..prefix_len], "--json"])
        .assert()
        .success();
    let selected: Value = serde_json::from_slice(&output.get_output().stdout).unwrap();
    let expected = json!({
        "shares": [{
            "share_id": share_id,
            "name": share["name"],
            "local_directory": share["local_directory"],
            "endpoint_id": share["endpoint_id"],
            "runtime": "stopped",
            "connected_peers": 0,
            "known_peers": 1,
            "initial_peers": [share["endpoint_id"]],
            "peers": [{
                "endpoint_id": endpoint_id,
                "initial": false,
                "added_at": "1970-01-01T00:00:00.000Z",
                "last_seen": null,
                "connected": false,
                "transport": null,
                "remote_addr": null,
                "download_bytes_per_second": null,
            }],
        }]
    });
    assert_eq!(selected, expected);
}

#[test]
fn peers_displays_active_connection_in_text_and_json() {
    use syncbox::{
        manifest::current_time_ms,
        types::{PeerConnectionSnapshot, PeerTransport, RuntimeState, RuntimeStatus},
    };

    let temporary = TempDir::new().unwrap();
    let data = temporary.path().join("data");
    let shared = temporary.path().join("workspace");
    fs::create_dir(&shared).unwrap();
    let init = syncbox()
        .env("SYNCBOX_DATA_DIR", &data)
        .args(["init", shared.to_str().unwrap()])
        .assert()
        .success();
    let share_id = std::str::from_utf8(&init.get_output().stdout)
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix("Share ID: "))
        .unwrap();
    let lock = fs::File::options()
        .read(true)
        .write(true)
        .open(data.join("locks").join(format!("{share_id}.lock")))
        .unwrap();
    fs4::FileExt::lock(&lock).unwrap();
    let endpoint_id = iroh::SecretKey::generate().public().to_string();
    let mut status = RuntimeStatus::stopped(current_time_ms());
    status.process_id = std::process::id();
    status.state = RuntimeState::Running;
    status.connected_peers = 1;
    status.peer_connections.push(PeerConnectionSnapshot {
        endpoint_id: endpoint_id.clone(),
        transport: PeerTransport::Ipv6,
        remote_addr: Some("[2001:db8::1]:443".to_owned()),
        download_bytes_per_second: Some(1_572_864),
    });
    fs::write(
        data.join("shares")
            .join(share_id)
            .join("runtime-status.json"),
        serde_json::to_vec(&status).unwrap(),
    )
    .unwrap();

    syncbox()
        .env("SYNCBOX_DATA_DIR", &data)
        .arg("peers")
        .assert()
        .success()
        .stdout(contains(format!(
            "Peer: {endpoint_id}\n  Connection: connected via ipv6 ([2001:db8::1]:443)\n  Download: 1.5 MiB/s\n"
        )));

    let output = syncbox()
        .env("SYNCBOX_DATA_DIR", &data)
        .args(["peers", "--json"])
        .assert()
        .success();
    let report: Value = serde_json::from_slice(&output.get_output().stdout).unwrap();
    drop(lock);
    let share = &report["shares"][0];
    assert_eq!(share["connected_peers"], 1);
    assert_eq!(share["known_peers"], 0);
    assert_eq!(
        share["peers"],
        json!([{
            "endpoint_id": endpoint_id,
            "initial": false,
            "added_at": null,
            "last_seen": null,
            "connected": true,
            "transport": "ipv6",
            "remote_addr": "[2001:db8::1]:443",
            "download_bytes_per_second": 1_572_864,
        }])
    );
}

#[test]
fn peers_rejects_unregistered_share() {
    let temporary = TempDir::new().unwrap();
    syncbox()
        .env("SYNCBOX_DATA_DIR", temporary.path())
        .args(["peers", &ShareId([0; 32]).to_string(), "--json"])
        .assert()
        .failure()
        .stdout("")
        .stderr(contains("does not match a registered share"));
}

#[test]
fn peers_does_not_recreate_missing_device_identity() {
    let temporary = TempDir::new().unwrap();
    let data = temporary.path().join("data");
    let shared = temporary.path().join("workspace");
    fs::create_dir(&shared).unwrap();
    syncbox()
        .env("SYNCBOX_DATA_DIR", &data)
        .args(["init", shared.to_str().unwrap()])
        .assert()
        .success();
    let key = data.join("identity/device.key");
    fs::remove_file(&key).unwrap();

    syncbox()
        .env("SYNCBOX_DATA_DIR", &data)
        .arg("peers")
        .assert()
        .failure()
        .stdout("")
        .stderr(contains(
            "registered shares exist but the global device identity is missing",
        ));
    assert!(!key.exists());
}
