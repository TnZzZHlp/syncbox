# Syncbox

Syncbox is a Rust command-line application for synchronizing multiple independent shared directories over a peer-to-peer Iroh network.

## Features

- One global Iroh device identity per installation.
- Independent `share_id` and `share_secret` for every shared directory.
- Binary, versioned `syncbox1:` ShareTickets with strict validation and checksums.
- Persistent application state in the operating system data directory, never in the shared directory.
- Runtime status with heartbeat, lock, PID, and stale-process detection.
- Local changes trigger a scan via filesystem notifications; a full scan still runs every 60 seconds
  to catch missed events. If watching fails, Syncbox falls back to scanning every 5 seconds.
- Unfiltered QUIC candidates through Iroh N0 discovery, with port mapping, automatic direct-path
  selection, and N0 relay fallback. Connections are reused across synchronization rounds and shares;
  each stream authenticates its share independently. Iroh prefers direct paths over relay paths and
  selects by biased RTT, not measured file-transfer throughput. The outgoing pool holds at most
  32 peers and evicts only unused connections; active streams retain connection leases.
- Each share scans and schedules peers independently. Scans are limited to four concurrent shares;
  outbound peer sessions are limited to eight globally and two per share. A slow peer does not block
  local scans or another peer's next exchange when a session slot is available.
- Independent peer retry backoff with jitter and rotating candidate selection. Connection attempts
  have a 20-second deadline and authentication a 10-second deadline. Blocked network reads and writes
  time out after 60 seconds without progress, rather than imposing a fixed total transfer duration.
  Incoming connections without active streams are released after 90 seconds of application inactivity.
  Busy receivers queue streams for up to 5 seconds instead of immediately resetting them.
- Local mDNS discovery is enabled by default for finding known peers without external DNS or a relay.
  It advertises the device Endpoint ID and IP addresses, not share credentials or file information.
  Set `SYNCBOX_DISABLE_MDNS=1` to disable it for both `run` and `join`; any value, including an empty
  value, disables it. If mDNS cannot start, synchronization continues with the other discovery services.
- Local address changes and relay reconnections wake peer retries, coalesced to at most once every
  5 seconds without discarding usable connections. Debug logs include connection reuse, selected
  IPv4/IPv6/relay path snapshots, setup time, and RTT.
- On Unix, POSIX permission bits for regular files and subdirectories are synchronized. Ownership,
  ACLs, extended attributes, and the selected shared-root directory's own mode remain local.
- Symbolic links are synchronized as links on Unix and never followed while scanning. Following
  Syncthing's cross-platform policy, Windows does not create or publish symbolic links: remote links
  are retained as unsupported state, reported by `syncbox status`, and do not block unrelated files.

## Upgrades

Protocol version 9 is incompatible with earlier protocol versions. Stop the services, upgrade
all peers in a share, then restart them. Ordinary shares remain peer to peer and do not reclaim
tombstones until a P2P roster is explicitly configured. A v1.5.0 owner-mode share does not start
on v1.5.1: migrate a verified copy to a new share ID, then synchronize the new members before
enabling reclamation. Do not downgrade a share after reclaiming tombstones.

## Quick start

Register a directory on the first device:

```text
syncbox init /path/to/shared-directory
```

Give the printed ShareTicket to another trusted device and join it there:

```text
syncbox join 'syncbox1:...' /path/to/shared-directory
syncbox run
```

On each device, keep synchronization running with:

```text
syncbox run
```

Useful commands:

```text
syncbox id
syncbox status
syncbox status --json
syncbox peers [SHARE_ID] [--json]
syncbox scan SHARE_ID
syncbox ticket SHARE_ID
syncbox remove SHARE_ID
```

`syncbox peers` lists known peers, currently connected peers, and configured initial peers for all
registered shares, or for one share selected by its ID or a unique prefix. It reads only local state
and does not contact peers. The `connected`, `transport`, and `remote_addr` JSON fields reflect the
latest authenticated inbound or outbound connection observations from `syncbox run`. `remote_addr`
is the selected path's IP address and port for `ipv4` or `ipv6`, or the relay URL origin for `relay`
(not the peer's IP). It is `null` for `pending` (no selected path) or `other`. Path changes and
disconnects are picked up on runtime updates, including the two-second heartbeat. When the runtime
is stopped or its heartbeat is stale, the connected count is zero and known peers show
`connected: false` with `null` transport and address. Each connected peer's download speed averages
file payload received on this share over the latest heartbeat interval (normally two seconds).
In JSON, `download_bytes_per_second` is zero for an idle peer and `null` when unavailable.
Last-seen timestamps are stored observations, not live reachability checks.

`syncbox ticket` reprints an existing share credential. A ShareTicket is a bearer credential: anyone who obtains the complete ticket can join that share. Do not put tickets in logs or public issue reports.

`syncbox remove` unregisters the share only on the current device and leaves its local directory and files unchanged. Stop any running Syncbox service first. Removing a share does not revoke existing ShareTickets or affect other devices, and the share can be joined again later with a valid ticket.

## Automatic P2P reclamation

Every member synchronizes directly with the other members. There is no owner or designated
coordinator. First finish ordinary synchronization on every device. Stop synchronization, give
each device a private, absolute `SYNCBOX_CONTROL_DIR` outside the shared directories and
`SYNCBOX_DATA_DIR`, and configure the **same complete roster** on every device:

```text
syncbox maintenance SHARE_ID configure --member ENDPOINT_A --member ENDPOINT_B --member ENDPOINT_C
```

The list includes the local device on each invocation. Check that every member prints the same
roster fingerprint, then resume synchronization. `--solo` is for a genuinely single-device share.
Keep each device's current control state independently of normal data backups; never roll it back
or run two copies of a device identity. A restored old manifest is fenced by the checkpoint epoch.
If the latest control state is lost, migrate a verified copy to a new share ID rather than copying
old data into a live share.

At 80% of either 150,000 manifest entries or 64 MiB of persisted manifest data, any member can
start reclamation after recently seeing the other members report the same manifest digest. A
member signs only after verifying that the deleted paths are absent and durable. Tombstones are
removed only after every current member has signed for the same digest. An offline member blocks
reclamation. A member that has already voted can exchange control messages but pauses data
synchronization until the round is decided. Automatic reclamation requires Unix confirmation
from each member; Windows members can sync but prevent reclamation.

Retirement is a separate decision and never deletes tombstones. After no direct authenticated
contact with the candidate for 30 days, each remaining member stops its local service and runs
`syncbox maintenance SHARE_ID approve-retirement PEER`, then resumes synchronization to exchange
signed ballots. Every remaining member must approve, and their votes must form a strict majority
of the former roster. A two-device share cannot retire an offline peer. A participant that has not
voted can run `syncbox maintenance SHARE_ID reject` to reject its current round. Decisions only
advance when the available ballots prove a result; network partitions cannot independently
commit different changes.

Use `syncbox maintenance SHARE_ID status` to check capacity, the current epoch and pending
ballots. Each roster supports up to 64 members and 1,024 decision rounds. Ordinary synchronization
continues when the decision history is full, but further retirement and reclamation require a
new share. A retired device's old state is rejected. This release supports retirement from the
configured roster, not in-place admission to it; use a new share ID and empty join directories
when forming a different or enlarged roster.

## State layout

Syncbox stores state under `/var/lib/syncbox` on Unix and `%LOCALAPPDATA%\syncbox` on Windows, unless `SYNCBOX_DATA_DIR` specifies an absolute path. The global device identity is stored at `identity/device.key`. Share-specific records are stored below `shares/<share_id>/`, and locks are stored below `locks/`. Syncbox does not create `.syncbox` or other state files inside synchronized directories.

## Service installation

Example service templates are included in:

- `packaging/systemd/syncbox.service`
- `packaging/openwrt/syncbox.init`

Set `SYNCBOX_DATA_DIR` to an explicit service-owned data directory when installing a system service.

## Build

Native Linux amd64 build:

```text
cargo build --release
```

Cross builds used for the release:

```text
CROSS_CONTAINER_ENGINE=podman cross build --release --target aarch64-unknown-linux-musl
CROSS_CONTAINER_ENGINE=podman cross build --release --target x86_64-pc-windows-gnu
```

## Current transfer limits

The current protocol streams file contents in binary chunks of up to 1 MiB, each prefixed by a
16-byte big-endian header: file index (u32, in the agreed transfer list), offset (u64), and payload
length (u32). Receivers validate the header before allocating payload storage and verify each
completed file against its SHA-256, including resumed files. Each exchange handles up to 1,024 files
and 256 MiB of total file size per direction. A file larger than 256 MiB is transferred on its own
and can still resume. Additional files are left pending. If the responding peer's manifest digest
has not changed during the exchange, its final response reuses the manifest already sent in that
exchange. JSON control frames are capped at 96 MiB.

## License

Licensed under either of:

- Apache License, Version 2.0
- MIT License
