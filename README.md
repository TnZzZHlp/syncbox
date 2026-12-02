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

Protocol version 7 adds managed-share admission and checkpoint negotiation. It is incompatible
with earlier protocol versions, including for unmanaged shares. Stop the services, upgrade all
peers in a share, then restart them. Existing shares remain unmanaged until explicitly configured.
Do not downgrade any managed share or any share whose manifest exceeds the old limits.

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

On the owner device, keep synchronization running with:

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
`connected: false` with `null` transport and address. Last-seen timestamps are stored observations,
not live reachability checks.

`syncbox ticket` reprints an existing share credential. A ShareTicket is a bearer credential: anyone who obtains the complete ticket can join that share. Do not put tickets in logs or public issue reports.

`syncbox remove` unregisters the share only on the current device and leaves its local directory and files unchanged. Stop any running Syncbox service first. Removing a share does not revoke existing ShareTickets or affect other devices, and the share can be joined again later with a valid ticket.

## Managed shares

A managed share syncs through one designated owner; members do not exchange files directly.
Unmanaged shares continue to sync peer to peer and do not reclaim tombstones automatically.
A managed owner needs an absolute `SYNCBOX_AUTHORITY_DIR` in both the service and management
command environments. Use a private directory on local durable storage, separate from all shares
and from `SYNCBOX_DATA_DIR`. Preserve the current authority state independently of data backups
and never roll it back. If the authority is lost, migrate a verified copy to a new share ID.

To enable an existing share, stop synchronization on all devices, verify the intended roster,
then run on the owner:

```text
syncbox maintenance SHARE_ID start --member ENDPOINT_A --member ENDPOINT_B
```

Use `--solo` only when the owner really is the sole device. On each listed device, run
`syncbox maintenance SHARE_ID follow OWNER_ID GROUP` with the values printed by `start`.
Then resume synchronization. `syncbox maintenance SHARE_ID status` shows local capacity,
the checkpoint epoch and which members have confirmed the current manifest.

At 80% of either the 150,000-entry limit or the 64 MiB persisted-manifest limit, the owner
automatically reclaims tombstones once every current member has durably confirmed the same
manifest. The operation advances the checkpoint epoch without deleting live data. An offline
or unconfirmed member blocks reclamation; ordinary synchronization may continue. Durable
checkpoint confirmation currently requires Unix; a Windows member blocks reclamation but can
still participate in managed synchronization.

Retirement is a separate administrative action and does not delete tombstones. After 30 days
without an authenticated session, the owner uses `maintenance SHARE_ID propose-retirement PEER`.
Each remaining member uses `maintenance SHARE_ID approve-retirement PEER PROPOSAL`, then runs
synchronization to deliver the approval. The owner stops synchronization and commits with
`maintenance SHARE_ID retire PROPOSAL`. Contact from the candidate cancels the proposal.
Membership changes invalidate outstanding checkpoint confirmations.

To admit a new device or readmit a retired one, use `maintenance SHARE_ID add ENDPOINT_ID`
on the stopped owner, then share the new admission code privately. Remove any old registration
on the member, keep its old directory out of synchronization, and join into an empty directory:

```text
syncbox join SHARE_TICKET EMPTY_DIRECTORY --managed-owner OWNER_ID --managed-group GROUP --admission CODE
```

Do not restore a backup into a live managed directory or copy an old index over current state.
Keep stale files outside the share and review unsynchronized changes before importing them.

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
completed file against its SHA-256, including resumed files. There are no per-file or per-exchange
byte limits. Each exchange handles up to 256 files, with additional files left pending, and JSON
control frames are capped at 96 MiB.

## License

Licensed under either of:

- Apache License, Version 2.0
- MIT License
