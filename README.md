# Syncbox

Syncbox is a Rust command-line application for synchronizing multiple independent shared directories over a peer-to-peer Iroh network.

## Features

- One global Iroh device identity per installation.
- Independent `share_id` and `share_secret` for every shared directory.
- Binary, versioned `syncbox1:` ShareTickets with strict validation and checksums.
- Persistent application state in the operating system data directory, never in the shared directory.
- Runtime status with heartbeat, lock, PID, and stale-process detection.
- Filesystem notifications trigger scans of changed paths. A full scan runs hourly to catch missed
  events. If watching fails, Syncbox falls back to scanning every 5 seconds.
- Unfiltered QUIC candidates through Iroh N0 discovery, with port mapping, automatic direct-path
  selection, and N0 relay fallback. Connections are reused across synchronization rounds and shares;
  each stream authenticates its share independently. Iroh prefers direct paths over relay paths and
  selects by biased RTT, not measured file-transfer throughput. The outgoing pool holds at most
  32 peers and evicts only unused connections; active streams retain connection leases.
- Each share scans and schedules peers independently. Scans are limited to four concurrent shares;
  outbound peer sessions are limited to 32 globally and 16 per share. A slow peer does not block
  local scans or another peer's next exchange when a session slot is available, and multiple peers
  can concurrently transfer 256 KiB chunks for the same share with cross-peer tail hedging.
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

Upgrade every device in a share together. Wire protocol version 11 and Causal control protocol
version 4 add chunk indexes for incremental transfers. Older peers cannot sync with this release.
Each control and chunk stream uses a share-authenticated ephemeral ML-KEM-768 exchange and
ChaCha20-Poly1305 records over the existing Iroh QUIC/TLS connection.

After upgrading, `syncbox run` or `syncbox scan` automatically converts all registered legacy shares
in place, including shares previously configured with a fixed roster. The directory, Share ID,
share secret, device identity, and known peers stay the same. Already registered devices don't need
to rejoin or exchange new tickets. Identical local files are reused
without retransmission. Start the original creator when possible. If no ready peer is available,
a previously synchronized replica can initialize the Causal state when it connects to another
upgraded device. Differing local file versions are retained as conflicts, and new local files
are synchronized normally. `syncbox status` and `syncbox ticket` don't trigger conversion.

Conversion removes obsolete per-share state. If the old external state directory is still set
via `SYNCBOX_CONTROL_DIR` or `SYNCBOX_AUTHORITY_DIR`, conversion also attempts to remove that share's
obsolete control file. Neither setting is required to upgrade.

New and converted shares issue version 2 tickets with the same `syncbox1:` prefix. An existing
version 1 ticket can still register a new Causal replica in an empty directory.

## Quick start

Register a directory on the first device:

```text
syncbox init /path/to/shared-directory
```

Give the printed ShareTicket to another trusted device and join it there using an empty directory:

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
syncbox add-peer SHARE_ID ENDPOINT_ID
syncbox conflicts SHARE_ID
syncbox resolve SHARE_ID PATH [--keep VERSION | --delete]
syncbox scan SHARE_ID
syncbox sync [SHARE_ID]
syncbox ticket SHARE_ID
syncbox remove SHARE_ID
```

`syncbox sync` processes all registered shares, or one selected by ID or unique prefix. For a share
managed by `syncbox run`, it requests a full scan and immediate peer retries without waiting for
completion. Otherwise it scans locally without contacting peers. Failures are reported per share
and cause a nonzero exit after all selected shares have been processed.

`syncbox peers` lists known peers, currently connected peers, and configured initial peers for all
registered shares, or for one share selected by its ID or a unique prefix. It reads only local state
and does not contact peers. The `connected`, `transport`, and `remote_addr` JSON fields reflect the
latest authenticated inbound or outbound connection observations from `syncbox run`. `remote_addr`
is the selected path's IP address and port for `ipv4` or `ipv6`, or the relay URL origin for `relay`
(not the peer's IP). It is `null` for `pending` (no selected path) or `other`. Path changes and
disconnects are picked up on runtime updates, including the 30-second heartbeat. When the runtime
is stopped or its heartbeat is stale, the connected count is zero and known peers show
`connected: false` with `null` transport and address. Each connected peer's download speed averages
file payload received on this share over the latest heartbeat interval (normally 30 seconds).
In JSON, `download_bytes_per_second` is zero for an idle peer and `null` when unavailable.
Only currently authenticated and connected peers are advertised. An introduction does not update
`last_seen`, and the local runtime drops peers it has not seen for more than 30 days. An expired peer
can return through an introduction or an authenticated inbound connection. If two devices have both
forgotten each other, stop synchronization and use `syncbox add-peer SHARE_ID ENDPOINT_ID` on one of
them, then restart it. An endpoint ID can be obtained with `syncbox id`.

`syncbox ticket` reprints an existing share credential. A ShareTicket is a bearer credential: anyone who obtains the complete ticket can join that share. Do not put tickets in logs or public issue reports.

`syncbox remove` unregisters the share only on the current device and leaves its local directory and files unchanged. Stop any running Syncbox service first. Removing a share does not revoke existing ShareTickets or affect other devices, and the share can be joined again later with a valid ticket.

## Causal synchronization

Deletion removes versions the deleting device has already
seen, and the causal summary prevents those versions from returning. A genuine offline edit creates
a different version and is retained. When multiple versions survive, a deterministic choice is
shown in the shared directory. `syncbox conflicts SHARE_ID` lists the other versions and their local
recovery copies. Copy recovery files rather than editing the private content store. Stop
synchronization before running `syncbox resolve`; by default it keeps the displayed version.
`--keep VERSION` selects a listed version; `--delete` discards the observed versions of that path.
A child blocked by a missing or conflicting parent remains available as a conflict.

Causal summaries and live content objects are stored privately under the share's data directory.
The content store can use additional disk space roughly equal to the current files and retained
conflicts. Do not roll back or copy private replica state between devices. If that state is lost,
rejoin into an empty directory and review local unsynchronized files before importing anything.
Forgetting a peer does not remove its writer history. Causal state is limited to 150,000 live
versions, 64 MiB of encoded metadata, and 4,096 historical writers; exceeding a limit stops the
operation rather than discarding causal evidence.

## Locked and ignored files

Locked or changing files are deferred without deleting their last synced versions. Other changes still sync. With a watcher, Syncbox retries deferred paths after 5, 15, 30 and then 60 seconds. `syncbox status` reports skipped paths and scan failures until recovery.

Syncbox skips Office owner files such as `~$report.xlsx` and LibreOffice locks such as `.~lock.report.ods#`. For more exclusions, place a UTF-8 `.syncboxignore` (up to 64 KiB) at the share root. Syncbox never generates it; it syncs like any other file unless excluded.

Use one pattern per line. Blank lines and `#` comments are ignored. `*.tmp` matches any basename, `/build/` only the root build directory, and `reports/**/draft?.txt` any matching file under reports. Later `!` rules undo earlier matches, but cannot re-include children of a pruned directory. Adding a rule does not delete existing synced copies.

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

Each replica pulls missing content objects over authenticated chunk streams. Independent paths can
transfer chunks in parallel. Each chunk is at most 256 KiB; the sender verifies the requested range
against the active batch, and the receiver verifies each completed object against its SHA-256,
including resumed bytes. A batch is limited to 1,024 objects, 256 MiB of total object size, and a
64 KiB request frame. A larger object is transferred alone and can still resume. More objects are
requested in subsequent batches. Causal state exchange frames are capped at 96 MiB.

## License

Licensed under either of:

- Apache License, Version 2.0
- MIT License
