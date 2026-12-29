<!--
title: Split deployment
audience: operator
status: current
owner: maintainer
applies-to: 1.0.0 (tag v1.0.0)
last-verified: 2026-10-08
-->

# Split deployment

A split deployment runs the attacker-facing sensors on a disposable **collector** host and
everything else on a **control plane** host. The collector holds no database credential, no vendor
key and no console password, so if it is fingerprinted or taken over it is rebuilt rather than
cleaned. This page is the procedure for standing one up, checking that it works, and operating it,
including the parts the shipped tooling does not do for you.

For the single-host deployment see [deployment models](deployment-models.md). Everything there
still applies to the control plane except where this page says otherwise.

## How it fits together

```mermaid
flowchart LR
  subgraph C["Collector host"]
    SN["sensor-*"] --> LG["/var/log/propolis/SENSOR/..."]
    LG --> SH[shipper]
  end
  SH ==>|"TCP, mutual TLS"| GW
  subgraph CP["Control plane host"]
    GW[gateway] --> SP["/var/spool/propolis/gateway/COLLECTOR-ID/events.jsonl"]
    SP --> PR["propolis<br/>intake, review, feed, console"]
    PR --> DB[(PostgreSQL)]
  end
```

- The **shipper** tails the sensor logs it is given, batches up to 15 lines, and sends each batch
  with a sequence number and the hash of the batch before it
  (`crates/shipper/src/batcher.rs#Batcher::next_batch`, `crates/shipper/src/batcher.rs#MAX_RECORDS_FRAME_SAFE`).
  It is the last place that knows which sensor's log a line came from, so it applies the
  [origin policy](../reference/events-and-signals.md#what-a-log-line-may-claim-the-origin-policy)
  there: a line that parses as an event and claims another sensor's name, or a signal type,
  protocol, authentication or summary its sensor cannot produce, is dropped with a WARN and not
  shipped (`crates/shipper/src/batcher.rs#admit`). A sensor's own `sensor_stats` line is held to
  its log the same way: it is dropped unless it is well formed, names a known sensor and, in a log
  bound to a sensor, names that sensor, because past the shipper nothing can tell the telnet log's
  stats line from the ssh log's. A line that does not parse is shipped unchanged.
- The **gateway** accepts a connection only with a client certificate signed by its CA, takes the
  collector id from that certificate's CommonName rather than from anything the collector sends,
  checks each batch's hash and its place in the chain, and appends the lines byte for byte to one
  spool file per collector, synced to disk before it acknowledges the batch
  (`crates/collector-wire/src/tls.rs#server_config`, `crates/gateway/src/server.rs#handle_connection`,
  `crates/gateway/src/verify.rs#GatewaySink::accept`, `crates/gateway/src/spool.rs#SpoolWriter::write_records`).
- **Intake** on the control plane tails that spool file the way it tails a sensor log on a single
  host. Every line keeps its own `sensor` field, so one entry per collector is enough. The entry's
  name must not be a sensor's name or one of the shipped `cred-*` labels: such a name binds the
  log to that one sensor, every other sensor's lines in the stream would be refused, and that
  sensor's `sensor_stats` line would be stored under the bare sensor name, the control plane's
  own row (`config-check` fails such an entry as `spool-label-sensor`). Under any
  other name (the collector id is the convention) the stream may carry every known sensor, and
  intake still holds each line to its own sensor's row of the policy and refuses a line dated more
  than an hour ahead of the control plane's clock. The `sensor_stats` line each capturing sensor
  writes every minute is stored for that collector and sensor together, under the entry's name
  (`crates/intake/src/runner.rs#stats_key`), so the control plane's `/metrics` publishes each
  collector's capture counters with two labels, for example
  `propolis_sensor_capture_queue_dropped_total{collector="collector-01",sensor="ssh"}`, beside
  the control plane's own sensors, which keep the one label `sensor`. A collector that stops
  reporting shows `propolis_sensor_stats_stale` 1 for its own series only
  ([sensor stats](health-and-observability.md#sensor-stats)).
- Each end keeps its position in the chain on disk, as `last_seq` and `last_batch_hash` in a file
  named after the collector id (`crates/gateway/src/state.rs#CollectorState`,
  `crates/shipper/src/state.rs#ConfirmedState`). Equal `last_seq` values mean the two ends agree
  on the chain, not that the shipper has sent everything; see [step 5](#5-check-that-it-works).

The collector dials the gateway; the gateway never dials a collector. Captured sample bodies do not
cross: the shipper sends log lines only (`crates/shipper/src/main.rs#main`), so files a sensor
stores on the collector stay there and never reach the control plane's review or VirusTotal scanning.
The collector's own sensors age them out after 30 days (the sensor's pass, [retention](retention.md)),
which deletes the only copy of each body. The owner accepted that age-only pruning on 2026-10-20
until the planned `CustodyComplete` receipt lands; copy bodies off within 30 days if you need them
longer ([retention](retention.md#why-the-sensors-prune-their-own-spools)).

## What is and is not supported

Several parts of the split are not finished. Read this before building anything.

- **Certificates do not expire.** `provision` sets no validity period, so they carry the library's
  default of 1975 to 4096 (`crates/provision-certs/src/lib.rs#provision`). A collector is cut off by
  revoking its certificate, and one can be added or cut off without touching the others
  ([adding and revoking](#adding-and-revoking-a-collector)).
- **Quiet by default.** The gateway and the shipper log only errors unless `RUST_LOG` is set, so a
  healthy gateway prints nothing at all. The env files below set `RUST_LOG=info,rustls=error`: a set `RUST_LOG` replaces the built-in default that holds `rustls` and `russh` at `error`, so the example restates it for `rustls`.
- **The malware fetcher runs on the control plane.** If you enable it, it fetches attacker URLs
  from the control plane's own address, which the split otherwise keeps out of attackers' sight,
  and its guard against fetching from its own hosts does not know about the collector. Add the
  collector's public addresses to `PROPOLIS_FETCH_OWN_IPS` so a captured URL pointing at the
  collector is refused ([environment variables](../reference/environment-variables.md)).

Further limits that matter day to day are under [Known limitations](#known-limitations).

## An example: five sites

One control plane and four collectors, the layout this runbook assumes. Each collector dials out
to the gateway over mutual TLS, so the control plane accepts collector traffic on the gateway's
port only.

```geojson
{
  "type": "FeatureCollection",
  "features": [
    {"type": "Feature", "geometry": {"type": "Point", "coordinates": [-118.2437, 34.0522]},
     "properties": {"title": "Los Angeles", "description": "Control plane: gateway, PostgreSQL, console, feed", "marker-color": "#e0a43f", "marker-symbol": "star"}},
    {"type": "Feature", "geometry": {"type": "Point", "coordinates": [-96.7970, 32.7767]},
     "properties": {"title": "Dallas", "description": "Collector: sensors and shipper", "marker-color": "#8a6d3b"}},
    {"type": "Feature", "geometry": {"type": "Point", "coordinates": [-74.0060, 40.7128]},
     "properties": {"title": "New York", "description": "Collector: sensors and shipper", "marker-color": "#8a6d3b"}},
    {"type": "Feature", "geometry": {"type": "Point", "coordinates": [-80.1918, 25.7617]},
     "properties": {"title": "Miami", "description": "Collector: sensors and shipper", "marker-color": "#8a6d3b"}},
    {"type": "Feature", "geometry": {"type": "Point", "coordinates": [-46.6333, -23.5505]},
     "properties": {"title": "S\u00e3o Paulo", "description": "Collector: sensors and shipper", "marker-color": "#8a6d3b"}},
    {"type": "Feature", "geometry": {"type": "LineString", "coordinates": [[-96.7970, 32.7767], [-118.2437, 34.0522]]}, "properties": {"stroke": "#e0a43f", "stroke-width": 2}},
    {"type": "Feature", "geometry": {"type": "LineString", "coordinates": [[-74.0060, 40.7128], [-118.2437, 34.0522]]}, "properties": {"stroke": "#e0a43f", "stroke-width": 2}},
    {"type": "Feature", "geometry": {"type": "LineString", "coordinates": [[-80.1918, 25.7617], [-118.2437, 34.0522]]}, "properties": {"stroke": "#e0a43f", "stroke-width": 2}},
    {"type": "Feature", "geometry": {"type": "LineString", "coordinates": [[-46.6333, -23.5505], [-118.2437, 34.0522]]}, "properties": {"stroke": "#e0a43f", "stroke-width": 2}}
  ]
}
```

The collector ids are the names you give `provision-certs` (`sao-paulo`, `dallas`, `new-york`,
`miami`); see [step 2](#2-create-the-certificates).

## The short way

Two scripts do steps 2 to 4 for a site that should run the same sensors as the control plane's host.
The numbered steps below are the same work by hand, and explain each setting.

**1. Control plane, once.** Turn the existing host into one; its own sensors keep running and stay in
`PROPOLIS_SENSOR_LOGS`:

```sh
cargo build --release --workspace --locked
sudo deploy/install.sh --role control-plane
sudo deploy/collector-bundle.sh --gateway 203.0.113.10:9443 dallas
```

The address is this host's own, as the collectors reach it. The first run creates the CA and prints
the two commands that install the gateway's certificates. Run them, fill in `gateway.env`
([step 3.3](#3-set-up-the-control-plane)), and `sudo systemctl enable --now gateway`.

**2. Control plane, per site.** Run `collector-bundle.sh` with each id, and add its line to
`PROPOLIS_SENSOR_LOGS`, which it prints. Then `sudo systemctl restart propolis`.

**3. Each collector.** Move the host's own SSH server off port 22 first, log in on the new port, and
clone and build the repository. Then, with the bundle copied over:

```sh
sudo deploy/install.sh --role collector
sudo deploy/collector-join.sh --check dallas.tar
sudo deploy/collector-join.sh dallas.tar
```

`--check` changes nothing. It stops if another program holds a sensor's port, if the gateway does not
answer, or if the host is behind NAT and `--public-ip` was not given. The second command installs,
starts everything and returns when the gateway has acknowledged a new batch
(`deploy/collector-join.sh#acked`).

The bundle copies the env file of every sensor enabled on the control plane's host, without what
belongs to that host: its WAN maps, hostname, proxy settings and addresses. It carries
`canary.env` as well, so the sites recognise each other's [canaries](canaries.md). It never reads
`propolis.env` and refuses a sensor env file that holds a central secret. It holds the collector's
private key: send it over SSH, and delete it and the key on both hosts once the site has joined.

## 1. Build and install the binaries

Build and install on both hosts as for a single host ([installation](installation.md)).
Build the gateway, the shipper and `provision-certs` as well (`cargo build --release`; all three
end up in `target/release/`, and `provision-certs` is a deploy tool that is never installed).
Then give `deploy/install.sh` the host's role, from the top of the repository checkout:

```sh
# control plane: everything a single host gets, plus the gateway
sudo deploy/install.sh --role control-plane
# collector: the sensors and the shipper, and none of the daemon
sudo deploy/install.sh --role collector
```

Without `--role` the installer does what it always did (`--role single`). `--dry-run` prints the
actions for any role without touching the host. What each role adds or leaves out:

| Role | Adds | Leaves out |
| --- | --- | --- |
| `control-plane` | `propolis-gateway` user, `/etc/propolis/certs`, `/var/spool/propolis/gateway`, `/var/lib/propolis/gateway`, `propolis` in the `propolis-gateway` group, an empty `gateway.env`, the `gateway` binary and `gateway.service` | nothing |
| `collector` | `propolis-shipper` user in every sensor's group, `/etc/propolis/certs`, `/var/lib/propolis/shipper`, an empty `shipper.env`, the `shipper` binary and `shipper.service` | the `propolis` binary, unit and `propolis.env`, the backup and migration scripts and timer, the blocklist and backup-pull scripts, the fleet listener inventory and the deploy stamp |

A collector still gets the `propolis` account and its directories, because provisioning is shared
with the other roles; they hold nothing and no unit runs as it.

`install.sh` enables nothing but the log rotation timer (and the backup timer, except on a
collector), and neither host should enable what belongs to the other role: no sensor units on the
control plane, and on the collector neither `propolis.service` nor an `/etc/propolis/propolis.env`,
which is where the database credential would live.

## 2. Create the certificates

Choose two names:

- A **collector id**, made of letters, digits and hyphens, for example `collector-01`. The tool
  accepts more (`crates/provision-certs/src/lib.rs#is_safe_path_component`), but the control
  plane's `PROPOLIS_SENSOR_LOGS` splits its entries on `,`, so an id containing one cannot be
  listed there (`crates/propolis/src/config.rs#parse_sensor_logs`). The ids `ca` and `gateway`
  are refused.
- A **gateway name** for the gateway's certificate, for example `gateway.example.internal`. The
  shipper checks the certificate against this name but dials an address, so the name does not have
  to resolve in DNS (`crates/shipper/src/client.rs#ShipperClient::connect`).

Run the tool on the control plane, as root, into a directory only root can read. From the top of
the checkout:

```sh
sudo install -d -m 0700 /root/propolis-certs
sudo ./target/release/provision-certs /root/propolis-certs gateway.example.internal collector-01
```

For several collectors, list every id in the same run, for example
`provision-certs /root/propolis-certs gateway.example.internal sao-paulo dallas new-york miami`.
Each id gets its own `<id>.crt` and `<id>.key` under the one CA, and the tool refuses a duplicate
id, `ca` or `gateway` before writing anything. Install only that collector's own pair, plus
`ca.crt`, on each collector host; the other collectors' keys never leave the control plane.

For one collector it prints a `wrote` line for each of seven files
(`crates/provision-certs/src/main.rs#legacy`, `crates/provision-certs/src/lib.rs#provision`):

| File | Mode | Installed on |
|---|---|---|
| `ca.crt` | 0644 | both hosts |
| `ca.key` | 0600 | nowhere: it stays in this directory |
| `ca.crl` | 0644 | control plane |
| `gateway.crt` | 0644 | control plane |
| `gateway.key` | 0600 | control plane |
| `collector-01.crt` | 0644 | collector |
| `collector-01.key` | 0600 | collector |

> [!WARNING]
> Whoever reads `ca.key` can enrol a collector of their own. Keep the directory root-only, and move
> it to an offline machine if you rarely add collectors: nothing running needs it. Keep a copy too,
> since without it the next change to the fleet means a new CA on every host.

The tool refuses to run again into a directory that holds a `ca.key`, because a new CA would cut off
every collector.

### Adding and revoking a collector

Add one at any time, from the checkout on the machine that holds the directory:

```sh
sudo ./target/release/provision-certs --add-collector /root/propolis-certs miami
```

It writes `miami.crt` and `miami.key` and nothing else. The running gateway accepts the new collector
without a restart; install the pair and `ca.crt` on the new host (step 4) and add its spool to
`PROPOLIS_SENSOR_LOGS`.

Cut one off when its host is retired or may have been taken over:

```sh
sudo ./target/release/provision-certs --revoke-collector /root/propolis-certs miami
sudo install -m 0644 -o root -g root /root/propolis-certs/ca.crl /etc/propolis/certs/
sudo systemctl restart gateway
```

The revocation takes effect at that restart: the gateway reads `ca.crl` once, when it starts
(`crates/gateway/src/main.rs#main`), and only if `PROPOLIS_GATEWAY_CRL_PATH` names it. The restart
also drops any connection the collector still had. Lines it already sent stay in the ledger. The id
can be issued again with `--add-collector` for a rebuilt host, and the old certificate stays revoked
(`crates/provision-certs/src/lib.rs#revoke_collectors`).

A directory made before `ca.key` was kept cannot be extended. Create the certificates once more in
a new directory and reinstall them on every host; that is the last time it is needed.

## 3. Set up the control plane

1. `install.sh --role control-plane` (step 1) already created the gateway's user and the
   directories its unit expects (`deploy/gateway.service`); skip to step 2. On a host set up
   another way, create them by hand. All three must exist before the unit starts: it names them in
   `ReadOnlyPaths=` and `ReadWritePaths=` without the `-` prefix that would let systemd skip a
   missing path.

   ```sh
   sudo useradd --system --no-create-home --shell /usr/sbin/nologin --user-group propolis-gateway
   sudo install -d -m 0755 -o root -g root /etc/propolis/certs
   sudo install -d -m 0750 -o propolis-gateway -g propolis-gateway /var/spool/propolis/gateway
   sudo install -d -m 0700 -o propolis-gateway -g propolis-gateway /var/lib/propolis/gateway
   ```

2. Install the gateway's certificates:

   ```sh
   sudo install -m 0644 -o root -g root /root/propolis-certs/ca.crt /root/propolis-certs/ca.crl /root/propolis-certs/gateway.crt /etc/propolis/certs/
   sudo install -m 0600 -o propolis-gateway -g propolis-gateway /root/propolis-certs/gateway.key /etc/propolis/certs/
   ```

3. Fill in `/etc/propolis/gateway.env`, mode 0600, `root:root` (systemd reads it as root; the installer
   creates it empty, and creates no value in it):

   ```sh
   PROPOLIS_GATEWAY_BIND=0.0.0.0:9443
   PROPOLIS_GATEWAY_CA_CERT_PATH=/etc/propolis/certs/ca.crt
   PROPOLIS_GATEWAY_SERVER_CERT_PATH=/etc/propolis/certs/gateway.crt
   PROPOLIS_GATEWAY_SERVER_KEY_PATH=/etc/propolis/certs/gateway.key
   PROPOLIS_GATEWAY_CRL_PATH=/etc/propolis/certs/ca.crl
   RUST_LOG=info,rustls=error
   ```

   The bind is a literal `ip:port` on port 1024 or above. The unit runs with `PrivateUsers=yes`,
   so adding `CAP_NET_BIND_SERVICE` does not let it bind a lower port. Leave
   `PROPOLIS_GATEWAY_SPOOL_DIR` and `PROPOLIS_GATEWAY_STATE_DIR` unset: the unit can write only to
   their default paths. Every gateway variable is in the
   [environment variable reference](../reference/environment-variables.md#gateway).

4. Let intake read the spool (`--role control-plane` already did this; the command is the manual
   form). The gateway creates each collector's directory and file readable by
   its own group (the unit's `UMask=0027`), so the `propolis` user needs that group. Without it,
   intake finds nothing to read and says nothing about it
   (`crates/log-tailer/src/tailer.rs#LogTailer::read_batch`).

   ```sh
   sudo usermod -aG propolis-gateway propolis
   ```

5. In `/etc/propolis/propolis.env`, point intake at the collector's spool file, one `name:path`
   entry per collector. Use the collector id as the name, never a sensor's name (`ssh`, `vnc`,
   `cred-pg` and so on): a sensor's name binds the stream to that one sensor and intake would
   refuse every other sensor's lines in it:

   ```sh
   PROPOLIS_SENSOR_LOGS=collector-01:/var/spool/propolis/gateway/collector-01/events.jsonl
   ```

   The path is `<spool dir>/<collector id>/events.jsonl`. The name labels the tailer in logs and
   in the `sensor-down` and `intake-stalled` alerts; do not reuse a name the daemon gives one of
   its own subsystems (`crates/propolis/src/ops_alert/condition.rs#DAEMON_SUBSYSTEMS`). The file
   does not exist until the first batch arrives, and intake waits for it.

   Every collector needs its own entry, including one added later or given a new id when it is
   rebuilt: the gateway accepts and acknowledges a collector's batches whether or not intake reads
   its spool, so without the entry its evidence piles up unread and nothing else reports it.
   `sudo ./deploy/config-check.sh` reports a collector spool that no entry lists
   (`spool-unlisted`) and an entry whose name is not the collector id. Intake reads a newly listed
   spool from its start, so an entry added late still ingests what the file holds. The old id's
   spool, once intake has read it to its end, is moved out of the spool directory, as
   [Rebuilding a collector](#rebuilding-a-collector) describes.

6. Install and start the gateway, then restart `propolis` so it picks up the new group and log
   list. From the top of the checkout:

   ```sh
   sudo install -m 0644 deploy/gateway.service /etc/systemd/system/gateway.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now gateway.service
   sudo systemctl restart propolis.service
   ```

7. Open the gateway port (TCP 9443 above) in the host firewall to the collector's address only.
   The unit does not restrict source addresses itself
   (`deploy/gateway.service#IPAddressDeny=/IPAddressAllow=`).

## 4. Set up the collector

Install and enable the sensors this collector runs, as on a single host
([installation](installation.md)). `sensor-catchall` has no absolute default log path, so set
`PROPOLIS_CATCHALL_LOG_PATH=/var/log/propolis/catchall/events.jsonl` in its env file
([filesystem paths](../reference/filesystem-paths.md)). In the env file of each sensor that
captures files (`ssh`, `telnet`, `ftp`, `adb`), set `PROPOLIS_COLLECTOR_ID` to the collector id as
well: today it only labels the capture records those sensors keep on the collector, but the deploy
files expect it to match the shipper's. Then:

1. `install.sh --role collector` (step 1) already did this step; the commands are the manual form.
   Create the shipper's user, give it read access to every sensor's log through the sensors'
   groups, and create its state directory. A log the shipper cannot read ships nothing, with no
   error.

   ```sh
   sudo useradd --system --no-create-home --shell /usr/sbin/nologin --user-group propolis-shipper
   sudo usermod -aG propolis-catchall,propolis-ssh,propolis-telnet,propolis-redis,propolis-adb,propolis-http,propolis-ftp,propolis-smtp,propolis-tftp,propolis-mqtt,propolis-dns,propolis-cred propolis-shipper
   sudo install -d -m 0755 -o root -g root /etc/propolis/certs
   sudo install -d -m 0700 -o propolis-shipper -g propolis-shipper /var/lib/propolis/shipper
   ```

2. Copy the collector's three files from the control plane, where only root can read them, then
   delete the collector's key there; the `&&` deletes it only if the copy succeeded, since replacing
   it means [revoking](#adding-and-revoking-a-collector) the certificate and issuing another. The collector never needs `gateway.key`. On the control
   plane, with `collector` standing for the collector's SSH address:

   ```sh
   sudo tar -C /root/propolis-certs -cf - ca.crt collector-01.crt collector-01.key | ssh collector 'umask 077 && mkdir certs-in && tar -C certs-in -xf -' && sudo rm /root/propolis-certs/collector-01.key
   ```

   On the collector, install them and remove the copies:

   ```sh
   sudo install -m 0644 -o root -g root ~/certs-in/ca.crt ~/certs-in/collector-01.crt /etc/propolis/certs/
   sudo install -m 0600 -o propolis-shipper -g propolis-shipper ~/certs-in/collector-01.key /etc/propolis/certs/
   rm -r ~/certs-in
   ```

3. Fill in `/etc/propolis/shipper.env`, mode 0600, `root:root` (systemd reads it as root; the installer
   creates it empty, and creates no value in it):

   ```sh
   PROPOLIS_SHIPPER_GATEWAY_ADDR=203.0.113.10:9443
   PROPOLIS_SHIPPER_GATEWAY_DNS=gateway.example.internal
   PROPOLIS_SHIPPER_CA_CERT_PATH=/etc/propolis/certs/ca.crt
   PROPOLIS_SHIPPER_CLIENT_CERT_PATH=/etc/propolis/certs/collector-01.crt
   PROPOLIS_SHIPPER_CLIENT_KEY_PATH=/etc/propolis/certs/collector-01.key
   PROPOLIS_COLLECTOR_ID=collector-01
   PROPOLIS_SHIPPER_SENSOR_LOGS=ssh:/var/log/propolis/ssh/events.jsonl,catchall:/var/log/propolis/catchall/events.jsonl
   RUST_LOG=info,rustls=error
   ```

   - `PROPOLIS_SHIPPER_GATEWAY_ADDR` is a literal IP address and port; a host name is refused at
     startup (`crates/shipper/src/config.rs#load_config_from_env`).
   - `PROPOLIS_SHIPPER_GATEWAY_DNS` is the gateway name from step 2.
   - `PROPOLIS_COLLECTOR_ID` must equal the certificate's CommonName, or the shipper refuses to
     start (`crates/shipper/src/config.rs#validate_collector_id`).
   - `PROPOLIS_SHIPPER_SENSOR_LOGS` lists every log to ship as `name:path`, with the path each
     sensor actually writes. The name labels log lines and binds the log to a sensor: name each
     log after the sensor that writes it (`ssh`, `telnet`, `catchall`, and so on), and the shipper
     ships only that sensor's lines from it. A name that is not a sensor's leaves the log
     unbound (any known sensor's lines are shipped from it), and the name of a different sensor
     gets every line dropped, so a swapped name and path shows as
     `shipper: dropping a line the origin policy refuses for this log` in the journal. By default
     the path is `/var/log/propolis/<sensor>/events.jsonl`, except for `sensor-catchall` (set
     above) and `sensor-cred`, which writes one file per protocol it binds: `vnc.jsonl`,
     `mysql.jsonl`, `mssql.jsonl`, `postgresql.jsonl` (from `PROPOLIS_CRED_PG_BIND`) and
     `mongodb.jsonl` (from `PROPOLIS_CRED_MONGO_BIND`) under `/var/log/propolis/cred/`, each
     needing its own entry under its own name: `cred-vnc`, `cred-mysql`, `cred-mssql`, `cred-pg`,
     `cred-mongo`, for example `cred-pg:/var/log/propolis/cred/postgresql.jsonl`
     (`crates/sensor-cred/src/main.rs#main`, `crates/sensor-wire/src/origin.rs#bound_sensor`). A
     path the shipper cannot open, including a misspelled one, ships nothing and reports nothing,
     and the unit can read only under `/var/log/propolis`.

   Every shipper variable is in the
   [environment variable reference](../reference/environment-variables.md#shipper).

4. Install and start the shipper. From the top of the checkout:

   ```sh
   sudo install -m 0644 deploy/shipper.service /etc/systemd/system/shipper.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now shipper.service
   ```

The two hosts can come up in either order, and intake waits for the spool file to appear. The
shipper keeps trying for as long as the gateway is unreachable: each pass tries one connection per
entry in `PROPOLIS_SHIPPER_SENSOR_LOGS`, then waits one poll interval (1 s by default). A refused
connection fails at once, but when a firewall drops the packets each attempt waits for the
kernel's TCP connect timeout, because the shipper sets none.

## 5. Check that it works

1. The gateway is listening: `journalctl -u gateway.service` shows `gateway: listening` with the
   bind address.
2. The shipper is running: `journalctl -u shipper.service` shows
   `shipper: starting single multiplexed ship loop` with the collector id, and no repeated
   `shipper: failed to connect to gateway; will retry next pass` or
   `shipper: ship cycle IO error; will retry next pass`.
3. Make a sensor log something, for example by connecting to one of its ports from another
   machine. Then on the control plane:
   - the spool file exists and grows: `sudo ls -l /var/spool/propolis/gateway/collector-01/events.jsonl`;
   - intake is allowed to read it: `sudo -u propolis test -r /var/spool/propolis/gateway/collector-01/events.jsonl && echo readable`
     checks the file's modes, and
     `ps -o supgrp= -p "$(systemctl show -p MainPID --value propolis.service)"` must list
     `propolis-gateway`, which shows the running daemon has the group (if it does not, restart
     `propolis.service`);
   - the events reach the ledger: `propolis_events_ingested_total` on the console's `/metrics`
     goes up ([health and observability](health-and-observability.md)).
4. The two ends agree on the chain: `sudo cat /var/lib/propolis/gateway/collector-01.json` on the
   control plane and `sudo cat /var/lib/propolis/shipper/state/collector-01.json` on the collector
   show the same `last_seq`.
5. The shipper has sent everything from a log when the `offset` in that log's cursor file equals
   the log's size. The cursor file is named after the SHA-256 of the log's path
   (`crates/log-tailer/src/cursor.rs#DurableCursor::cursor_file_path`):

   ```sh
   log=/var/log/propolis/ssh/events.jsonl
   sudo stat -c %s "$log"
   sudo cat "/var/lib/propolis/shipper/cursors/$(printf '%s' "$log" | sha256sum | cut -d' ' -f1).json"
   ```

The fleet pane's **Collectors** table has one row per site: when any of its sensors last sent a
stats line (silent after ten minutes, the `collector-silent` alert's rule), how many sensors have
reported, and how many of the listeners the inventory declares for it are proven and confirmed. A
collector the inventory declares that has never reported shows as `never reported`. The table
appears once any collector has reported
(`crates/console/src/routes/fleet.rs#collector_rows`).

The console's fleet pane can prove the whole path on its own schedule. With the listener probe on,
the control plane connects to each collector listener, and a row reads ok only when that connect
succeeded and the line it produced has come back through the shipper, the gateway and intake
within two sweep intervals (`crates/fleet/src/health.rs#reach_level`,
`crates/intake/src/runner.rs#run_batch`). In a split, set all four of its values by hand in the
control plane's `/etc/propolis/propolis.env`:

```sh
PROPOLIS_FLEET_LISTENERS=collector-01/ssh/tcp/22
PROPOLIS_FLEET_COLLECTOR_ENDPOINTS=collector-01=198.51.100.7
PROPOLIS_FLEET_PROBE_ENABLED=true
PROPOLIS_FLEET_PROBE_SOURCE_IPS=192.0.2.20
```

- Each `PROPOLIS_FLEET_LISTENERS` entry is `collector/sensor/protocol/port`, and its collector
  field must be the collector id that `PROPOLIS_FLEET_COLLECTOR_ENDPOINTS` maps to the address the
  control plane dials; a listener with no endpoint is recorded as not probeable.
- `PROPOLIS_FLEET_PROBE_SOURCE_IPS` is the control plane's address as the collector's sensors see
  it, after any NAT. With the probe on and this unset, `propolis` refuses to start
  (`crates/propolis/src/config.rs#ConfigError::ProbeEnabledWithoutSources`). Set to the wrong
  address, intake does not recognise the probe's lines and the control plane scores its own address.
- `deploy/fleet-listeners.sh` cannot generate the inventory here: it reads the sensor env files,
  which live on the collector, and every install or upgrade on the control plane rewrites the file
  it generates with an empty inventory. A value in `propolis.env` wins because the unit loads that
  file last (`deploy/propolis.service#EnvironmentFile=/etc/propolis/propolis.env`). The variables
  are described in the
  [fleet health reference](../reference/environment-variables.md#fleet-health-the-consoles-fleet-pane).

## Operating it

### Upgrading

- **Order: control plane first, collectors after.** A sensor that records a shell reply puts it in
  a new field of its log line. An intake that predates the field ignores it, so a reply recorded
  while the collector runs the new build and the control plane the old one is dropped: the event
  is ingested without it and the console shows no reply for that command. The same order covers
  the cred sensor's connection and login summaries: an intake that predates them scores one as a
  single event, so a flooder's volume count is low, and a summary ingested that way stays counted
  once (nothing re-projects it). The hash chain stays intact. Upgrading the control plane first
  avoids both gaps.
- **Control plane.** `deploy/upgrade.sh` works as on a single host: it reinstalls and restarts
  `gateway.service` because the unit is enabled, then restarts `propolis`.
- **Collector.** `deploy/upgrade.sh` reads the role `install.sh` recorded in
  `/etc/propolis/role` (`deploy/upgrade.sh#ROLE_FILE`) and, for `collector`, makes the same pull
  checks and then installs and restarts only the sensors and the shipper: no daemon binary or unit,
  no backup, migration, blocklist, fleet inventory, deploy stamp or configuration check, and the
  shipper restarts last. The record is written by `install.sh` for every role. On a box installed
  before it existed, write it once with `echo collector | sudo tee /etc/propolis/role`: with no
  record the script assumes a single host, and it stops before building when it finds
  `shipper.service` enabled and `propolis.service` not, because a single-host upgrade would start
  the daemon there. A record that holds anything but `single`, `control-plane` or `collector` stops
  it the same way.

  Until a collector's shipper is upgraded, its sensors' `sensor_stats` counters on the control
  plane are only as trustworthy as its least trusted sensor. The control plane reads the whole
  spool under one label and stores a stats line under whatever known sensor it names; only the
  shipper can see which log a line came from, and a shipper from before this release ships every
  stats line from every log, so a compromised telnet sensor on that collector could keep
  `propolis_sensor_stats_stale{collector="<id>",sensor="ssh"}` at 0 after ssh died
  ([which log may report which sensor](health-and-observability.md#sensor-stats)). Such a
  shipper holds no line to the log it came from, evidence lines included; the control plane
  still holds each evidence line to its own sensor's row of the policy.

The shipper's frames carry a wire version with no negotiation
(`crates/collector-wire/src/frame.rs#VERSION`). A release that changes it has to reach both hosts
together, since a shipper on the other version stops at its first batch.

#### Following a restarted history

When the repository's history was restarted, the project moved to a successor repository, or
`main` was rewritten or moved back, the control plane follows with
`upgrade.sh --adopt-history=<commit>`
([a restarted history](upgrade-rollback-and-dr.md#a-restarted-history-or-a-successor-repository)).
The collectors follow by hand after it, with the same commit id. How the ordinary collector
procedure above behaves depends on the shape, and neither behaviour moves the collector:

- A `main` that does not descend from what the collector runs makes `git merge --ff-only`
  fail, as it should.
- A `main` that was moved back makes it print `Already up to date.` and change nothing. The
  collector then stays ahead of the control plane, which is the skew the order rule above
  exists to avoid.

In both cases use this instead, as the owner of the checkout, from the top of it. Every
command after the fetch names the id and none names the ref:

```sh
# Example - ID is the full commit id the control plane adopted, from a channel the remote does not control.
ID=<full commit id of the new main>
git remote get-url origin    # read it: the remote you mean (set-url first when moving)
# One command: each step runs only if the one before it succeeded.
[ "$(git symbolic-ref --quiet HEAD)" = refs/heads/main ] &&
[ -z "$(git status --porcelain --untracked-files=normal)" ] &&
OLD="$(git rev-parse --verify HEAD)" &&
git fetch --quiet --no-tags origin '+refs/heads/main:refs/remotes/origin/main' &&
[ "$(git rev-parse --verify 'FETCH_HEAD^{commit}')" = "$ID" ] &&
[ "$(git rev-parse --verify 'refs/remotes/origin/main^{commit}')" = "$ID" ] &&
{ [ ! -e /etc/propolis/upgrade-signers ] ||
  git -c gpg.format=ssh -c gpg.ssh.allowedSignersFile=/etc/propolis/upgrade-signers \
      -c gpg.ssh.program=ssh-keygen -c gpg.program=/bin/false -c gpg.x509.program=/bin/false \
      verify-commit "$ID^{commit}"; } &&
git diff --shortstat "$OLD" "$ID^{commit}" &&
git update-ref "refs/propolis/before-adoption/$(date -u +%Y%m%dT%H%M%SZ)" "$OLD" &&
git checkout --quiet --no-overwrite-ignore -B main "$ID^{commit}" &&
[ -z "$(git status --porcelain --untracked-files=no)" ] &&
[ "$(git rev-parse HEAD)" = "$ID" ] &&
git diff --no-renames --name-only --diff-filter=D -z "$OLD" "$ID^{commit}" |
    xargs -0 -r sh -c 'for p; do d="$p"; while [ "$d" != "${d%/*}" ]; do d="${d%/*}"; [ -L "$d" ] && continue 2; done; if [ -f "$p" ] || [ -L "$p" ]; then echo "still on disk: $p"; exit 1; fi; done' sh &&
echo "OK: the checkout is on the commit named" ||
echo "STOPPED: a step failed and nothing after it ran"
```

In order: the checkout is on `main`; the tree is clean; `main` and nothing else is fetched,
and this fetch delivered it; `origin/main` is the commit named; with a signers file on the
box, that commit carries a listed key's SSH signature; the number of files that differ is
printed, which is what you are accepting; the commit being left is recorded, because it is on
no branch afterwards and cannot be fetched again from a restarted history; the branch moves,
without replacing ignored files; and the result is the named commit, with no tracked file
differing from it and no file the new commit removed still on disk (a file reached through
a link the new commit put where a directory was is the link target's, not a leftover). A step
that fails prints `STOPPED` and leaves the rest undone.

Three things the block does on purpose. `"$ID^{commit}"` rather than the bare id: handed a
bare id as the start point, `git checkout -B` looks it up as a ref name first, and a tag of
that name would decide where the branch lands. `ID` is set before anything is fetched:
whatever a remote prints during a fetch is the thing being checked, never a source for the
id. And it moves `main` only: on a checkout that is on another branch, put that branch's name
in the first line and in the `-B` line; on a detached one, drop the first line and use
`git checkout --quiet --no-overwrite-ignore --detach "$ID^{commit}"`.

After `OK`, build as the same account with `cargo build --release --workspace --locked`, then
install and restart as root exactly as above.

### Rotating certificates

The certificates never expire, so rotation is a response to a leaked key. For one collector's key,
revoke it and issue the same id again ([adding and revoking](#adding-and-revoking-a-collector)); the
rest of this section is for a leaked `ca.key` or `gateway.key`. Create a new set in a new directory as in
step 2 with the **same** collector id, install the new files on both hosts as in steps 3.2 and 4.2
(including deleting the new `collector-01.key` from `/root/propolis-certs` once it is on the
collector), and restart `gateway.service` and `shipper.service`: each reads its certificates only
at startup. Both ends key the chain by collector id, not by certificate, so it carries over as long
as both hosts keep their state directories. Until both hosts hold the new files the shipper keeps
retrying, and nothing is lost unless the sensor logs rotate past lines it has not sent. If a host
was lost and rebuilt, also follow [Rebuilding a collector](#rebuilding-a-collector) or
[Backups and restores](#backups-and-restores).

### Rebuilding a collector

A collector rebuilt with the same id but an empty `/var/lib/propolis/shipper` starts its chain again
at 1 while the gateway still holds the old position. The shipper sees this at its first batch,
logs `shipper: this collector's chain has diverged from the gateway's` and exits non-zero
(`crates/shipper/src/client.rs#ship_cycle`, `crates/shipper/src/main.rs#run_ship_loop`). There are
two ways out:

- Give the rebuilt collector a new id: issue it with `--add-collector`, revoke the old one
  ([adding and revoking](#adding-and-revoking-a-collector)), replace the old `PROPOLIS_SENSOR_LOGS` entry with the new id's spool path and restart
  `propolis.service`, then set `PROPOLIS_COLLECTOR_ID` to the new id in the capturing sensors'
  env files (step 4) and set up the collector from step 4.2 with the new id. The old id's
  `sensor_stats` rows stay behind: `/metrics` goes on publishing them beside the new id's, for
  example `propolis_sensor_stats_stale{collector="collector-01",sensor="ssh"} 1`, with an age
  that only grows, and an alert on `stale == 1` keeps firing. Delete them by hand once the old
  spool is retired (below), not before: while intake is still reading the old spool it stores
  that collector's last stats lines again.

  The old id's spool directory stays under the gateway spool as well. Once intake has read it in
  full (its cursor, found as under [Disk space](#disk-space), shows an `offset` equal to the file's
  size, and `sudo ./deploy/config-check.sh` counts it in the `gateway-spool` row as read to the end
  and no longer listed, which it does once the file has not been written for ten minutes), move it
  out of the spool directory. Keep it under `/var/spool/propolis`,
  which the [documented archive](backup-and-restore.md) holds:

  ```sh
  sudo install -d -m 0750 -o propolis-gateway -g propolis-gateway /var/spool/propolis/gateway-retired
  sudo mv /var/spool/propolis/gateway/collector-01 /var/spool/propolis/gateway-retired/
  ```

  If `config-check` instead fails the old id with `spool-unlisted` and says bytes were written
  after intake stopped reading it, put its entry back beside the new one and restart
  `propolis.service`; intake resumes from its saved position. Remove the entry again once the
  cursor reaches the end. Then delete the old id's `sensor_stats` rows, by its `collector` label
  as `/metrics` prints it, with the statement under
  [sensor stats](health-and-observability.md#sensor-stats); it deletes no other collector's rows.
  A collector retired for good is handled the same way.
- Or reset the chain on both sides, so both restart at 1 together:
  1. stop `shipper.service` on the collector, then `gateway.service` on the control plane;
  2. delete `/var/lib/propolis/gateway/<collector id>.json` on the control plane and
     `/var/lib/propolis/shipper/state/<collector id>.json` on the collector;
  3. start `gateway.service`, then `shipper.service`.

  The gateway holds chain state in memory, so deleting its file while it runs changes nothing. The
  shipper's read positions are separate files and stay as they were, so nothing already sent is
  sent again, and new lines go on appending to the same spool file.

Resetting only one side always ends in a stop: a gateway with no state rejects the shipper's next
batch as a sequence gap, and a shipper with no state diverges as above. One case stops a batch
late. If the gateway had accepted exactly one batch from the collector (`last_seq` 1) when the
shipper's state was lost, the shipper's first batch is taken as a resend of that one and dropped,
and its lines are lost. The shipper logs nothing for it; the gateway logs
`gateway: batch reuses the last accepted seq with different content` (see
[Troubleshooting](#troubleshooting)). The next batch then fails the gateway's hash check and
the shipper stops with `shipper: gateway rejected a batch` (`reason=HashMismatch`). Resetting both
sides whenever a collector's state is lost avoids it.

### Backups and restores

The [documented archive](backup-and-restore.md) already holds the gateway spool, which is under
`/var/spool/propolis`. The chain state is not worth backing up: after either host is restored or
rebuilt, the two sides' positions no longer agree, and the only way forward is to reset both
(above). A restore also costs events, in two ways:

- Batches the gateway accepted after the backup was taken are not sent again after the reset,
  because the shipper's read positions are past them.
- A restored spool file is a new file to intake, which reads it from the start whether or not its
  cursors were restored (`crates/log-tailer/src/cursor.rs#DurableCursor::detect_rotation`), and
  records every event in it that the database already holds a second time.

On a rebuilt control plane, before unpacking any part of the archive (the restore procedure
unpacks `/etc/propolis` first), run `deploy/provision.sh`, which creates the `propolis` user, and
then step 3.1's `useradd` and step 3.4's `usermod`. `provision.sh` does neither of those two, and
`tar` maps each file's owner by name, so `propolis-gateway` has to exist when the gateway's files
are unpacked. The archive's `/etc/propolis` already holds what steps 3.2, 3.3 and 3.5 write, and
`/root/propolis-certs` is not in it. After unpacking, run step 3.1's `install -d` commands (the
gateway's state directory is not in the archive), steps 3.6 and 3.7, and reset the chain.

### Disk space

- **Control plane.** Each collector's spool file grows without limit; the shipped rotation policy
  covers the sensor logs only (`deploy/logrotate-sensors.conf`). With `PROPOLIS_OPS_ENABLED=true`
  (it is off by default), ops-alert's disk check watches the filesystem holding
  `/var/spool/propolis`, which includes the gateway spool unless it is mounted separately
  (`crates/propolis/src/main.rs#ops_spool_root`,
  `crates/propolis/src/ops_alert/conditions/capacity.rs#Capacity::evaluate`). To reclaim the space,
  stop `shipper.service`, wait until intake has read the file to its end (its cursor, found under
  `/var/lib/propolis/cursors` the way step 5.5 finds the shipper's, shows an `offset` equal to the
  file's size), empty the file with
  `sudo truncate -s 0 /var/spool/propolis/gateway/collector-01/events.jsonl`, and start the shipper
  again. Intake treats the emptied file as rotated and reads new lines from its start. Do not
  rotate it with `copytruncate`: lines appended between the copy and the truncate are lost after
  the collector was told they were stored.
- **Collector.** Each sensor trims its own capture spool (`/var/spool/propolis/ssh`, `telnet`,
  `ftp`, `adb`, `tftp`, `mqtt`): files older than 30 days are removed at start and hourly, in the
  sensor, so the collector needs no daemon for it ([retention](retention.md)). A sensor that
  reaches its 100 MB budget inside that window refuses later bodies but still records the upload
  event, marked not stored ([queue and spool](queue-and-spool.md)). The sensor logs rotate by
  `copytruncate` at 100 MB. The shipper uses the same tailer as intake, so lines it had not sent
  when a log was rotated, for example during a gateway outage, are read from `events.jsonl.1`
  before the new file, and the rotation guard skips a log whose `.1` it has not finished (it reads
  the shipper's cursor under `PROPOLIS_SHIPPER_CURSOR_DIR`). Only a `.1` that is missing,
  compressed or another generation's loses them, with a journal WARN from the shipper and no
  alert on a collector, which does not run the ops monitor.

## Troubleshooting

With `RUST_LOG=info`. Each message is quoted from its start, as the binaries print it.

| What you see | Likely cause | What to do |
|---|---|---|
| Nothing at all in the gateway or shipper journal | `RUST_LOG` unset, so only errors are logged | Add `RUST_LOG=info` to the env file and restart |
| `refusing to start` or `gateway: failed to start server`, repeating every 5 s (gateway) or 10 s (shipper) | a missing or malformed variable; an unreadable certificate or key; a certificate and key that do not parse or do not belong together (`failed to build TLS ... config`); a bind address in use or not on this host; or `shipper: COLLECTOR_ID does not match the client certificate` | Read the first error line; check file ownership from steps 3.2 and 4.2 |
| `shipper: failed to connect to gateway; will retry next pass`, repeating | wrong `PROPOLIS_SHIPPER_GATEWAY_ADDR`, the firewall, the gateway is down, or `PROPOLIS_SHIPPER_GATEWAY_DNS` or `ca.crt` does not match the gateway's certificate. With `BadSignature` in the error, the collector's `ca.crt` comes from a different `provision-certs` run than the gateway's certificate, for example after it was run again and only the control plane got the new files | `sudo ss -ltn` on the control plane; check the firewall; compare the name with step 2; for `BadSignature`, install one run's files on both hosts and restart both units |
| Gateway logs `tls handshake failed; dropping connection` with `BadSignature`; once it has events the shipper logs `shipper: ship cycle IO error; will retry next pass` with `DecryptError` on every pass | the collector's certificate and key come from a different `provision-certs` run than the gateway's `ca.crt`, while the collector's own `ca.crt` matches the gateway (it got the new `ca.crt` but kept its old certificate and key) | Install one run's files on both hosts and restart both units |
| `shipper: ship cycle IO error; will retry next pass` about every two minutes, only while a backlog drains | the gateway closes every connection after `PROPOLIS_GATEWAY_MAX_DURATION_SECS` (120 s) | Expected; nothing is lost |
| `shipper: this collector's chain has diverged from the gateway's` | a rebuilt collector, or lost shipper state | [Rebuild or reset](#rebuilding-a-collector) |
| Gateway logs `gateway: batch reuses the last accepted seq with different content; acknowledged as Duplicate without storing it` (ERROR) | the shipper never saw the gateway's answer for a batch the gateway stored, and its record of that batch is gone (its state directory was deleted or restored, or the in-flight record was deleted by hand; with the record intact the shipper resends the same batch and this does not happen), so it built a different batch under the same number: more lines from the same log, or the next log in the pass. Nothing from this batch of `records` lines was stored, and the shipper has moved past all of them. When it read the same log again, the batch begins with the lines of the earlier batch under that seq, which are stored, so only the lines after those are missing; from another log, or after a lost or restored state file, all of them are. The gateway cannot tell which. `suppressed_batches` and `suppressed_records` count the further such batches since the previous line, which is logged at most once a minute per `collector_id` | On that collector, read the shipper journal just before the line for a connection error, timeout or restart, and check whether its state under `/var/lib/propolis/shipper` was deleted or restored. The shipper's next batch is rejected with `reason=HashMismatch`: reset the chain on both sides, see [Rebuilding a collector](#rebuilding-a-collector). The shipper keeps its read positions, so it then sends the lines after the missing ones but never the missing ones. Once it has caught up, copy `/var/spool/propolis/gateway/<collector id>/events.jsonl` to the collector and list each sensor log's lines the spool does not hold, for example `grep -Fxv -f events.jsonl /var/log/propolis/ssh/events.jsonl`, and the same for its `.1`. Those are the missing lines, apart from any the shipper dropped with a warning (`shipper: dropping a line the origin policy refuses for this log`) and any older than a spool file emptied to reclaim space. They stay in the sensor log until it rotates past them |
| `shipper: a batch was sent and never acknowledged, and its log no longer yields the same lines` (the shipper then stops), or `shipper: an unacknowledged batch belongs to a log that is no longer configured` (it refuses to start) | a batch was in flight when the connection or the shipper died, and its log was rotated, truncated or removed from `PROPOLIS_SHIPPER_SENSOR_LOGS` before it could be resent | Put the log back, or delete `<collector id>.inflight.json` in `/var/lib/propolis/shipper/state`: the gateway may hold that batch (its lines ship again) or may never have received it (they are lost); see [Known limitations](#known-limitations) |
| `shipper: gateway rejected a batch` with `reason=SeqGap` or `reason=HashMismatch` | the gateway's state was lost or restored from an older backup, or the shipper's state was lost when the gateway had accepted exactly one batch | Reset the chain on both sides |
| `shipper: gateway rejected a batch` with `reason=Oversize` | a blank line in a sensor log: the gateway refuses an empty record | Not cleared by a reset or restart; see [Known limitations](#known-limitations) |
| Spool file grows, nothing is ingested | the running `propolis` does not have the `propolis-gateway` group, or `PROPOLIS_SENSOR_LOGS` names another path | Step 5.3's checks; steps 3.4 to 3.6 |
| One sensor's events never arrive | the shipper cannot read that log, or its path in `PROPOLIS_SHIPPER_SENSOR_LOGS` is not the file the sensor writes | Step 4.1; the paths in step 4.3 |
| `systemctl status shipper` shows `activating (auto-restart)` and a climbing restart count | a stop the shipper cannot recover from: it exits, and `Restart=always` starts it into the same stop again | Treat it as stopped and fix the cause in the journal |

## Known limitations

Each of these is a defect or an unbuilt part of the split, not a setup mistake.

- A blank line in a sensor log stops the shipper for good. The gateway refuses the batch holding
  it as oversize, the shipper stops, and after any restart it reads the same batch again, so the
  lines before and after it are not shipped either (`crates/collector-wire/src/frame.rs#decode_frame`,
  `crates/shipper/src/batcher.rs#Batcher::next_batch`). The sensors do not write blank lines
  themselves; one appears only if something else writes to the log.
- `PROPOLIS_GATEWAY_READ_TIMEOUT_MS` and `PROPOLIS_GATEWAY_IDLE_TIMEOUT_MS` are validated but not
  applied, so a connection that stops sending holds one of the gateway's connection slots until
  `PROPOLIS_GATEWAY_MAX_DURATION_SECS` runs out (`crates/gateway/src/server.rs#handle_connection`).
- The shipper bounds the dial (TCP connect plus handshake, 20 s) and each batch (write plus ack,
  60 s). A gateway that accepts a connection but never completes the handshake or never answers a
  batch costs one such wait and then a logged error (`shipper: failed to connect to gateway` or
  `shipper: ship cycle IO error`); the batch is re-read and resent on the next pass
  (`crates/shipper/src/client.rs#ShipperClient::connect`, `crates/shipper/src/client.rs#ShipperClient::send_batch`).
- If the shipper cannot write its state after the gateway accepted a batch (a full or read-only
  disk), every batch it builds while the write keeps failing is taken as a resend and dropped, and
  the first batch after the write succeeds again is rejected, which stops it
  (`crates/shipper/src/client.rs#ship_cycle`).
- Delivery is at least once, and a line delivered twice becomes a second event row; the dedup
  window only keeps it from adding score (`crates/core-scoring/src/scoring/constants.rs#DEDUP_WINDOW_SECONDS`).
- A lost acknowledgement costs nothing while the shipper's state is intact. Before it first sends a
  batch the shipper writes down which log it came from, how many lines it read and its hash
  (`<collector id>.inflight.json` in its state directory, `/var/lib/propolis/shipper/state`). If
  the answer never arrives (a reset connection, the 60 s batch timeout, a restart), that batch
  keeps the sequence number: no other log builds a batch until its own log has rebuilt exactly
  those lines, and the gateway's `Duplicate` then proves it holds them
  (`crates/shipper/src/client.rs#ship_cycle`, `crates/shipper/src/state.rs#InFlight`).
  Two cases stop the shipper instead of guessing, each with an error naming the record: the log
  was rotated or truncated in between, so the batch cannot be rebuilt
  (`StopReason::InFlightLost`), or the log is no longer in `PROPOLIS_SHIPPER_SENSOR_LOGS`, which
  stops it at start. Deleting the record is the operator's decision: the gateway may already hold
  those lines (they ship again) or may never have received them (they are lost). A record that
  cannot be parsed also stops the shipper at start, rather than being ignored. The residual is a
  deleted or lost state directory, which loses the record with it; the gateway's
  `batch reuses the last accepted seq` error is how that shows (see
  [Troubleshooting](#troubleshooting)).
- A line the control plane's database refuses is quarantined on the control plane, in
  `/var/lib/propolis/quarantine` (`PROPOLIS_QUARANTINE_DIR`), under the collector's label: the
  collector's own log is not touched, and the gateway has already acknowledged the line
  ([quarantined intake lines](health-and-observability.md#quarantined-intake-lines)).
- `collector-silent` pages when no sensor of a collector has sent a `sensor_stats` line for ten
  minutes, which covers a dead host, a lost route, a stopped shipper and a down gateway (all
  collectors silent is Critical)
  ([health and observability](health-and-observability.md),
  `crates/propolis/src/ops_alert/conditions/collector.rs#CollectorSilent`). It cannot see a
  collector that has never reported, and a decommissioned one pages until its `sensor_stats` rows
  are deleted. `intake-stalled` remains the alert for an intake that falls behind a file it can
  read (`crates/propolis/src/ops_alert/conditions/intake.rs#IntakeStalled`).
- Each event from a collector carries `metadata.collector`, the id the gateway took from the
  collector's certificate (`crates/intake/src/converter.rs#stamp_collector`), so the ledger can
  tell sites apart; a line cannot name another collector, because the stamp replaces any such
  value. Events from before this change, and from sensors on the control plane itself, have no
  key. The fleet pane's probe confirmation is per collector: a probe line read from one collector's
  spool confirms only that collector's listener, so a working site cannot turn another site's row
  green (`crates/fleet/src/store.rs#confirm_sensor`, `crates/intake/src/runner.rs#run_batch`). A
  probe line from a sensor on the control plane itself still confirms every collector's row for
  that sensor. The pane's **Last event** and **24h** columns are per collector: the hourly
  roll-ups they are summed from carry the collector, so two collectors running the same sensor each
  show their own numbers (`crates/core-scoring/migrations/0029_event_rollup_collector.sql#collector`,
  `crates/console/src/routes/fleet.rs#attribute`). An event with no stamp goes to the one collector
  that declares its listener. When several do, it is shown on a `collector not recorded` row of its
  own and counted on none of them, so a control plane that runs sensors beside collectors declaring
  the same listener sees its own events on that row, not on its inventory row.
- The origin policy separates the sensors of a collector from each other, `sensor_stats` lines
  included, only once the collector runs a shipper from this release (see
  [Upgrading](#upgrading)), and never the collector from the control plane. The shipper runs on the collector and the batch it sends carries no record
  of which log a line came from, so a collector that is compromised as a whole (its shipper, its
  certificate key, or root on the host) is still trusted for every sensor it could run: it can
  send any line that fits some known sensor's row. The control plane refuses only what no sensor
  could write, a line under an unknown sensor name, and a line dated more than an hour ahead.
- A line the shipper drops is logged and counted in the shipper's journal
  (`shipper: this cycle dropped lines the origin policy refuses for this log`) and nowhere else:
  it never reaches the control plane, so `propolis_events_rejected_total` does not see it.
- `propolis`, `console` and the sensors default to `info` when `RUST_LOG` is unset; every other
  binary logs only errors ([environment variables](../reference/environment-variables.md#rust_log)).

## Related

- [Deployment models](deployment-models.md) - the single-host deployment this extends.
- [Environment variables](../reference/environment-variables.md) - every `PROPOLIS_GATEWAY_*` and
  `PROPOLIS_SHIPPER_*` variable.
- [Outbound controls](../security/outbound-controls.md) - the collector's one outbound connection.
- [Backup and restore](backup-and-restore.md) and [upgrade, rollback and DR](upgrade-rollback-and-dr.md).
