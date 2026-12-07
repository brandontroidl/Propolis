<!--
title: Events and signals reference
audience: developer
status: current
owner: maintainer
applies-to: 1.0.0 (tag v1.0.0)
last-verified: 2026-10-09
-->

# Events and signals reference

Canonical owner of the sensor-to-intake wire format, the sample side-channel
reference, the signal types and their meanings, and the signal weight table. The
persisted schema those events land in is owned by [database.md](database.md); scoring
math is owned by [scoring-and-feed.md](scoring-and-feed.md).

## SensorEvent wire format (`crates/sensor-wire/src/lib.rs`)

A frozen NDJSON record - one line per event, no embedded `\n` or `\r` (test
`ndjson_single_line`, `crates/sensor-wire/src/lib.rs#ndjson_single_line`). A single definition is shared by every sensor
(producer) and by intake (consumer), so the wire shape has one source of truth.
`WIRE_VERSION = 1` (`crates/sensor-wire/src/lib.rs#WIRE_VERSION`), `VERSION_MARKER = "sensor-wire"` (`crates/sensor-wire/src/lib.rs#VERSION_MARKER`).

`SensorEvent` struct (`crates/sensor-wire/src/lib.rs#SensorEvent`), 12 fields:

| field | type | notes |
|---|---|---|
| `v` | u32 | wire version (`WIRE_VERSION`, currently 1) |
| `source_ip` | IpAddr | attacker source |
| `wan_ip` | Option\<IpAddr\> | serializes as `"wan_ip":null` when None (test `null_wan_ip_serializes`, `crates/sensor-wire/src/lib.rs#null_wan_ip_serializes`) |
| `sensor` | String | sensor name; a claim, not proof: intake holds it to the log the line was read from ([origin policy](#what-a-log-line-may-claim-the-origin-policy)) |
| `signal_type` | String | plain string, **not** the enum - keeps sensor-wire free of a core-scoring dependency; intake validates it against the known set (`crates/sensor-wire/src/lib.rs#SensorEvent`) and against what its sensor can emit |
| `protocol` | String | plain string, same rationale |
| `authenticated` | bool | |
| `observed_at` | DateTime\<Utc\> | RFC 3339 via chrono's default serde - **must** match `hashing.rs`; switching to `ts_microseconds` (integer timestamp) would break the hash chain (`crates/sensor-wire/src/lib.rs#SensorEvent`). Stored to the microsecond; a leap second (second 60) is stored as the first second of the next minute (`crates/core-scoring/src/repository/events.rs#normalize_in_place`) |
| `metadata` | serde_json::Value | free-form per-signal detail: strings, booleans, numbers, arrays and objects. A number is an integer or a whole-number float below 1e15 in size (the summaries' `window_secs` is written as `600.0`). A float with a fraction, a negative zero, or one of 1e15 or more anywhere in it gets the line rejected, because JSONB does not return those as written and the chain hash is checked over what is read back (`crates/core-scoring/src/domain/types.rs#float_survives_jsonb`) |
| `sample` | Option\<SampleRef\> | side-channel file reference (see below) |
| `session_id` | Option\<Uuid\> | `#[serde(default, skip_serializing_if = "Option::is_none")]` - omitted from JSON when None; older records without the key still deserialize (test `deserialize_without_session_id`, `crates/sensor-wire/src/lib.rs#deserialize_without_session_id`) |
| `occurrence_id` | Option\<Uuid\> | `#[serde(default, skip_serializing_if = "Option::is_none")]` - UUIDv7 minted once per event at emit time (`EventEmitter::append`), stable across replays so intake can dedup exactly (`crates/sensor-wire/src/lib.rs#SensorEvent`) |

A sensor emits raw facts only. `weight`, `confidence`, and `category` are **not** on
the wire - they are derived downstream by `EventInput::from_signal` from the [signal
weight table](#signal-weight-table), so a sensor never computes them.

`signal_type` and `protocol` are plain strings so the crate needs no dependency on
core-scoring or its database layer. The wire values match core-scoring's serde
Deserialize casing exactly; see the [serde casing note](database.md#serde-casing-asymmetry-hash-chain-critical).
Sensor-emittable constants are provided so literals are not hand-typed:

- Signal (`crates/sensor-wire/src/lib.rs#SIGNAL_CATCHALL_PROBE`, `crates/sensor-wire/src/lib.rs#SIGNAL_HONEYPOT_CONNECTION`, `crates/sensor-wire/src/lib.rs#SIGNAL_HONEYPOT_LOGIN_ATTEMPT`, `crates/sensor-wire/src/lib.rs#SIGNAL_HONEYPOT_COMMAND_EXEC`, `crates/sensor-wire/src/lib.rs#SIGNAL_HONEYPOT_MALWARE_UPLOAD`, `crates/sensor-wire/src/lib.rs#SIGNAL_HONEYPOT_FILE_DOWNLOAD`), the subset a sensor can emit: `catchall_probe`,
  `honeypot_connection`, `honeypot_login_attempt`, `honeypot_command_exec`,
  `honeypot_malware_upload`, `honeypot_file_download`, plus the telemetry constant
  `honeypot_session_end` (`crates/sensor-wire/src/lib.rs#SIGNAL_HONEYPOT_SESSION_END`) - recorded in the ledger but never scored;
  only `sensor-mqtt` (every session) and `sensor-ssh` (a connection that ends before key exchange completes) emit it so far. The remaining signal types (Suricata, WAF, port scan,
  and so on) originate from other layers, not sensor-wire.
- `sensor_stats` (`crates/sensor-wire/src/lib.rs#SIGNAL_SENSOR_STATS`) is **not a ledger signal
  type** and has no `SignalType` variant. It is a sensor's own health line: the capture hand-off
  counters (`dropped`, `spool_refused`, `truncated`, `refused`), the capture memory budget
  (`budget_current`, `budget_high_water`, `budget_refused`), `uptime_secs`, `final` and `sensor`
  (`crates/sensor-wire/src/lib.rs#SensorStats`). Its `source_ip` is always `0.0.0.0`
  (`crates/sensor-wire/src/lib.rs#SENSOR_STATS_SOURCE_IP`), a sentinel naming no host. The six
  capturing sensors (ssh, telnet, adb, ftp, mqtt, tftp) write one every 60 s
  (`crates/sensor-framework/src/handoff.rs#STATS_INTERVAL`) and one more with `final` true as they
  shut down. Intake takes it out of the line stream before conversion and stores the latest per
  sensor in the `sensor_stats` table (`fleet` migration `0002`); it is never in the ledger, so it
  is never scored, fed, clustered into a campaign or submitted to a vendor. Intake refuses (counts
  as rejected, WARN) a line whose source is not `0.0.0.0`, whose metadata is not exactly the fixed
  field set, whose values pass 2^53, whose sensor is not in the
  [origin policy](#what-a-log-line-may-claim-the-origin-policy) table, or that names another
  sensor than the one its log is bound to. A log bound to no sensor (a collector's spool, or a
  log under a label of your own) may report any known sensor; its rows are keyed on the log's
  label and the sensor (`crates/intake/src/runner.rs#stats_key`), which keeps them apart from
  every other log's as long as no spool's entry is named after a sensor or a `cred-*` label
  (`config-check` fails that as `spool-label-sensor`). Intake cannot tell which of a collector's
  logs a line in its spool came from, so on a collector the shipper applies the same rules to
  each stats line in its own sensor's log before shipping it
  (`crates/shipper/src/batcher.rs#admit`). The `propolis-watch` feed prints it like any other
  line.
- Protocol (`crates/sensor-wire/src/lib.rs#PROTO_TCP`, `crates/sensor-wire/src/lib.rs#PROTO_UDP`, `crates/sensor-wire/src/lib.rs#PROTO_ICMP`): `tcp`, `udp`, `icmp`.

### SampleRef

A reference to a captured file body written to the quarantine spool, named by its
SHA-256. The body travels out-of-band (the spool); only this reference rides the wire.

| field | type | notes |
|---|---|---|
| `sha256` | String | content hash; the spool filename |
| `size` | u64 | body size in bytes |
| `orig_name` | String | attacker-controlled; carried as a **sanitized indicator only**, never used as a path component (`crates/sensor-wire/src/lib.rs#SampleRef`) |
| `capture_id` | Option\<Uuid\> | `#[serde(default, skip_serializing_if = "Option::is_none")]` - observation join key minted at `QuarantineSpool::store`; `sha256` identifies content, `capture_id` identifies the observation (`crates/sensor-wire/src/lib.rs#SampleRef`) |

The `sha256` here is the key into [`sample_analysis`](database.md#table-sample_analysis-0009_sample_analysissql).

Body-capturing sensors cap what they retain (10 MB for SCP, SFTP, ADB and FTP
STOR; `PROPOLIS_TELNET_MAX_CAPTURED_BYTES` for a telnet binary-payload capture; the
sensor's `max_captured_bytes` for a command's standard input)
and drain the rest to keep the protocol aligned. Their `honeypot_malware_upload`
metadata therefore also carries `wire_size` (bytes the client sent; for an `exec_stdin` or
`shell_stdin` capture cut at its limit, only the bytes that had arrived when the input ended, so
a lower bound, see below) and
`truncated` (`wire_size > size`), built by `sensor_framework::upload_metadata`.
When `truncated` is true the `sha256` and `size` describe a prefix, not the file;
the IP detail page shows such rows with status `truncated` instead of `captured`.
An upload whose body the sensor's spool refused (full, over its per-file cap, or unwritable) is
still emitted, so the ledger keeps its source, topic, size and hash: it has no `sample`, carries
`stored: false` and a `not_stored_reason` (`spool_full`, `file_too_large`, `spool_entry_invalid`,
`spool_error`), and `sha256`, `size` and `orig_name` describe the body that was seen but not kept
([queue and spool](../operations/queue-and-spool.md#spool-refusals-spool_refused_count)). Such a
row has no `sample_sha256`, so the Samples list, the IP page's malware panel and the campaign
indexer (which links a sample and tags an upload only on `sample_sha256`) do not show or link it; the
IP timeline and the review queue read `sha256`, `size` and `orig_name` instead and show it as
`name (hash..., size, not stored: spool full)`. Scoring counts it like any upload (and, like
any upload over UDP, a TFTP one adds no weight). Whether the
indexer should key on `sha256` when `stored` is false is undecided.
FTP drains at most a further 10 MB past its cap before closing the data
connection, so a `wire_size` of 20 MB on an FTP row is a floor, not the total.
Every upload row also carries `complete`: false when the transfer did not end the way
its protocol defines the end of a file (FTP's data connection stalled or failed, or
hit the drain cap; SCP ended before its trailer; an SFTP handle was never closed; an
ADB SEND got no DONE), so the captured bytes are a fragment of whatever was being sent.
The fragment is submitted whichever way the session ends, including the listener's
`max_duration` cut-off, which cancels the handler outright. The same applies to the
binary shell-phase captures on SSH and telnet: each is submitted by the destructor of
the buffer that holds it, not by code after the session loop, which a cancelled handler
never reaches. The IP detail page shows such
rows with status `incomplete`.

#### `end_reason`

Every upload row also carries `end_reason`, what ended the capture. `upload_metadata` takes it as a
required `UploadEnd` and derives `complete` from the same value, so the two keys are always
present together and cannot disagree (`crates/sensor-framework/src/handoff.rs#UploadEnd`,
`crates/sensor-framework/src/handoff.rs#upload_metadata`). A file transfer is complete only at its
own end of file; cut off before it, it carries the label of what cut it with `complete` false,
even where the same label makes a shell capture complete. The cut-off labels are the session
endings of `crates/sensor-framework/src/handoff.rs#CaptureEnd`.

| value | meaning |
|---|---|
| `transfer_complete` | the transfer reached its protocol's end of file (always `complete` true) |
| `peer_closed` | the peer closed the connection, or the channel or stream carrying the transfer |
| `client_logout` | the peer asked to end the session (`exit`/`logout`, SSH DISCONNECT) |
| `idle_timeout` | nothing arrived within `idle_timeout` (or `read_timeout` for the first read) |
| `transport_error` | the socket failed, or a reply could not be written |
| `malformed_input` | the peer sent something the protocol could not parse |
| `capture_budget` | a sensor-side read bound: `max_captured_bytes`, or a per-transfer cap derived from it |
| `peer_aborted` | the peer aborted the transfer with its protocol's error message, or with Ctrl-C at a terminal |
| `output_stalled` | the SSH sensor closed the connection because output queued for the peer made no progress for 30 s: the peer was not reading |
| `output_evicted` | the SSH sensor closed the connection to free the output budget for sessions it could not serve, because this one held the most of it |
| `memory_limit` | a shell sensor (SSH, telnet, ADB) ended the session because it held more memory than a session may, or the most over its fair share when the sensor's session memory pool ran out (`crates/sensor-framework/src/session_memory.rs`). `sensor-mqtt`, which captures no session stream, puts the same value on its `honeypot_session_end` event when its pool ends a session |
| `session_cancelled` | the listener cancelled the handler at `max_duration`; no code observed another ending |
| `capture_memory_budget` | the process-wide capture memory budget ran out; overrides any other value (`crates/sensor-framework/src/handoff.rs#mark_budget_truncated`) |

What each sensor writes:

| capture | `complete` true | `complete` false |
|---|---|---|
| ssh SCP, SFTP | `transfer_complete` (SCP trailer, SFTP CLOSE) | the session's ending: `peer_closed` (socket or the transfer's channel closed), `client_logout`, `idle_timeout`, `transport_error`, `malformed_input`, `session_cancelled` |
| adb sync push | `transfer_complete` (DONE) | `peer_closed` (CLSE of the sync stream, or the socket), `idle_timeout`, `transport_error`, `malformed_input` (including a sync message the stream cannot parse), `capture_budget`, `session_cancelled` |
| ftp STOR | `transfer_complete` (data connection closed) | `idle_timeout`, `transport_error`, `capture_budget` (the drain cap), `session_cancelled` |
| tftp WRQ | `transfer_complete` (short final block) | `capture_budget` (body cap or packet allowance), `idle_timeout`, `peer_aborted` (ERROR from the peer), `malformed_input` (oversized DATA), `transport_error`, `session_cancelled` |
| mqtt PUBLISH | `transfer_complete` (the packet is read whole) | only `capture_memory_budget` |
| ssh, telnet, adb binary shell payload | `peer_closed`, `client_logout` | `idle_timeout`, `transport_error`, `malformed_input` (ssh, adb), `capture_budget` (telnet, adb), `session_cancelled` |
| ssh, telnet, adb standard input of a command (`exec_stdin`, `shell_stdin`) | `transfer_complete` (the SSH channel's EOF, Ctrl-D at the start of a terminal line) | `peer_aborted` (Ctrl-C), `capture_budget` (the input reached `max_captured_bytes`), `peer_closed` (the channel or ADB stream closed before end of input), `client_logout`, `idle_timeout`, `transport_error`, `malformed_input`, `session_cancelled` |
| ssh, telnet, adb file assembled from `echo`/`printf` chunks (`echo_loader`) | `transfer_complete` (the file was made executable or run); for one never run, taken when the session ends, `peer_closed` or `client_logout` | the session's other endings, for a file never run: `idle_timeout`, `transport_error`, `malformed_input`, `capture_budget`, `session_cancelled` |

Any of them can instead read `capture_memory_budget`. Events stored before `end_reason` was
written for every capture (shell captures carried it earlier, the transfers did not) have no
key; the fleet pane's capture panel counts those as `unrecorded`
(`crates/console/src/routes/fleet.rs#top_end_reasons`), and they are not backfilled.

#### `capture_reason` and the standard-input keys

Captures that are not a protocol's own file transfer say why the bytes were kept:

| `capture_reason` | sensors | what was captured |
|---|---|---|
| `binary_shell_payload` | ssh, telnet, adb | bytes typed at an interactive shell that look binary (a dropper streamed at the prompt) |
| `binary_publish_payload` | mqtt | a PUBLISH payload that looks binary |
| `exec_stdin` | ssh (exec channel), adb (`shell:<command>`) | the standard input a command read: the data sent on its channel or stream |
| `shell_stdin` | ssh, telnet, adb (interactive shell) | the input a typed line read: what was typed after it (`cat > f` takes the lines up to Ctrl-D) |
| `probe_payload` | telnet | not a capture: a scanner speaking another protocol to the port, recorded as a `catchall_probe` event with no sample (see [Protocol probes on the telnet port](#protocol-probes-on-the-telnet-port)) |

Standard input is captured text and binary alike, once per distinct body (SHA-256 of the bytes
kept) per session, when the session ends, including by the listener's `max_duration`
cancellation (`crates/sensor-framework/src/held_input.rs#StdinCaptures`). Each body is held to
`max_captured_bytes`, and the input ends at the read that crosses it
(`crates/sensor-framework/src/held_input.rs#HeldInput`), so the rest is neither kept nor counted:
`wire_size` is the bytes that had arrived by then, the limit plus at most that one read (on SSH
one data packet, at most 32 KiB, `crates/sensor-ssh/src/channel.rs#CHANNEL_MAX_PACKET_SIZE`), a
lower bound of the transfer. Bytes a command consumed are captured
only as its input, never also as a `binary_shell_payload`. The `exec_stdin` and `shell_stdin`
rows carry three more keys:

| key | type | meaning |
|---|---|---|
| `command` | string | the line that read the input, sanitized and capped at 1024 characters, as `metadata.command` records it |
| `destination` | string or null | the first file the reading command wrote (`cat > f`, `dd of=f`, `base64 -d > f`), sanitized and capped at 512 characters; null when the input went to no file (a bare `sh` ran it). `orig_name` is its last component |
| `repeat_count` | integer | how many times the session sent this exact body: a bot retrying an upload yields one sample with a count, not one sample per attempt. When a later copy arrived whole, the capture takes that copy's `end_reason` |

A session holds at most 16 distinct bodies (`crates/sensor-framework/src/held_input.rs#MAX_HELD_CAPTURES`);
a further distinct one is submitted at once with `repeat_count` 1.

#### Protocol probes on the telnet port

The telnet login is two raw lines, so a scanner that opens port 23 and sends another protocol's
opening bytes (a TLS ClientHello, an RDP or SMB request) has them read as a "username" and
"password", and the rest lands in the shell capture, where binary-looking bytes used to be
filed as a `binary_shell_payload` sample. The sensor now classifies the session first, from the
first bytes of the connection (before telnet option stripping, which would eat an SMB marker byte
`0xff`), in `crates/sensor-telnet/src/probe.rs#classify`. A session that opens like one of
nineteen protocols is recorded as a **`catchall_probe`** event instead (the signal for a scanner
speaking the wrong protocol to a port; weight and category as in the table below), with no
`sample`, so it is never spooled, fetched, sent to VirusTotal or grouped into a sample campaign.
The session's `honeypot_connection` and `honeypot_login_attempt` events are unchanged. Its
metadata:

| key | type | meaning |
|---|---|---|
| `capture_reason` | string | `probe_payload` |
| `probe_protocol` | string | `tls`, `sslv2`, `rdp`, `x224`, `smb`, `http`, `ssh`, `sip`, `rtsp`, `dns`, `jdwp`, `redis`, `x11`, `mqtt`, `socks5`, `socks4`, `vnc`, `adb` or `postgres` |
| `payload_hex` | string | the connection's first bytes, hex, at most 256 bytes |
| `observed_len` | integer | every byte the client sent |
| `protocol_label` | string | `telnet` |

The decision is one-sided, and every doubt leaves the session on the sample path
(`crates/sensor-telnet/src/probe.rs#verdict`): the opening bytes must match a protocol's own
structure (length fields and fixed tokens, not a first byte alone); no executable, script or
archive signature may appear anywhere in the opening bytes or the captured shell input (ELF,
Mach-O, PE, `#!/`, zip, gzip, xz, 7z, rar, ar, tar), so a dropper cannot hide behind a protocol
prefix; and the session may have sent at most 4096 bytes. There is no size floor: a short
`#!/bin/sh` stub is a real dropper. A telnet option negotiation is not a signature, because every
real client opens with one. Earlier `binary_shell_payload` rows for such probes are not
reclassified: the stored capture is only the shell-phase tail, which holds none of the opening
bytes.

#### Echo-loader captures and their keys

A file the shell built from the output of `echo` or `printf` redirected into it (an echo loader's
`busybox echo -ne '\xNN...' > .i`, then `>> .i` per chunk) is captured with `capture_reason`
`echo_loader` through the same per-session set (`crates/sensor-framework/src/shell/loader.rs`,
`crates/sensor-framework/src/held_input.rs#CAPTURE_REASON_ECHO_LOADER`). An assembly starts with a
write to an empty file and grows by appends to the content its last chunk left. A bare
`echo > f` (a write probe, a lone newline) is tracked as a one-chunk record like any other, so the
appends of a script dropper built from it continue it, and a bare `echo > f` over a tracked file
replaces that file's record. Appending to any other file starts none. A shell tracks 16 files;
when it is full, the oldest one that would not be taken at the session's end (fewer than two
chunks, and not an ELF) makes room for a new one. "An ELF" means a first chunk of at least 16
bytes holding a valid `e_ident` (magic, class 1 or 2, byte order 1 or 2, version 1); the bare
four-byte magic typed as text is not one. It is submitted once the line that makes it
executable (`chmod`) or runs it has run, at most once per distinct SHA-256 per session, a body
already captured as standard input included. A file is recognized by content, so a copy of the
assembly made under another name (the loader's `cp /bin/ls .j && cat .i>.j && rm .i && cp .j .i`
fallback) is the same sample. An assembly of two or more chunks, or an ELF, that was never made
executable or run is taken when the session ends, if it still holds what its last chunk left
(`crates/sensor-framework/src/held_input.rs#MIN_UNRUN_CHUNKS`); a one-chunk `echo x > f` is not.
The row carries `command` (the line that wrote the last chunk), `destination` (the file's path,
`orig_name` its last component), `repeat_count` 1, and:

| key | type | meaning |
|---|---|---|
| `chunk_count` | integer | how many `echo`/`printf` writes built the file |

A loader that sends the file as base64 text (`echo -n '<base64>' >> f.b64` per chunk, then
`base64 -d f.b64 > f.dec`) builds two assemblies: the text, and the bytes it decodes to. The
decode of a file an assembly left, or of standard input piped from `echo` or `printf`, is itself
an assembly counting as many chunks as its input did, so the decoded file is submitted under the
same rules: when it is made executable or run, when `pm install` is given it (Android shell), or
when the session ends. Both are `echo_loader` rows, told apart by `sha256`; the decode's `command` is
the `base64 -d` line. On ADB every `shell:<command>` is its own shell, so assemblies are shared
across the shells of one connection
(`crates/sensor-framework/src/shell/loader.rs#FakeShell::import_assembled`).

The command event of every line that wrote a chunk carries two keys that link it to the capture
(same `session_id`, `assembled_file` equal to the capture's `destination`), so the chunks can be
read as one upload:

| key | type | meaning |
|---|---|---|
| `assembled_file` | string | the file the line wrote a chunk of, sanitized and capped at 512 characters |
| `chunk_index` | integer | that chunk's number, 1 for the write that started the file |

Running an assembled ELF as `PROG a b c d port` (four decimal octets and a port), when its bytes
hold a `GET <path> HTTP/1.x` request line, emits a `honeypot_file_download` whose `url` is
`http://a.b.c.d:port<path>`, the stage-2 URL the downloader would request, with two more keys:

| key | type | meaning |
|---|---|---|
| `derived_from` | string | `echo_loader_args`: the URL was read off the downloader's arguments and request line, not typed |
| `derived_sha256` | string | the SHA-256 of the downloader it came from, the `sha256` of its `echo_loader` capture |

The event counts against the connection's download allowance like any other
(`crates/sensor-framework/src/shell/loader.rs#FakeShell::flush_loader`).

A shell `honeypot_file_download` otherwise carries `url` (the address a fetch the line executed
named, after expansion) or, when that address could not be read or still held an unexpanded
variable, `command` (the fetch as written) and no `url`. Text that only contains a fetch, such as
an `echo` writing a script, emits none
(`crates/sensor-framework/src/shell/fetch.rs#FakeShell::append_downloads`).

#### Command summary keys

A shell command event (ssh, telnet, adb) over its source network's command-event budget is not
written; it is counted into one `honeypot_command_exec` per source network per 60 s window,
marked `command_summary: true` (`crates/sensor-framework/src/command_flood.rs#command_summary_event`;
when and why in [sensor-behavior](sensor-behavior.md#command-event-budget-ssh-telnet-adb)). Its
`source_ip`, `wan_ip`, `sensor` and `authenticated` are those of the first suppressed event, its
protocol is `tcp`, and its `session_id` is fresh: the commands came from several sessions, none
of which it belongs to. `command` is a readable line for the timeline, `<N repeated commands from
<prefix> summarized; the first of each command shape is logged in full>`.

| key | type | meaning |
|---|---|---|
| `command_summary` | boolean | always `true`; marks the event as a summary |
| `source_prefix` | string | the source network in CIDR form (`198.51.100.0/24`), or `overflow` for networks that arrived while the summary table was full |
| `suppressed_count` | integer | command events this summary stands for |
| `distinct_commands` | integer | distinct command shapes among them (escapes, hex and base64 runs taken out, `crates/sensor-framework/src/command_flood.rs#command_shape`), so all of a loader's echo chunks count once |
| `distinct_commands_capped` | boolean | more shapes arrived than the window could tell apart (always `true` for `overflow`) |
| `samples` | array of strings | one suppressed command per shape, up to 8, sanitized, at most 256 characters each |
| `first_seen`, `last_seen` | string | RFC 3339 times of the first and last suppressed command |
| `window_secs` | number | the window length, 60 |
| `session_count` | integer | distinct sessions the suppressed commands came from, at most 32 |
| `session_count_capped` | boolean | more sessions than that |
| `assembled_file` | string | when an echo-loader chunk was suppressed: the file of the highest suppressed chunk |
| `max_chunk_index` | integer | that chunk's `chunk_index` |

Scoring treats a summary as one `honeypot_command_exec` from its `source_ip`; `suppressed_count`
is data for the analyst, not a weight. The merit path loses nothing: a same-signal event from
one address within 60 s of the previous one adds no weight anyway (`DEDUP_WINDOW_SECONDS`, see
[scoring-and-feed](scoring-and-feed.md)), and every address that runs a command other than an
echo-loader chunk keeps its own first command event of each window, so its weight and its 0.950
confidence still arrive. The volume path does slow, since it counts established events: past its
budget a source adds about 12 command events a minute plus its first sightings, on top of its
connections, logins, downloads and captures, which are never summarized
([rate limits](rate-limits-and-budgets.md#shell-command-event-budget-ssh-telnet-adb)). For the
observed loop that is roughly 60 established events a minute instead of about 450, so it reaches
the 1000-event threshold in about a quarter of an hour instead of a few minutes [inferred:
arithmetic from the observed loop, not a measured scoring run].

#### Connection and login summary keys

A cred-sensor connection or login event over its source's budget is not written; it is counted
into one summary per source address per 10 minute window, marked `event_summary: true`
(`crates/sensor-framework/src/source_flood.rs#source_summary_event`; when and why in
[sensor-behavior](sensor-behavior.md#connection-and-login-event-budget-cred)). An address's summary
is a `honeypot_login_attempt` with `authenticated: true` when any folded event was an attempt, and
a `honeypot_connection` with `authenticated: false` otherwise. The overflow summary (addresses that
arrived with the table full) and a per-network summary (addresses beyond the 64 one network may
hold) stand for many addresses, so each is always a `honeypot_connection` with
`authenticated: false`, whatever attempts it folded (they stay in `suppressed_attempts`): written
as a login it would mark the first address it names, which may only have connected, as having
authenticated. Its `source_ip` is the address the events came from (the first one folded, for the
overflow and network summaries), its `wan_ip` and `sensor` are the first folded event's, its
protocol is `tcp` and its `session_id` is fresh.

Only the five sensor-cred sensors write these summaries, and only from them is one accepted: a
line marked `event_summary: true` under any other sensor's name is refused by intake and by the
shipper ([origin policy](#what-a-log-line-may-claim-the-origin-policy)), because one such line
is counted as up to a million events.

| key | type | meaning |
|---|---|---|
| `event_summary` | boolean | always `true`; marks the event as a summary |
| `source_prefix` | string | the address's network in CIDR form (`198.51.100.0/24`), or `overflow` for addresses that arrived while the window's address table was full |
| `overflow_summary` | boolean | `true` on the overflow and per-network summaries only, absent otherwise; they stand for many addresses but are attributed to one, so scoring counts one event with no weight and no confirmed-real latch |
| `suppressed_count` | integer | events this summary stands for: `suppressed_connections` plus `suppressed_attempts` |
| `suppressed_connections`, `suppressed_attempts` | integer | the folded `honeypot_connection` and `honeypot_login_attempt` events |
| `client_versions` | array of strings | distinct client versions among the folded events (VNC's `client_version`), at most 8, sanitized, at most 128 characters each; only events that carry one contribute |
| `client_versions_capped` | boolean | more distinct versions than that |
| `usernames`, `usernames_capped` | array, boolean | the same for `username` (mysql, mssql, postgresql, mongodb); VNC has none |
| `first_seen`, `last_seen` | string | RFC 3339 times of the first and last folded event |
| `window_secs` | number | the window length, 600 |
| `session_count`, `session_count_capped` | integer, boolean | distinct sessions folded, at most 32 |

The VNC `honeypot_login_attempt` carries `client_version`, the twelve bytes the client sent in its
RFB protocol-version message (`RFB 003.008`), sanitized. It is the one thing a VNC attempt says
about the client beyond its source.

Scoring treats a summary as the events it replaces for the two counters that measure volume:
`event_count` and `established_event_count` grow by `suppressed_count` (clamped to 1,000,000; a
missing, zero or non-integer count is one; the overflow and per-network summaries and any summary
that is not a `honeypot_connection` or `honeypot_login_attempt` is one), so a flooder's
volume-list threshold arrives as it did when every event was written. Weight is not multiplied:
an address's summary is one sighting of its signal type, which after the 60 s dedup is all a
continuous flood ever contributed, and the overflow and per-network summaries add none and latch
no confirmed-real
(`crates/core-scoring/src/scoring/engine.rs#represented_events`; see
[scoring-and-feed](scoring-and-feed.md)). Only a summary marked `event_summary: true` counts as
more than one: `suppressed_count` on a command summary or a UDP rate-limit summary is still data
for the analyst. A raw count of rows in the `event` table, as the console's event search and the
metrics endpoint's per-signal counts read it, counts a summary once.

#### Catch-all UDP summary keys

A UDP datagram the catch-all receives over its event budget is not written; it is counted into
one summary per source network per 10 s window, a `catchall_probe` over `udp` marked
`rate_limited: true` (`crates/sensor-catchall/src/flood.rs#summary_event`; when and why in
[sensor-behavior](sensor-behavior.md#sensor-catchall)). Its `source_ip` is the first address
seen from the network in the window, its `wan_ip` is that of the bind address, and its
`session_id` is fresh. It has none of the keys of a single probe (`payload_hex`,
`observed_len`) and no `local_port`: a summary covers every port on its bind address.

| key | type | meaning |
|---|---|---|
| `rate_limited` | boolean | always `true`; marks the event as a summary of withheld datagrams |
| `source_prefix` | string | the source network in CIDR form (`198.51.100.0/24`, `2001:db8:0:ff00::/56`), or `overflow` for networks that arrived while the window's summary table was full |
| `suppressed_count`, `suppressed_bytes` | integer | datagrams withheld, and their payload bytes |
| `per_source_limited`, `global_limited` | integer | how many of them the source network's budget refused, and how many the process-wide budget refused |
| `first_seen`, `last_seen` | string | RFC 3339 times of the first and last withheld datagram |
| `window_secs` | number | the window length, 10 |
| `samples` | array of strings | up to 8 withheld datagrams, each `port <port> len <bytes> hex <first 32 bytes>` |
| `distinct_sources`, `distinct_sources_capped` | integer, boolean | distinct source addresses among them, at most 32 |

The line is not marked `event_summary`, so scoring counts it as one sighting however many
datagrams it stands for: none of them proved where it came from. Being UDP, it is a forgeable
sighting: it adds to `event_count` and moves `last_seen`, and nothing else
([established and forgeable events](scoring-and-feed.md#established-and-forgeable-events)). The DNS and TFTP
`rate_limited` summaries carry the same keys except `rate_limited`, plus `protocol_label`,
`transport` and `query_status: "rate_limited"`
(`crates/sensor-framework/src/rate_limit.rs#flood_summary_metadata`).

### Arrival metadata key

Every event a sensor emits carries the local port of the listener its connection or datagram
arrived on. It is ordinary metadata, not a wire-format field, so no schema or wire version changed;
a JSON integer survives the `JSONB` round trip the hash chain re-reads (see
[database.md](database.md)).

| key | type | meaning |
|---|---|---|
| `local_port` | integer | The accepted TCP socket's local port, or the bound UDP socket's port. Written by `EventEmitter::append` from the listener the emitting task serves (`crates/sensor-framework/src/arrival.rs#scope`, `crates/sensor-framework/src/emit.rs#append`), never by a sensor: `run_tcp_listener`, `run_tls_listener` and `run_udp_listener` set it for every handler. An upload carries the port of the connection that submitted it (`crates/sensor-framework/src/handoff.rs#submit`). sensor-dns stamps its UDP port on query and `rate_limited` summary events, and sensor-tftp stamps the request socket's port (69 in a deployment) on every event of a request, its upload included, though the transfer itself runs on an ephemeral port, and on its `rate_limited` summaries from the summary task and the shutdown flush (`crates/sensor-tftp/src/lib.rs#flush_rate_limited`). |

`remote_port` (integer) is the peer's source port for an event that is one accepted connection
or received datagram, stamped alongside `local_port` (`crates/sensor-framework/src/arrival.rs#Arrival`).
Summaries that cover many connections carry none, and events from before this key existed have
none. The DShield `firewall` log reads it as `sport`.

The transport is `protocol` (`tcp` or `udp`), not a metadata key. The pair (`protocol`,
`local_port`) names one listener: the catch-all's TCP and UDP listeners on the same port number
are told apart only by `protocol`. Events written before this key existed have no `local_port`,
and neither does a [catch-all UDP summary](#catch-all-udp-summary-keys), which covers every port
on its bind address;
how the fleet pane attributes them is in
[health and observability](../operations/health-and-observability.md#fleet-pane-listener-activity).
Every sensor crate's `tests/arrival.rs` drives its real listeners and checks the key, and
`crates/sensor-framework/tests/arrival_coverage.rs#every_sensor_crate_tests_its_arrival_stamp`
fails when a workspace sensor crate has no such test.

### TLS metadata keys

Events from the seven TLS sensors (http, redis, mqtt, smtp, ftp, cred, dns) carry these keys in
`metadata`. They are ordinary metadata, not wire-format fields.

| key | type | meaning |
|---|---|---|
| `tls` | bool | Present, and always `true`, only on events of a TLS session. It is **absent** on plaintext events, never `false`, so a consumer tests for the key, not its value (`crates/sensor-smtp/src/handler.rs#tag_tls`, `crates/sensor-ftp/src/handler.rs#tag_tls`, `crates/sensor-mqtt/src/handler.rs#stamp_tls`, `crates/sensor-cred/src/lib.rs#with_tls`, `crates/sensor-dns/src/events.rs#stamp_tls`; http and redis set it inline in their handlers). |
| `starttls_refused` | string | Only on the refusal event described below; always `"pipelined_plaintext"` today. |
| `pipelined_bytes` | integer | Only on the refusal event: how many plaintext bytes the client sent behind the upgrade command. The bytes themselves are never captured. |

Scope of the `tls` tag: for sensor-smtp and sensor-ftp it covers a session upgraded by `STARTTLS`
or `AUTH TLS` from the upgrade on (earlier events stay untagged, and the ftp tag describes the
control channel only); for sensor-cred's PostgreSQL, MySQL and MSSQL the connection event is
written before negotiation and stays untagged, while every MongoDB event of a TLS session is
tagged. Per-sensor details are in [sensor-behavior.md](sensor-behavior.md) and
[networking-tls.md](../operations/networking-tls.md#tls-surfaces).

**Protocol refusal events.** `starttls_refused` and `pipelined_bytes` appear on one
`honeypot_command_exec` event that sensor-smtp (`command` `STARTTLS`) and sensor-ftp (`command`
`AUTH`) write when a client pipelined plaintext behind the upgrade command. The upgrade is
refused and the connection closed. The event belongs to the plaintext phase, so it carries no
`tls` key (`crates/sensor-smtp/src/handler.rs#starttls_refused_event`,
`crates/sensor-ftp/src/handler.rs#auth_refused_event`). Its `authenticated` is `false` for smtp and
the session's login state for ftp.

**`honeypot_command_exec` is not only shell commands.** Across the sensors it records protocol
commands too: sensor-smtp's `DATA` and its `STARTTLS` refusal, sensor-ftp's `AUTH` refusal, MQTT
`SUBSCRIBE`, `PUBLISH` and `AUTH`, Redis and HTTP requests, and DNS queries over TCP and DoT,
alongside the shell lines of the SSH, telnet and ADB sensors. Its weight and category are the
same whichever produced it.

**DNS probe signals are metadata.** sensor-dns classifies each parsed query into zero or more of
`amplification_probe`, `open_resolver_probe`, `zone_transfer_probe` and
`chaos_fingerprint_probe`, recorded in the `probe_signals` metadata array
(`crates/sensor-dns/src/events.rs#probe_signals`). They are never `signal_type` values and carry
no weight of their own: a UDP query is a `honeypot_connection` and a TCP or DoT query a
`honeypot_command_exec`, whatever its probe signals. The UDP query is a forgeable sighting, so
its weight is never added; the TCP and DoT query is established and scores. The rules are in
[sensor-behavior.md](sensor-behavior.md#sensor-dns).

### Metadata the campaign indexer reads

The [campaign indexer](../operations/campaigns.md) reads these persisted keys and nothing else:
`command` on `honeypot_command_exec` (skipped when `flood` or `command_summary` is present),
`sample_sha256` and `sample_orig_name` on `honeypot_malware_upload` (folded in by intake from the
SampleRef), `capture_reason`, and `url` on `honeypot_file_download`. It groups command events by
`session_id`, so a sensor that sends none produces no command-sequence campaigns
(`crates/review/src/campaign/mod.rs#command_of`). `honeypot_session_end` is telemetry and is
skipped by every rule. The [ATT&CK tag rules](attack-tagging.md) read the same keys, plus the
event's `sensor` and `signal_type`; the `command_decoded` text replaces `command` when present.

## What a log line may claim: the origin policy

Each sensor runs as its own user and writes its own log, so the operating system proves which
sensor wrote a file. The line's own `sensor`, `signal_type`, `protocol`, `authenticated` and
`observed_at` prove nothing: they are whatever the writing process put there. Intake therefore
checks every line that parses, before anything else is done with it, against the log it was read
from. A line that fails is logged at WARN with the reason and counted as rejected
(`propolis_events_rejected_total`), exactly like a line the converter rejects: it is not
quarantined, the cursor passes it and it is not read again
(`crates/intake/src/runner.rs#run_batch`).

**A timestamp from the future.** A line whose `observed_at` is more than one hour ahead of the
daemon's clock is refused, whatever kind of line it is, `sensor_stats` and probe lines included
(`crates/intake/src/runner.rs#MAX_FUTURE_SKEW`, `crates/intake/src/runner.rs#ahead_of_clock`).
A future-dated event would hold its address's score undecayed and its listing inside every feed
window until the clock caught up. The warning gives how far ahead the line is; the cause is
almost always the clock of the host that wrote it, or of this one. The bound is an hour and not
less because a refused line is gone, and an honest collector whose clock drifted by minutes must
not lose evidence. A line dated in the past is never refused for its age (a backlog can be days
old); scoring instead never lets an older event move `last_seen` or the decay anchor backwards
([scoring](scoring-and-feed.md#decay)).

**The origin of the line** (`crates/sensor-wire/src/origin.rs#check`). The label of the log is the
name in its `PROPOLIS_SENSOR_LOGS` entry. A label that equals a sensor name in the table below is
bound to that sensor, and the five sensor-cred labels of the shipped configuration are bound to
their protocols: `cred-vnc` to `vnc`, `cred-mysql` to `mysql`, `cred-mssql` to `mssql`, `cred-pg`
to `postgresql`, `cred-mongo` to `mongodb` (`crates/sensor-wire/src/origin.rs#bound_sensor`). The
match is exact. Any other label (a collector id on a control plane, a label of your own) is not
bound. Four rules apply to every line except a `sensor_stats` line, which no sensor's row lists
and which `check` would therefore refuse from every log; intake, and on a collector the shipper,
hold it to rules 1 and 2 alone, on its own path (`crates/intake/src/runner.rs#stats_key`,
`crates/shipper/src/batcher.rs#admit`; see `sensor_stats` above):

1. The line's `sensor` must be one of the names in the table, on every log.
2. On a bound log, the line's `sensor` must be the sensor the log is bound to.
3. The line's `signal_type` and `protocol` must be among those of its sensor's row, and
   `authenticated` may be `true` only if that sensor ever authenticates.
4. A line marked `event_summary: true` must come from a sensor that writes summaries.

A probe-source line is held to the same rules before its sensor name is used, so a log can only
confirm the reachability of a sensor it is allowed to speak for. A log that is not bound may
carry any known sensor's lines, each held to its own sensor's row (rules 1, 3 and 4): that is
what a control plane's per-collector stream is, and there the per-log binding is applied earlier,
by the shipper on the collector ([split deployment](../operations/split-deployment.md)).

| `sensor` | signal types | protocol | may authenticate | may summarize |
|---|---|---|---|---|
| `ssh` | `honeypot_connection`, `honeypot_login_attempt`, `honeypot_command_exec`, `honeypot_file_download`, `honeypot_malware_upload`, `honeypot_session_end` | tcp | yes | no |
| `telnet` | `honeypot_connection`, `honeypot_login_attempt`, `honeypot_command_exec`, `honeypot_file_download`, `honeypot_malware_upload`, `catchall_probe` | tcp | yes | no |
| `adb` | `honeypot_connection`, `honeypot_command_exec`, `honeypot_file_download`, `honeypot_malware_upload` | tcp | no | no |
| `redis` | `honeypot_connection`, `honeypot_login_attempt`, `honeypot_command_exec` | tcp | yes | no |
| `http` | `honeypot_connection`, `honeypot_command_exec` | tcp | no | no |
| `ftp` | `honeypot_connection`, `honeypot_login_attempt`, `honeypot_command_exec`, `honeypot_malware_upload` | tcp | yes | no |
| `smtp` | `honeypot_connection`, `honeypot_login_attempt`, `honeypot_command_exec` | tcp | yes | no |
| `tftp` | `honeypot_connection`, `honeypot_malware_upload` | udp | no | no |
| `mqtt` | `honeypot_connection`, `honeypot_login_attempt`, `honeypot_command_exec`, `honeypot_malware_upload`, `honeypot_session_end` | tcp | yes | no |
| `dns` | `honeypot_connection`, `honeypot_command_exec` | udp, tcp | no | no |
| `catchall` | `catchall_probe` | tcp, udp | no | no |
| `vnc`, `mysql`, `mssql`, `mongodb` (sensor-cred) | `honeypot_connection`, `honeypot_login_attempt` | tcp | yes | yes |
| `postgresql` (sensor-cred) | `honeypot_connection`, `honeypot_login_attempt`, `honeypot_command_exec` | tcp | yes | yes |

The table is `crates/sensor-wire/src/origin.rs#SENSORS`. It lists what each sensor's code can
emit, so it has to change in the same commit as a sensor that gains an event: a row that is too
narrow drops real evidence. The sensors hold it to themselves. The one function every sensor
writes through asserts, in debug builds, that the event is within its own sensor's row
(`crates/sensor-framework/src/emit.rs#append`, `crates/sensor-wire/src/origin.rs#conforms`), so a
sensor's test suite fails before intake could refuse what it writes. Release builds do not
check: a sensor never declines to record what it saw.

What the policy cannot refuse is a sensor forging events of its own kind under its own name
([residual risks](../security/residual-risks.md)).

## Signal types

17 signal types (`signal_type_enum`, mirrored by Rust `SignalType`). Sixteen of them
accuse an address and carry weight; the seventeenth, `honeypot_session_end`, is
**telemetry** and never moves a score - see below. The enum
definition and its DB type are owned by
[database.md](database.md#enum-types); this page owns their meaning and weight.

The `meaning` column below is **[inferred]** from each identifier and its weight -
only `weight`, `confidence`, and `category` are directly evidenced in code. Which
sensor emits which signal is the table [above](#what-a-log-line-may-claim-the-origin-policy).

## Signal weight table

`signal_weight(SignalType) -> { weight: u32, confidence: Decimal, category: Category }`
is the single source of truth (`crates/core-scoring/src/domain/weights.rs#signal_weight`).
`EventInput::from_signal` derives `weight`/`confidence`/`category` from it
(`crates/core-scoring/src/domain/types.rs#from_signal`), so these three values are never computed by a sensor. `confidence`
is stored as `NUMERIC(4,3)` in `event`.

| signal_type | weight | confidence | category | meaning [inferred] |
|---|---|---|---|---|
| `honeypot_connection` | 40 | 0.900 | honeypot | TCP connection established to a honeypot service, or a UDP probe (tftp request, dns query), which is counted but adds no weight |
| `honeypot_login_attempt` | 50 | 0.920 | honeypot | credential submitted to a fake service |
| `honeypot_command_exec` | 60 | 0.950 | honeypot | command run in the fake shell, or a protocol command (smtp DATA, the STARTTLS and AUTH TLS refusals, MQTT SUBSCRIBE and PUBLISH) |
| `honeypot_malware_upload` | 80 | 0.980 | honeypot | file uploaded to a honeypot (highest weight/confidence) |
| `honeypot_file_download` | 70 | 0.960 | honeypot | attacker pulled a file / fetched a payload |
| `suricata_sev1` | 30 | 0.700 | ids | Suricata alert, severity 1 |
| `suricata_sev2` | 15 | 0.500 | ids | Suricata alert, severity 2 |
| `suricata_sev3` | 5 | 0.300 | ids | Suricata alert, severity 3 (lowest IDS) |
| `port_scan` | 20 | 0.600 | network | port scan detected |
| `syn_flood` | 25 | 0.700 | network | SYN flood detected |
| `blocked_connection` | 3 | 0.150 | network | firewall-blocked connection (lowest weight overall) |
| `waf_sqli_xss` | 35 | 0.850 | waf | WAF SQLi/XSS block |
| `waf_generic_block` | 15 | 0.500 | waf | WAF generic block |
| `ssh_brute_force` | 20 | 0.600 | auth | SSH brute-force |
| `catchall_probe` | 15 | 0.400 | network | probe hit the catch-all listener |
| `remote_auth_failure` | 12 | 0.400 | auth | remote auth failure (corroborating sensor) |
| `honeypot_session_end` | 0 | 0.000 | honeypot | **telemetry**: how one interaction ended |

A weight is added to a score only by an established event, one over a completed TCP
connection. A UDP or ICMP event of any signal type carries a source its sender chose: it is
stored with the weight above, counted and shown, but it adds nothing to the score, the
categories or the active days
(`crates/core-scoring/src/scoring/engine.rs#record_sighting`;
[scoring](scoring-and-feed.md#established-and-forgeable-events)).

### Telemetry signals never score

`honeypot_session_end` records what happened to an exchange - why it ended, how long it
ran, what the attacker was told. It is evidence about the interaction, so it is written
to the same hash-chained ledger, but it is not an accusation and must not move a score.

A zero weight alone would not achieve that. The append path derives an address's
distinct-sensor count and per-WAN vantages from **every** ledger row for that source, so
a zero-weight row would still have widened the breadth inputs of the *next* real event,
and `rebuild_projection` would have folded it too. Four things enforce the separation,
keyed on the explicit `SignalType::TELEMETRY` list rather than on the weight number:

- `append_event` refuses a telemetry signal (`RepoError::NotScorable`);
- `append_telemetry_event` is the only way one reaches the ledger, and it writes no
  projection at all, so an address seen only through telemetry has no `ip_score` row;
- the incremental breadth and distinct-sensor aggregates exclude these rows;
- `rebuild_projection` excludes them identically, so replay still equals the incremental
  projection.

`verify_chain` still reads them: a telemetry record is part of the chain, just not part
of a score. Tests in `crates/core-scoring/tests/telemetry.rs` compare
attack -> telemetry -> attack against attack -> attack field by field, through both the
incremental path and a rebuild.

Coverage is guarded by `every_signal_type_has_exactly_one_weight_row` (`crates/core-scoring/src/domain/weights.rs#every_signal_type_has_exactly_one_weight_row`),
which has no default match arm, so a new variant that lacks a row fails to compile.

### Confirmed-real predicate

`is_confirmed_real(p, authenticated, c) = p==Tcp && authenticated && c==Honeypot`
(`crates/core-scoring/src/domain/enums.rs#is_confirmed_real`). Only an authenticated TCP honeypot event latches
`ip_score.has_confirmed_real`; the weight and confidence above do not by themselves
set it.

### How these values become a persisted event

The wire record carries the raw facts; `EventInput::from_signal` looks up the row
above to attach `weight`, `confidence`, and `category`; the result is hashed into the
[append-only ledger](database.md#table-event-append-only-ledger) via the
[hash chain](database.md#hash-chain-cratescore-scoringsrchashingrs). The `signal_type`
and `protocol` strings are serialized into the hash at the bare-Rust-identifier casing,
which is why the wire strings are Deserialize-only aliases - see the
[serde casing note](database.md#serde-casing-asymmetry-hash-chain-critical).
