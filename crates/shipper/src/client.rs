//! mTLS ship client and one-cycle ship loop: dials the gateway, ships each sequenced batch
//! `batcher::Batcher` builds, and advances both the confirmed-seq state and the tailer cursor
//! only once the gateway has durably acked a batch `Accepted` or `Duplicate`.
//!
//! Ordering guarantee: because cursor persistence follows a confirmed ack, a crash mid-cycle
//! re-reads and re-ships the unconfirmed batch on the next cycle; the gateway's idempotent
//! `Duplicate` path absorbs a re-ship of an already-accepted seq. At-least-once end to end
//! (with the one exception under "Residual, not closed" below), converging on the ledger dedup
//! window - matching the contract `log_tailer` and `gateway::verify::GatewaySink` already
//! document on their own sides of this exact boundary.
//!
//! F1 guard: a `Duplicate` ack is only ever a safe crash-retry echo when the gateway reports
//! `next_expected_seq == batch.seq + 1` (it has exactly this batch and nothing past our own
//! expectation). If `next_expected_seq > batch.seq + 1`, the gateway's chain for this collector
//! id is AHEAD of ours - e.g. a rebuilt collector reusing an old cert CN with its shipper state
//! reset to fresh while the gateway still remembers a later confirmed seq for that id. Treating
//! that as an ordinary confirm would advance both the confirmed state and the tailer cursor past
//! records the gateway will keep silently `Duplicate`-dropping, losing them for good (the
//! opposite of at-least-once). `ship_cycle` stops with [`StopReason::ChainDiverged`] instead;
//! see `crates/shipper/src/state.rs`'s `load_or_fresh` doc and `deploy/collector.env.example`
//! for the operator-facing side of this contract.
//!
//! Lost acknowledgements: the gateway answers a repeated seq with `Duplicate` by number alone,
//! and the seq and hash chain belong to the collector, not to one log. So a batch rebuilt under
//! the same seq after a lost ack (more lines if the first batch was short, or another log's
//! lines) would be taken for the stored one and its tailer committed past lines the gateway never
//! received. `ship_cycle` therefore writes a [`InFlight`] record (log, seq, lines read, hash)
//! before the first send of every batch. While one is current, only its own log builds a batch,
//! and that log reads exactly the recorded number of lines and must reproduce the recorded hash;
//! a `Duplicate` is then proof the gateway holds these records. If the log can no longer
//! reproduce the batch (rotated or truncated since), the cycle stops with
//! [`StopReason::InFlightLost`] rather than guess.
//!
//! Residual the guard cannot close: if an operator rebuilds a collector reusing an old CN
//! WITHOUT resetting the gateway state, and the gateway's remembered `last_seq` happens to
//! equal the rebuilt collector's very first post-rebuild `batch.seq`, the ack reports
//! `next_expected_seq == batch.seq + 1` and is indistinguishable from a genuine crash-retry, so
//! that one batch is silently dropped. Closing it needs a per-incarnation epoch in the identity
//! or chain (so a rebuild starts a chain the gateway recognizes as new) - deferred to SP-D
//! collector enrollment. The documented fresh-CN-or-reset procedure avoids it entirely.

use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use collector_wire::ack::{ACK_LEN, Ack, AckReason, AckStatus, decode_ack};
use collector_wire::frame::encode_frame;
use log_tailer::LogTailer;

use crate::state::InFlight;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::ClientConfig;
use tokio_rustls::rustls::pki_types::ServerName;

use crate::batcher::Batcher;
use crate::state::ConfirmedState;

/// TCP connect plus TLS handshake. Generous for a WAN link with packet loss, short next to "never".
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// One framed batch written and its fixed-size ack read back. The gateway acks after a durable
/// spool write, so this is well above a loaded disk and far below an unbounded wait.
const BATCH_TIMEOUT: Duration = Duration::from_secs(60);

/// The connected, handshake-complete transport `ship_cycle` ships batches over.
pub type ShipperStream = TlsStream<TcpStream>;

/// Dials the gateway and reads/writes the collector/control-plane wire protocol on the
/// resulting mutual-TLS stream. Stateless: both methods are free functions grouped under this
/// type purely as a namespace, since the connection itself (not this type) is what carries
/// state across calls.
pub struct ShipperClient;

impl ShipperClient {
    /// Opens a TCP connection to `gateway_addr` and completes a mutual-TLS handshake: `tls`
    /// presents this collector's client certificate, and the gateway's server certificate is
    /// verified against `server_dns` (its SAN, per `provision_certs::provision`'s
    /// `gateway_dns`).
    pub async fn connect(
        gateway_addr: SocketAddr,
        tls: Arc<ClientConfig>,
        server_dns: &str,
    ) -> io::Result<ShipperStream> {
        Self::connect_within(gateway_addr, tls, server_dns, CONNECT_TIMEOUT).await
    }

    /// [`connect`](Self::connect) with an explicit deadline over the TCP connect and the TLS
    /// handshake together. A gateway host that accepts the connection and never answers the
    /// handshake would otherwise hold the single ship loop, and with it every log's shipping,
    /// until the kernel gives up (minutes to never) with nothing in the journal.
    pub async fn connect_within(
        gateway_addr: SocketAddr,
        tls: Arc<ClientConfig>,
        server_dns: &str,
        limit: Duration,
    ) -> io::Result<ShipperStream> {
        let domain = ServerName::try_from(server_dns)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?
            .to_owned();
        let dial = async {
            let tcp = TcpStream::connect(gateway_addr).await?;
            TlsConnector::from(tls).connect(domain, tcp).await
        };
        tokio::time::timeout(limit, dial).await.unwrap_or_else(|_| {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "gateway connect and handshake exceeded {}s",
                    limit.as_secs_f32()
                ),
            ))
        })
    }

    /// Sends one length-prefixed frame and reads back its ack: a `u32` big-endian byte length
    /// followed by the frame bytes, flushed, then a blocking `read_exact` of the fixed
    /// [`ACK_LEN`]-byte ack. Mirrors `gateway::server::handle_connection`'s read side exactly, so
    /// the two ends agree on the wire shape without either importing the other.
    pub async fn send_batch(stream: &mut ShipperStream, frame_bytes: &[u8]) -> io::Result<Ack> {
        Self::send_batch_within(stream, frame_bytes, BATCH_TIMEOUT).await
    }

    /// [`send_batch`](Self::send_batch) with an explicit deadline over the write and the ack. On
    /// expiry the caller gets `TimedOut`, `ship_cycle` rewinds the tailer over the unconfirmed
    /// batch, and the next pass redials: the same path as any other dead connection.
    pub async fn send_batch_within(
        stream: &mut ShipperStream,
        frame_bytes: &[u8],
        limit: Duration,
    ) -> io::Result<Ack> {
        tokio::time::timeout(limit, Self::exchange(stream, frame_bytes))
            .await
            .unwrap_or_else(|_| {
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("gateway ack not received within {}s", limit.as_secs_f32()),
                ))
            })
    }

    async fn exchange(stream: &mut ShipperStream, frame_bytes: &[u8]) -> io::Result<Ack> {
        let len = frame_bytes.len() as u32;
        stream.write_all(&len.to_be_bytes()).await?;
        stream.write_all(frame_bytes).await?;
        stream.flush().await?;

        let mut ack_bytes = [0u8; ACK_LEN];
        stream.read_exact(&mut ack_bytes).await?;
        decode_ack(&ack_bytes)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
    }
}

/// Bounds retry behavior for one ship cycle: how long to sleep between consecutive `Retry` acks
/// for the same batch, and how many consecutive retries to tolerate before giving up on this
/// batch and stopping the cycle - a gateway stuck returning `Busy`/`SpoolWriteFailed` forever must
/// not spin this collector in a tight resend loop indefinitely.
#[derive(Debug, Clone, Copy)]
pub struct RetryPolicy {
    pub backoff: Duration,
    pub max_consecutive_retries: u32,
}

impl RetryPolicy {
    pub fn new(backoff: Duration, max_consecutive_retries: u32) -> Self {
        Self {
            backoff,
            max_consecutive_retries,
        }
    }
}

/// Why `ship_cycle` stopped before `Batcher::next_batch` ran dry on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    /// The gateway permanently rejected a batch (a broken hash chain, a seq gap, or malformed
    /// content). Not retried: an alert-worthy condition the operator must resolve, not a
    /// transient one blind-retrying could paper over.
    Rejected { reason: AckReason },
    /// The gateway returned `Retry` more than `RetryPolicy::max_consecutive_retries` times in a
    /// row for the same batch.
    RetriesExhausted,
    /// The gateway's `Duplicate` ack reports it is already ahead of what this batch would
    /// confirm (`gateway_next_expected > our_seq + 1`): this collector's local chain has
    /// diverged from the gateway's, most likely a rebuilt/re-provisioned collector reusing an
    /// old collector id (cert CN) whose shipper state was reset to fresh while the gateway still
    /// remembers a later confirmed seq for that id, or a lost/restored `ConfirmedState`. Not a
    /// crash-retry (that case is `gateway_next_expected == our_seq + 1` and is absorbed as a
    /// normal confirm) - treating it as one would silently drop every new record from `our_seq`
    /// onward, since the gateway will keep echoing `Duplicate` for seqs it already has. An
    /// operator must resync: reset the gateway's per-collector state for this collector id, or
    /// re-provision this collector under a FRESH collector id (CN).
    ChainDiverged {
        our_seq: u64,
        gateway_next_expected: u64,
    },
    /// A batch was sent whose answer never arrived, and its log no longer yields the same
    /// batch, so nothing can say whether the gateway stored it. Sending anything under that seq
    /// could lose lines or duplicate them silently; an operator decides (see the error logged).
    InFlightLost { seq: u64 },
}

/// What one `ship_cycle` call accomplished.
#[derive(Debug, Clone, Copy, Default)]
pub struct CycleReport {
    /// How many batches were shipped and durably confirmed (`Accepted` or `Duplicate`) this
    /// cycle. `0` with `stopped == None` means the tailer had nothing new to offer - the signal
    /// Task 12's outer loop uses to decide whether to sleep `POLL_INTERVAL_MS` before the next
    /// cycle.
    pub batches_shipped: u64,
    /// How many lines this cycle read and did not ship because the origin policy refused them
    /// for this log (see `Batcher::next_batch`). A batch that is rewound and read again counts
    /// its refused lines again.
    pub refused: u64,
    pub stopped: Option<StopReason>,
}

/// Runs one ship cycle to completion: loads the confirmed state for `key`, then repeatedly
/// builds the next batch from `tailer` and ships it over `stream` until `Batcher::next_batch`
/// returns no batch (nothing left to ship) or the cycle stops early (see [`StopReason`]).
/// `label` is the `PROPOLIS_SHIPPER_SENSOR_LOGS` name of the log `tailer` reads: the batcher
/// holds each line to the origin policy for it, and a read whose lines were all refused is
/// passed (cursor persisted) without ending the cycle.
///
/// Per batch: `Accepted`, and a `Duplicate` that is exactly this batch's own crash-retry echo
/// (`ack.next_expected_seq == batch.seq + 1`), advance the confirmed state, persist it, THEN
/// persist the tailer cursor (in that order - see the module doc's ordering guarantee); a
/// `Duplicate` reporting the gateway ahead of that (`ack.next_expected_seq > batch.seq + 1`)
/// stops the cycle with [`StopReason::ChainDiverged`] instead of advancing anything (see F1 in
/// the module doc); `Retry` sleeps `retry.backoff` and resends the SAME batch, bounded by
/// `retry.max_consecutive_retries`; `Reject` logs the reason and stops the cycle immediately
/// without advancing anything.
///
/// Every path that stops without a confirmed ack - divergence, retry exhaustion, rejection, or
/// a dead connection - rewinds the tailer over the unconfirmed batch. Leaving the cursor
/// unpersisted is not enough on its own: `run_ship_loop` reuses this tailer for the next pass,
/// so an un-rewound read means the next pass starts past records the gateway never took, and
/// the first batch it does get accepted persists a cursor beyond them.
pub async fn ship_cycle(
    stream: &mut ShipperStream,
    tailer: &mut LogTailer,
    label: &str,
    state_dir: &Path,
    key: &str,
    max_records: usize,
    retry: RetryPolicy,
) -> io::Result<CycleReport> {
    let mut confirmed = ConfirmedState::load_or_fresh(state_dir, key);
    let mut report = CycleReport::default();
    // The unanswered batch from an earlier send, if any. It owns the next seq: no other log may
    // build a batch until its own log has resolved it.
    let mut in_flight = InFlight::load(state_dir, key, &confirmed)?;
    if in_flight.as_ref().is_some_and(|f| f.label != label) {
        return Ok(report);
    }

    loop {
        let read_limit = in_flight.as_ref().map_or(max_records, |f| f.lines_read);
        let next = Batcher::next_batch(
            tailer,
            label,
            confirmed.last_seq,
            confirmed.last_batch_hash,
            read_limit,
        );
        report.refused += next.refused;
        if let Some(pending) = in_flight.take() {
            if next.batch.as_ref().map(|b| b.batch_hash) != Some(pending.batch_hash) {
                tailer.rewind_batch();
                tracing::error!(
                    key,
                    label,
                    seq = pending.seq,
                    "shipper: a batch was sent and never acknowledged, and its log no longer \
                     yields the same lines (rotated or truncated since), so it cannot be \
                     resent. The gateway may or may not hold it. Stopping rather than reusing \
                     the sequence number. To carry on, delete the in-flight record (the \
                     <collector id>.inflight.json file in the shipper state directory); lines \
                     the gateway holds may then be shipped again, and lines it never got may be \
                     lost"
                );
                report.stopped = Some(StopReason::InFlightLost { seq: pending.seq });
                return Ok(report);
            }
        }
        let Some(batch) = next.batch else {
            if next.refused == 0 {
                break;
            }
            // Every line of this read was refused by the origin policy. Like a line intake
            // rejects, they are passed for good: every batch before them in this cycle was
            // confirmed, so nothing unshipped sits behind the cursor, and a log that carried
            // nothing else would otherwise be read from the same place after every restart.
            // More lines may follow, so the cycle carries on.
            tailer.commit_batch();
            tailer.persist_cursor()?;
            continue;
        };
        // Recorded before the first send, and only when none is current: a rebuilt batch
        // already has its record.
        let record = InFlight {
            label: label.to_string(),
            seq: batch.seq,
            prev_batch_hash: batch.prev_batch_hash,
            lines_read: next.lines_read,
            batch_hash: batch.batch_hash,
        };
        if InFlight::load(state_dir, key, &confirmed)?.as_ref() != Some(&record) {
            if let Err(e) = record.store(state_dir, key) {
                tailer.rewind_batch();
                return Err(e);
            }
        }
        let frame = encode_frame(&batch);
        let mut consecutive_retries: u32 = 0;

        loop {
            let ack = match ShipperClient::send_batch(stream, &frame).await {
                Ok(ack) => ack,
                Err(e) => {
                    // The connection died mid-batch. `next_batch` has already advanced the
                    // tailer over these records, and the caller keeps the same tailer for the
                    // next pass, so without a rewind this batch is skipped on reconnect and the
                    // first later accepted batch persists a cursor past it.
                    tailer.rewind_batch();
                    return Err(e);
                }
            };
            match ack.status {
                AckStatus::Accepted => {
                    confirmed = ConfirmedState {
                        last_seq: batch.seq,
                        last_batch_hash: batch.batch_hash,
                    };
                    // Only now is the batch durably on the control plane: the reads can be
                    // committed, then the confirmed-seq state persisted, then the tailer cursor
                    // - in that order. Advancing the cursor before a confirmed ack would lose
                    // unconfirmed lines on a crash.
                    tailer.commit_batch();
                    confirmed.store(state_dir, key)?;
                    tailer.persist_cursor()?;
                    InFlight::clear(state_dir, key);
                    report.batches_shipped += 1;
                    break;
                }
                AckStatus::Duplicate if ack.next_expected_seq == batch.seq + 1 => {
                    // The gateway's chain for this collector id has exactly this batch as its
                    // last confirmed seq and nothing beyond it: a benign crash-retry echo (this
                    // exact batch was accepted on a prior attempt whose ack this shipper never
                    // saw). Safe to confirm and advance, same as Accepted.
                    confirmed = ConfirmedState {
                        last_seq: batch.seq,
                        last_batch_hash: batch.batch_hash,
                    };
                    tailer.commit_batch();
                    confirmed.store(state_dir, key)?;
                    tailer.persist_cursor()?;
                    InFlight::clear(state_dir, key);
                    report.batches_shipped += 1;
                    break;
                }
                AckStatus::Duplicate => {
                    // ack.next_expected_seq > batch.seq + 1 (a Duplicate can never report less):
                    // the gateway is ahead of this collector's local chain by more than this
                    // batch. Not a crash retry - state divergence. Advancing confirmed or the
                    // tailer cursor here would silently drop every record from batch.seq onward,
                    // since the gateway will keep echoing Duplicate for seqs it already has.
                    tracing::error!(
                        key,
                        our_seq = batch.seq,
                        gateway_next_expected = ack.next_expected_seq,
                        "shipper: this collector's local chain has diverged from the gateway's \
                         (likely a rebuilt collector reusing an identity, or a lost/restored \
                         shipper state); stopping ship cycle WITHOUT advancing confirmed state \
                         or the tailer cursor - an operator must resync by resetting the \
                         gateway's per-collector state for this collector id, or by \
                         re-provisioning this collector with a FRESH collector id (CN)"
                    );
                    tailer.rewind_batch();
                    report.stopped = Some(StopReason::ChainDiverged {
                        our_seq: batch.seq,
                        gateway_next_expected: ack.next_expected_seq,
                    });
                    return Ok(report);
                }
                AckStatus::Retry => {
                    consecutive_retries += 1;
                    if consecutive_retries > retry.max_consecutive_retries {
                        tracing::error!(
                            key,
                            seq = batch.seq,
                            attempts = consecutive_retries,
                            "gateway kept returning Retry past the consecutive-retry bound; \
                             stopping ship cycle"
                        );
                        tailer.rewind_batch();
                        report.stopped = Some(StopReason::RetriesExhausted);
                        return Ok(report);
                    }
                    tracing::warn!(
                        key,
                        seq = batch.seq,
                        attempt = consecutive_retries,
                        reason = ?ack.reason,
                        "gateway asked for retry; backing off and resending the same batch"
                    );
                    tokio::time::sleep(retry.backoff).await;
                    // Loop again without rebuilding the batch: the SAME frame is resent.
                }
                AckStatus::Reject => {
                    tracing::error!(
                        key,
                        seq = batch.seq,
                        reason = ?ack.reason,
                        "gateway rejected batch; stopping ship cycle without advancing state"
                    );
                    tailer.rewind_batch();
                    report.stopped = Some(StopReason::Rejected { reason: ack.reason });
                    return Ok(report);
                }
            }
        }
    }

    Ok(report)
}
