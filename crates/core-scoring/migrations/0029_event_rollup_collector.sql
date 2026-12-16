-- The hourly listener roll-up gains the collector that saw the events, so the fleet pane's
-- "last event" and "24h" columns are per collector instead of one blended number per sensor name
-- when several collectors run the same sensor. Intake stamps `metadata.collector` on every event it
-- reads from a collector's spool (the id the gateway took from the client certificate). Events from
-- sensors on the control plane, and every event ingested before the stamp existed, carry none and
-- roll up under the empty collector ''.
--
-- The roll-up is derived from the ledger and never part of it (see 0025): this changes no event
-- row, the event table, its trigger, the append path or the hash chain. The table is rebuilt rather
-- than altered, because the collector is part of its key, and rebuilding is always safe: the
-- backfill below is the same read of the ledger that 0025 ran. To undo this migration, add a later
-- one that rebuilds the 0025 shape the same way; this file is never edited once applied.
--
-- The backfill takes the SHARE lock on event that 0025 and 0014 take, so no append can land between
-- the read and the cursor: writes to event wait, reads do not. The daemon applies migrations before
-- any intake task exists, and `upgrade.sh` stops the daemon around it. It reads the heap once
-- (about 2 s for 1,500,000 events).
--
--   event_hour_listener - per (hour, sensor, protocol, port, collector): events and the newest
--     observed_at. The port is the sensor-stamped metadata.local_port, '' when absent (see 0022);
--     the collector is metadata.collector, '' when absent. Kept for 45 days, as before.

DROP TABLE event_hour_listener;

CREATE TABLE event_hour_listener (
    hour          timestamptz   NOT NULL,
    sensor        text          NOT NULL,
    protocol      protocol_enum NOT NULL,
    local_port    text          NOT NULL,
    collector     text          NOT NULL,
    events        bigint        NOT NULL,
    last_event_at timestamptz   NOT NULL,
    PRIMARY KEY (hour, sensor, protocol, local_port, collector)
);

LOCK TABLE event IN SHARE MODE;

INSERT INTO event_hour_listener (hour, sensor, protocol, local_port, collector, events, last_event_at)
SELECT event_hour(observed_at), sensor, protocol, COALESCE(metadata->>'local_port', ''),
       COALESCE(metadata->>'collector', ''), count(*), max(observed_at)
FROM event
WHERE observed_at >= now() - interval '45 days'
GROUP BY 1, 2, 3, 4, 5;

UPDATE event_rollup_cursor SET last_event_id = (SELECT COALESCE(max(id), 0) FROM event);
