-- Append-only ledger for idempotent external identity/offboarding events.
-- Replayed or older events can never re-enable a disabled or revoked target.
CREATE TABLE external_events (
    source TEXT NOT NULL CHECK (length(source) BETWEEN 1 AND 128),
    event_id TEXT NOT NULL CHECK (length(event_id) BETWEEN 1 AND 128),
    sequence INTEGER NOT NULL CHECK (sequence > 0),
    action TEXT NOT NULL CHECK (action IN ('disable_device', 'disable_user')),
    target_id TEXT NOT NULL CHECK (length(target_id) BETWEEN 1 AND 128),
    actor TEXT NOT NULL REFERENCES local_operators(id) ON DELETE RESTRICT,
    reason TEXT NOT NULL CHECK (length(reason) BETWEEN 1 AND 256),
    revoked_certs INTEGER NOT NULL CHECK (revoked_certs >= 0),
    applied_at INTEGER NOT NULL CHECK (applied_at > 0),
    PRIMARY KEY (source, event_id)
) STRICT;

CREATE INDEX external_events_order
    ON external_events(source, target_id, sequence DESC);

CREATE TRIGGER fixed_external_event BEFORE UPDATE ON external_events
BEGIN
    SELECT RAISE(ABORT, 'external events are append-only');
END;
CREATE TRIGGER keep_external_event BEFORE DELETE ON external_events
BEGIN
    SELECT RAISE(ABORT, 'retain external event ledger');
END;

PRAGMA user_version = 14;
