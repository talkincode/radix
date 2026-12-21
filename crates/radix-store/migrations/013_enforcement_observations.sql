-- Append-only structured enforcement observations tied to a revoked certificate
-- and optional exact session/grant evidence. Protocol replies never imply traffic loss.
CREATE TABLE enforcement_observations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cert_id TEXT NOT NULL REFERENCES certificate_revocations(cert_id) ON DELETE RESTRICT,
    device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE RESTRICT,
    nas_id TEXT REFERENCES nas_devices(id) ON DELETE RESTRICT,
    grant_id TEXT REFERENCES grants(id) ON DELETE RESTRICT,
    kind TEXT NOT NULL CHECK (kind IN (
        'disconnect_reply',
        'nas_session_removal',
        'endpoint_ipv4_probe',
        'endpoint_ipv6_probe'
    )),
    outcome TEXT NOT NULL CHECK (outcome IN (
        'ack', 'nak', 'timeout', 'unavailable',
        'removed', 'still_present',
        'blocked', 'reachable',
        'unknown'
    )),
    transport TEXT CHECK (transport IN ('udp', 'radsec')),
    source TEXT NOT NULL CHECK (length(source) BETWEEN 1 AND 128),
    detail TEXT CHECK (detail IS NULL OR length(detail) BETWEEN 1 AND 256),
    actor TEXT NOT NULL REFERENCES local_operators(id) ON DELETE RESTRICT,
    observed_at INTEGER NOT NULL CHECK (observed_at > 0),
    recorded_at INTEGER NOT NULL CHECK (recorded_at > 0),
    CHECK (
        (kind = 'disconnect_reply' AND outcome IN ('ack', 'nak', 'timeout', 'unavailable', 'unknown'))
        OR (kind = 'nas_session_removal' AND outcome IN ('removed', 'still_present', 'unknown'))
        OR (kind IN ('endpoint_ipv4_probe', 'endpoint_ipv6_probe') AND outcome IN ('blocked', 'reachable', 'unknown'))
    ),
    CHECK (kind != 'disconnect_reply' OR transport IS NOT NULL OR outcome = 'unknown')
) STRICT;

CREATE INDEX enforcement_obs_by_cert
    ON enforcement_observations(cert_id, kind, observed_at DESC, id DESC);
CREATE INDEX enforcement_obs_by_device
    ON enforcement_observations(device_id, kind, observed_at DESC, id DESC);

CREATE TRIGGER fixed_enforcement_observation BEFORE UPDATE ON enforcement_observations
BEGIN
    SELECT RAISE(ABORT, 'enforcement observations are append-only');
END;
CREATE TRIGGER keep_enforcement_observation BEFORE DELETE ON enforcement_observations
BEGIN
    SELECT RAISE(ABORT, 'retain enforcement observation evidence');
END;

PRAGMA user_version = 13;
