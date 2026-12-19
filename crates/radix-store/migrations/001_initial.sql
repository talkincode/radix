-- New databases only. The application must repeat connection-local settings
-- for every new connection before starting transactions.
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA synchronous = FULL;
BEGIN IMMEDIATE;

CREATE TABLE nas_devices (
    id TEXT PRIMARY KEY,
    address TEXT NOT NULL UNIQUE,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1))
) STRICT;

CREATE TABLE users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL CHECK (status IN ('active', 'disabled'))
) STRICT;

-- An EAP-TLS enrollment belongs to a person even before a MAC is observed.
-- A transfer starts a new enrollment, leaving historical bindings intact.
CREATE TABLE devices (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    status TEXT NOT NULL CHECK (status IN ('active', 'disabled')),
    UNIQUE (id, user_id)
) STRICT;

CREATE TABLE certificates (
    id TEXT PRIMARY KEY,
    issuer_id TEXT NOT NULL,
    -- Unsigned big-endian magnitude, without ASN.1 sign padding.
    serial BLOB NOT NULL CHECK (length(serial) BETWEEN 1 AND 20 AND substr(serial, 1, 1) <> x'00'),
    user_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    not_before INTEGER NOT NULL,
    not_after INTEGER NOT NULL CHECK (not_after > not_before),
    UNIQUE (issuer_id, serial),
    FOREIGN KEY (device_id, user_id) REFERENCES devices(id, user_id) ON DELETE RESTRICT
) STRICT;

CREATE TRIGGER fixed_certificate_binding BEFORE UPDATE ON certificates
BEGIN
    SELECT RAISE(ABORT, 'replace a credential by revoking and reissuing');
END;

-- Revocation is a durable fact independent of session and outbox lifetime.
CREATE TABLE certificate_revocations (
    cert_id TEXT PRIMARY KEY REFERENCES certificates(id) ON DELETE RESTRICT,
    actor TEXT NOT NULL,
    reason TEXT NOT NULL,
    revoked_at INTEGER NOT NULL
) STRICT;

CREATE TRIGGER keep_revocation BEFORE DELETE ON certificate_revocations
BEGIN
    SELECT RAISE(ABORT, 'revocation cannot be deleted');
END;

CREATE TRIGGER fixed_revocation BEFORE UPDATE ON certificate_revocations
BEGIN
    SELECT RAISE(ABORT, 'revocation cannot be rewritten');
END;

CREATE TABLE audit_logs (
    id INTEGER PRIMARY KEY,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at INTEGER NOT NULL
) STRICT;

-- A worker will resolve affected sessions via grants and verify current
-- ownership before dispatch. Acknowledgment alone cannot prove loss of access.
CREATE TABLE revocation_outbox (
    cert_id TEXT PRIMARY KEY REFERENCES certificate_revocations(cert_id) ON DELETE RESTRICT,
    queued_at INTEGER NOT NULL
) STRICT;

CREATE TRIGGER queue_revocation AFTER INSERT ON certificate_revocations
BEGIN
    INSERT INTO audit_logs (actor, action, target_id, reason, created_at)
    VALUES (NEW.actor, 'certificate_revoked', NEW.cert_id, NEW.reason, NEW.revoked_at);
    INSERT INTO revocation_outbox (cert_id, queued_at)
    VALUES (NEW.cert_id, NEW.revoked_at);
END;

-- Persist the opaque grant returned in Class. The certificate identifies
-- the device and person, even if many peers use the same outer identity.
CREATE TABLE grants (
    id TEXT PRIMARY KEY,
    nas_id TEXT NOT NULL REFERENCES nas_devices(id),
    cert_id TEXT NOT NULL REFERENCES certificates(id),
    trace_id TEXT NOT NULL UNIQUE,
    policy_version INTEGER NOT NULL CHECK (policy_version > 0),
    vlan_id INTEGER NOT NULL CHECK (vlan_id BETWEEN 1 AND 4094),
    issued_at INTEGER NOT NULL,
    UNIQUE (nas_id, id)
) STRICT;
CREATE INDEX grants_by_cert ON grants(cert_id);

-- A storage invariant, not a substitute for EAP-TLS and policy verification.
CREATE TRIGGER require_active_binding BEFORE INSERT ON grants
WHEN NOT EXISTS (
    SELECT 1 FROM certificates c
    JOIN devices d ON d.id = c.device_id
    JOIN users u ON u.id = c.user_id
    JOIN nas_devices n ON n.id = NEW.nas_id
    WHERE c.id = NEW.cert_id AND u.status = 'active' AND d.status = 'active'
      AND n.enabled = 1 AND NEW.issued_at BETWEEN c.not_before AND c.not_after
      AND NOT EXISTS (SELECT 1 FROM certificate_revocations r WHERE r.cert_id = c.id)
)
BEGIN
    SELECT RAISE(ABORT, 'inactive enrollment or NAS');
END;

CREATE TRIGGER fixed_grant BEFORE UPDATE ON grants
BEGIN
    SELECT RAISE(ABORT, 'issue a new grant instead');
END;

-- Late Stop handling must also match grant_id. Uncorrelated observations
-- cannot select a live session for disconnection.
CREATE TABLE online_sessions (
    nas_id TEXT NOT NULL,
    acct_session_id TEXT NOT NULL,
    grant_id TEXT NOT NULL UNIQUE,
    started_at INTEGER NOT NULL,
    PRIMARY KEY (nas_id, acct_session_id),
    FOREIGN KEY (nas_id, grant_id) REFERENCES grants(nas_id, id)
) STRICT;

PRAGMA user_version = 1;
COMMIT;
