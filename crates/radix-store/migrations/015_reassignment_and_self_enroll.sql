-- Schema v15: allow audited device reassignment across owners (preserving
-- historical certificate ownership for audit while invalidating former owner's
-- credentials) and allow one-time self-service enrollment tickets (csr_hash NULL
-- until redeemed once by a validated client-generated P-256 CSR).

-- 1. Rebuild certificates with independent device_id and user_id foreign keys.
ALTER TABLE certificates RENAME TO legacy_certificates;
CREATE TABLE certificates (
    id TEXT PRIMARY KEY,
    issuer_id TEXT NOT NULL,
    -- Unsigned big-endian magnitude, without ASN.1 sign padding.
    serial BLOB NOT NULL CHECK (length(serial) BETWEEN 1 AND 20 AND substr(serial, 1, 1) <> x'00'),
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE RESTRICT,
    not_before INTEGER NOT NULL,
    not_after INTEGER NOT NULL CHECK (not_after > not_before),
    UNIQUE (issuer_id, serial)
) STRICT;
INSERT INTO certificates(id,issuer_id,serial,user_id,device_id,not_before,not_after)
    SELECT id,issuer_id,serial,user_id,device_id,not_before,not_after
    FROM legacy_certificates;
DROP TABLE legacy_certificates;
CREATE TRIGGER fixed_certificate_binding BEFORE UPDATE ON certificates
BEGIN
    SELECT RAISE(ABORT, 'replace a credential by revoking and reissuing');
END;
CREATE INDEX certificates_by_device ON certificates(device_id);

-- Enforce current device owner match on grants trigger now that certificates
-- retain historical user_id across device reassignments.
DROP TRIGGER require_active_binding;
CREATE TRIGGER require_active_binding BEFORE INSERT ON grants
WHEN NOT EXISTS (
    SELECT 1 FROM certificates c
    JOIN devices d ON d.id = c.device_id AND d.user_id = c.user_id
    JOIN users u ON u.id = c.user_id
    JOIN nas_devices n ON n.id = NEW.nas_id
    WHERE c.id = NEW.cert_id AND u.status = 'active' AND d.status = 'active'
      AND n.enabled = 1 AND NEW.issued_at BETWEEN c.not_before AND c.not_after
      AND NOT EXISTS (SELECT 1 FROM certificate_revocations r WHERE r.cert_id = c.id)
)
BEGIN
    SELECT RAISE(ABORT, 'inactive enrollment or NAS');
END;

-- 2. Rebuild enrollment_invitations and certificate_issuances with independent
-- device/user foreign keys and nullable csr_hash for one-time self-enrollment tickets.
ALTER TABLE certificate_issuances RENAME TO legacy_certificate_issuances;
ALTER TABLE enrollment_invitations RENAME TO legacy_enrollment_invitations;

CREATE TABLE enrollment_invitations (
    token_hash BLOB PRIMARY KEY CHECK (length(token_hash)=32),
    csr_hash BLOB CHECK (csr_hash IS NULL OR length(csr_hash)=32),
    device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE RESTRICT,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    actor TEXT NOT NULL REFERENCES local_operators(id),
    renewal INTEGER NOT NULL CHECK (renewal IN (0,1)),
    recovery INTEGER NOT NULL DEFAULT 0 CHECK (recovery IN (0,1) AND (renewal=0 OR recovery=0)),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at-created_at BETWEEN 1 AND 3600),
    CHECK (csr_hash IS NOT NULL OR renewal=0)
) STRICT;
INSERT INTO enrollment_invitations(token_hash,csr_hash,device_id,user_id,actor,renewal,recovery,created_at,expires_at)
    SELECT token_hash,csr_hash,device_id,user_id,actor,renewal,recovery,created_at,expires_at
    FROM legacy_enrollment_invitations;
DROP TABLE legacy_enrollment_invitations;

CREATE TRIGGER fixed_invitation_target BEFORE UPDATE OF
    token_hash,csr_hash,device_id,user_id,actor,renewal ON enrollment_invitations
BEGIN
    SELECT RAISE(ABORT, 'issue a new invitation to change its binding');
END;
CREATE TRIGGER fixed_invitation_recovery BEFORE UPDATE OF recovery ON enrollment_invitations
BEGIN
    SELECT RAISE(ABORT, 'issue a new invitation to change its binding');
END;

CREATE TABLE certificate_issuances (
    token_hash BLOB PRIMARY KEY REFERENCES enrollment_invitations(token_hash),
    csr_hash BLOB NOT NULL UNIQUE CHECK (length(csr_hash)=32),
    cert_id TEXT NOT NULL UNIQUE REFERENCES certificate_fingerprints(cert_id),
    prior_cert_id TEXT REFERENCES certificate_fingerprints(cert_id),
    der BLOB NOT NULL CHECK (length(der)>0),
    issued_at INTEGER NOT NULL
) STRICT;
INSERT INTO certificate_issuances(token_hash,csr_hash,cert_id,prior_cert_id,der,issued_at)
    SELECT token_hash,csr_hash,cert_id,prior_cert_id,der,issued_at
    FROM legacy_certificate_issuances;
DROP TABLE legacy_certificate_issuances;

CREATE TRIGGER check_issuance_csr BEFORE INSERT ON certificate_issuances
WHEN EXISTS (
    SELECT 1 FROM enrollment_invitations i
    WHERE i.token_hash = NEW.token_hash
      AND i.csr_hash IS NOT NULL
      AND i.csr_hash <> NEW.csr_hash
)
BEGIN
    SELECT RAISE(ABORT, 'issuance csr_hash must match pre-approved invitation');
END;
CREATE TRIGGER fixed_issuance BEFORE UPDATE ON certificate_issuances
BEGIN
    SELECT RAISE(ABORT, 'certificate issuance cannot be rewritten');
END;
CREATE TRIGGER keep_issuance BEFORE DELETE ON certificate_issuances
BEGIN
    SELECT RAISE(ABORT, 'retain the original issuance receipt');
END;

PRAGMA user_version=15;
