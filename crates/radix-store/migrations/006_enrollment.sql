-- The invitation carries no client-provided identity. Capture the device's
-- owner and the required proof (initial CSR or renewal with mTLS) at creation.
CREATE TABLE enrollment_invitations (
    token_hash BLOB PRIMARY KEY CHECK (length(token_hash)=32),
    csr_hash BLOB NOT NULL CHECK (length(csr_hash)=32),
    device_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    actor TEXT NOT NULL REFERENCES local_operators(id),
    renewal INTEGER NOT NULL CHECK (renewal IN (0,1)),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at-created_at BETWEEN 1 AND 3600),
    FOREIGN KEY (device_id,user_id) REFERENCES devices(id,user_id),
    UNIQUE (token_hash,csr_hash)
) STRICT;
CREATE TRIGGER fixed_invitation_target BEFORE UPDATE OF
    token_hash,csr_hash,device_id,user_id,actor,renewal ON enrollment_invitations
BEGIN
    SELECT RAISE(ABORT, 'issue a new invitation to change its binding');
END;
CREATE INDEX certificates_by_device ON certificates(device_id);

-- A committed receipt consumes the invitation. Keep the public leaf for
-- retries after a lost reply. Never persist the CSR, raw token or private key.
CREATE TABLE certificate_issuances (
    token_hash BLOB PRIMARY KEY,
    csr_hash BLOB NOT NULL UNIQUE,
    cert_id TEXT NOT NULL UNIQUE REFERENCES certificate_fingerprints(cert_id),
    prior_cert_id TEXT REFERENCES certificate_fingerprints(cert_id),
    der BLOB NOT NULL CHECK (length(der)>0),
    issued_at INTEGER NOT NULL,
    FOREIGN KEY (token_hash,csr_hash) REFERENCES enrollment_invitations(token_hash,csr_hash)
) STRICT;
CREATE TRIGGER fixed_issuance BEFORE UPDATE ON certificate_issuances
BEGIN
    SELECT RAISE(ABORT, 'certificate issuance cannot be rewritten');
END;
CREATE TRIGGER keep_issuance BEFORE DELETE ON certificate_issuances
BEGIN
    SELECT RAISE(ABORT, 'retain the original issuance receipt');
END;
PRAGMA user_version=6;
