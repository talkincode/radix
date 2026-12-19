-- Run inside an IMMEDIATE transaction. Legacy enrollments have no trusted
-- fingerprints or explicit policies. An operator must supply both before use.
CREATE TABLE certificate_fingerprints (
    cert_id TEXT PRIMARY KEY REFERENCES certificates(id) ON DELETE RESTRICT,
    fingerprint BLOB NOT NULL UNIQUE CHECK(length(fingerprint)=32)
) STRICT;

CREATE TRIGGER fixed_fingerprint BEFORE UPDATE ON certificate_fingerprints
BEGIN
    SELECT RAISE(ABORT, 'revoke and reissue the certificate instead');
END;
CREATE TRIGGER keep_fingerprint BEFORE DELETE ON certificate_fingerprints
BEGIN
    SELECT RAISE(ABORT, 'retain the original certificate binding');
END;

CREATE TABLE device_policies (
    device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE RESTRICT,
    vlan_id INTEGER NOT NULL CHECK(vlan_id BETWEEN 1 AND 4094),
    policy_version INTEGER NOT NULL CHECK(policy_version>0)
) STRICT;

-- Preserve old trace identifiers and accounting rows when extending the
-- decision constraint. TLS metadata remains absent on M0 records.
ALTER TABLE auth_traces RENAME TO legacy_auth_traces;
CREATE TABLE auth_traces (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    nas_id TEXT NOT NULL REFERENCES nas_devices(id),
    family INTEGER NOT NULL CHECK(family IN (4,6)),
    identifier INTEGER NOT NULL CHECK(identifier BETWEEN 0 AND 255),
    decision TEXT NOT NULL CHECK(decision IN ('accounting_recorded','challenge','accept')
        OR (decision GLOB 'reject_?*' AND decision NOT GLOB '*[^a-z0-9_]*' AND length(decision)<=64)),
    eap INTEGER NOT NULL CHECK(eap IN (0,1)),
    acct_status INTEGER,
    session_token BLOB CHECK(length(session_token)=32),
    framed_count INTEGER NOT NULL CHECK(framed_count>=0),
    tls_version TEXT,
    tls_group TEXT,
    mode TEXT CHECK(mode IN ('disabled','preferred','required')),
    CHECK((decision='accounting_recorded')=(acct_status IS NOT NULL)),
    CHECK(decision IN ('reject_unsupported','accounting_recorded') OR (eap=1 AND mode IS NOT NULL)),
    CHECK(decision!='accept' OR (tls_version IS NOT NULL AND tls_group IS NOT NULL))
) STRICT;
INSERT INTO auth_traces(id,created_at,nas_id,family,identifier,decision,eap,acct_status,session_token,framed_count)
    SELECT id,created_at,nas_id,family,identifier,decision,eap,acct_status,session_token,framed_count
    FROM legacy_auth_traces;
DROP TABLE legacy_auth_traces;
CREATE INDEX trace_lookup ON auth_traces(nas_id,created_at);

-- Some legacy grants can already refer to decimal IDs with no trace row.
-- Start beyond those IDs and never recycle a deleted grant's trace ID.
UPDATE sqlite_sequence SET seq=max(seq,coalesce((
    SELECT max(CAST(trace_id AS INTEGER)) FROM grants
    WHERE trace_id=CAST(CAST(trace_id AS INTEGER) AS TEXT)
),0)) WHERE name='auth_traces';

-- Both initial authorization and replay use this live enrollment snapshot.
CREATE VIEW eap_enrollments AS
SELECT c.id AS cert_id, c.issuer_id, c.serial, f.fingerprint,
       c.not_before, c.not_after, u.status='active' AS user_enabled,
       d.status='active' AS device_enabled, r.cert_id IS NOT NULL AS revoked,
       p.vlan_id, p.policy_version
FROM certificates c
JOIN users u ON u.id=c.user_id
JOIN devices d ON d.id=c.device_id AND d.user_id=c.user_id
LEFT JOIN certificate_fingerprints f ON f.cert_id=c.id
LEFT JOIN certificate_revocations r ON r.cert_id=c.id
LEFT JOIN device_policies p ON p.device_id=c.device_id;
PRAGMA user_version=3;
