-- Version 3 supported only RADIUS/UDP. Preserve its EAP-TLS observations
-- separately from the connection carrying each new RADIUS packet.
ALTER TABLE auth_traces ADD COLUMN transport TEXT NOT NULL DEFAULT 'udp'
    CHECK (transport IN ('udp','radsec'));
ALTER TABLE auth_traces ADD COLUMN transport_tls_version TEXT;
ALTER TABLE auth_traces ADD COLUMN transport_tls_group TEXT;
ALTER TABLE auth_traces ADD COLUMN transport_mode TEXT CHECK (
    (transport='udp' AND transport_tls_version IS NULL
        AND transport_tls_group IS NULL AND transport_mode IS NULL)
    OR
    (transport='radsec' AND transport_tls_version IS NOT NULL AND length(transport_tls_version)>0
        AND transport_tls_group IS NOT NULL AND length(transport_tls_group)>0
        AND transport_mode IS NOT NULL AND transport_mode IN ('disabled','preferred','required'))
);

-- A grant binds to at most one NAS session. Keep its association after the
-- session ends so even a delayed Start after a restart cannot reopen it.
CREATE TABLE accounting_bindings (
    grant_id TEXT PRIMARY KEY,
    nas_id TEXT NOT NULL,
    acct_session_id TEXT NOT NULL,
    accept_trace_id INTEGER NOT NULL UNIQUE REFERENCES auth_traces(id),
    closed_at INTEGER,
    FOREIGN KEY (nas_id, grant_id) REFERENCES grants(nas_id, id)
) STRICT;
CREATE INDEX accounting_order ON accounting_bindings(nas_id,acct_session_id,accept_trace_id);
CREATE UNIQUE INDEX accounting_active ON accounting_bindings(nas_id,acct_session_id)
    WHERE closed_at IS NULL;

-- Only import sessions backed by a verified numeric acceptance. Preserve all
-- other legacy rows in place and never replace an unverified owner by guess.
INSERT INTO accounting_bindings(grant_id,nas_id,acct_session_id,accept_trace_id)
SELECT s.grant_id,s.nas_id,s.acct_session_id,t.id FROM online_sessions s
JOIN grants g ON g.id=s.grant_id AND g.nas_id=s.nas_id
JOIN auth_traces t ON t.id=CAST(g.trace_id AS INTEGER) AND CAST(t.id AS TEXT)=g.trace_id
WHERE t.decision='accept' AND t.nas_id=s.nas_id;

PRAGMA user_version=4;
