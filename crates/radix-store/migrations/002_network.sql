-- Called inside an IMMEDIATE transaction with FK rewriting disabled.
-- Keep grants, triggers and session references pointing at nas_devices.
ALTER TABLE nas_devices RENAME TO legacy_nas;
CREATE TABLE nas_devices (
    id TEXT PRIMARY KEY,
    enabled INTEGER NOT NULL CHECK(enabled IN (0,1))
) STRICT;
INSERT INTO nas_devices SELECT id,enabled FROM legacy_nas;

CREATE TABLE nas_endpoints (
    nas_id TEXT NOT NULL REFERENCES nas_devices(id),
    purpose TEXT NOT NULL CHECK(purpose IN ('source','control')),
    transport TEXT NOT NULL CHECK(transport IN ('udp','radsec')),
    family INTEGER NOT NULL,
    address BLOB NOT NULL,
    scope INTEGER NOT NULL DEFAULT 0 CHECK(scope BETWEEN 0 AND 4294967295),
    port INTEGER NOT NULL CHECK(port BETWEEN 0 AND 65535 AND (purpose='source' OR port>0)),
    enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
    CHECK((family=4 AND length(address)=4 AND scope=0) OR (family=6 AND length(address)=16)),
    PRIMARY KEY(nas_id,purpose,transport,family,address,scope,port)
) STRICT;
CREATE UNIQUE INDEX unique_source ON nas_endpoints(transport,family,address,scope)
    WHERE purpose='source' AND enabled=1;

CREATE TABLE session_addresses (
    grant_id TEXT NOT NULL REFERENCES grants(id),
    family INTEGER NOT NULL,
    address BLOB NOT NULL,
    prefix_len INTEGER NOT NULL,
    source TEXT NOT NULL CHECK(length(source)>0),
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL CHECK(last_seen>=first_seen),
    expires_at INTEGER CHECK(expires_at>=last_seen),
    CHECK((family=4 AND length(address)=4 AND prefix_len BETWEEN 0 AND 32)
       OR (family=6 AND length(address)=16 AND prefix_len BETWEEN 0 AND 128)),
    PRIMARY KEY(grant_id,family,address,prefix_len,source,first_seen)
) STRICT;

-- Only verified decisions are stored. Untrusted traffic cannot fill SQLite.
CREATE TABLE auth_traces (
    id INTEGER PRIMARY KEY,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    nas_id TEXT NOT NULL REFERENCES nas_devices(id),
    family INTEGER NOT NULL CHECK(family IN (4,6)),
    identifier INTEGER NOT NULL CHECK(identifier BETWEEN 0 AND 255),
    decision TEXT NOT NULL CHECK(decision IN ('reject_unsupported','accounting_recorded')),
    eap INTEGER NOT NULL CHECK(eap IN (0,1)),
    acct_status INTEGER,
    session_token BLOB CHECK(length(session_token)=32),
    framed_count INTEGER NOT NULL CHECK(framed_count>=0),
    CHECK((decision='accounting_recorded')=(acct_status IS NOT NULL))
) STRICT;
CREATE INDEX trace_lookup ON auth_traces(nas_id,created_at);
