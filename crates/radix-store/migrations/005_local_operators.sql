-- No default operators. Provision a digest of a random 32-byte token locally.
CREATE TABLE local_operators (
    id TEXT PRIMARY KEY CHECK(length(id) BETWEEN 1 AND 128 AND id=trim(id)),
    token_hash BLOB NOT NULL UNIQUE CHECK(length(token_hash)=32),
    role TEXT NOT NULL CHECK(role IN ('admin','viewer')),
    enabled INTEGER NOT NULL CHECK(enabled IN (0,1))
) STRICT;
PRAGMA user_version=5;
