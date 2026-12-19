-- Browser credentials inherit local operator roles and durable audit identities.
-- A browser principal carries the account revision, never an API bearer token.
CREATE TABLE browser_operators (
    operator_id TEXT PRIMARY KEY REFERENCES local_operators(id) ON DELETE RESTRICT,
    username TEXT NOT NULL UNIQUE CHECK (
        length(username) BETWEEN 3 AND 64 AND username=lower(username)
        AND username GLOB '[a-z0-9]*' AND username NOT GLOB '*[^a-z0-9._-]*'
    ),
    password_hash TEXT NOT NULL CHECK (
        length(password_hash) BETWEEN 24 AND 512 AND password_hash GLOB '$argon2id$*'
    ),
    user_handle BLOB NOT NULL UNIQUE CHECK (length(user_handle)=16),
    revision INTEGER NOT NULL DEFAULT 1 CHECK (revision BETWEEN 1 AND 9223372036854775806),
    must_change_password INTEGER NOT NULL CHECK (must_change_password IN (0,1))
) STRICT;

CREATE TABLE operator_passkeys (
    id BLOB PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 1024),
    operator_id TEXT NOT NULL REFERENCES browser_operators(operator_id) ON DELETE RESTRICT,
    label TEXT NOT NULL CHECK (length(label) BETWEEN 1 AND 80),
    material TEXT NOT NULL CHECK (length(material) BETWEEN 1 AND 32768),
    created_at INTEGER NOT NULL CHECK (created_at>0)
) STRICT;
CREATE INDEX operator_passkeys_owner ON operator_passkeys(operator_id, created_at, id);

PRAGMA user_version=9;
