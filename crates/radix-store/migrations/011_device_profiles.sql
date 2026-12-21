-- Keep presentation fields separate from the enrollment identity used by
-- certificates, grants and policy. Existing devices remain unnamed.
CREATE TABLE device_profiles (
    device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    display_name TEXT CHECK (length(display_name) BETWEEN 1 AND 80),
    device_type TEXT CHECK (length(device_type) BETWEEN 1 AND 40),
    profile_version INTEGER NOT NULL CHECK (profile_version > 0)
) STRICT;

CREATE INDEX trace_access_time ON auth_traces(created_at DESC,id DESC)
    WHERE (decision='accept' OR decision GLOB 'reject_*');

PRAGMA user_version=11;
