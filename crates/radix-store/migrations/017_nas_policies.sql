-- Schema v17: optional per-NAS VLAN policy overrides for roaming and
-- multi-branch hub deployments. When an override row exists for
-- (nas_id, device_id), it takes precedence over device_policies for that NAS;
-- when absent, admission falls back to device_policies (preserving single-site
-- deployments unchanged).
CREATE TABLE nas_device_policies (
    nas_id TEXT NOT NULL REFERENCES nas_devices(id) ON DELETE RESTRICT,
    device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE RESTRICT,
    vlan_id INTEGER NOT NULL CHECK (vlan_id BETWEEN 1 AND 4094),
    policy_version INTEGER NOT NULL CHECK (policy_version > 0),
    PRIMARY KEY (nas_id, device_id)
) STRICT;

CREATE TABLE nas_policy_history (
    nas_id TEXT NOT NULL REFERENCES nas_devices(id) ON DELETE RESTRICT,
    device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE RESTRICT,
    policy_version INTEGER NOT NULL CHECK (policy_version > 0),
    vlan_id INTEGER NOT NULL CHECK (vlan_id BETWEEN 1 AND 4094),
    PRIMARY KEY (nas_id, device_id, policy_version)
) STRICT;

CREATE TRIGGER fixed_nas_policy_history BEFORE UPDATE ON nas_policy_history
BEGIN
    SELECT RAISE(ABORT, 'NAS policy history cannot be rewritten');
END;

CREATE TRIGGER keep_nas_policy_history BEFORE DELETE ON nas_policy_history
BEGIN
    SELECT RAISE(ABORT, 'retain NAS policy history');
END;

PRAGMA user_version = 17;
