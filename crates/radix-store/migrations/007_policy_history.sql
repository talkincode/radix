-- Keep the policy in force at upgrade. Old grants describe individual
-- decisions and are not a trusted source of earlier rollback targets.
CREATE TABLE policy_history (
    device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE RESTRICT,
    policy_version INTEGER NOT NULL CHECK (policy_version > 0),
    vlan_id INTEGER NOT NULL CHECK (vlan_id BETWEEN 1 AND 4094),
    PRIMARY KEY (device_id, policy_version)
) STRICT;

INSERT INTO policy_history(device_id, policy_version, vlan_id)
    SELECT device_id, policy_version, vlan_id FROM device_policies;

CREATE TRIGGER fixed_policy_history BEFORE UPDATE ON policy_history
BEGIN
    SELECT RAISE(ABORT, 'issue a new policy version instead');
END;
CREATE TRIGGER keep_policy_history BEFORE DELETE ON policy_history
BEGIN
    SELECT RAISE(ABORT, 'retain the original policy history');
END;
-- REPLACE can bypass delete triggers on connections without recursive triggers.
CREATE TRIGGER prevent_policy_replacement BEFORE INSERT ON policy_history
WHEN EXISTS (
    SELECT 1 FROM policy_history
    WHERE device_id=NEW.device_id AND policy_version=NEW.policy_version
)
BEGIN
    SELECT RAISE(ABORT, 'policy version already recorded');
END;
PRAGMA user_version=7;
