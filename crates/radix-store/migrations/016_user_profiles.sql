-- Schema v16: add optional organizational profile metadata for device owners
-- (user_kind, department, contact, optional guest/contractor expires_at).
-- Existing owners without a profile row default to 'employee' with no expiry.
CREATE TABLE user_profiles (
    user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    user_kind TEXT NOT NULL DEFAULT 'employee'
        CHECK (user_kind IN ('employee', 'guest', 'contractor', 'service')),
    department TEXT CHECK (department IS NULL OR length(department) BETWEEN 1 AND 80),
    contact TEXT CHECK (contact IS NULL OR length(contact) BETWEEN 1 AND 128),
    expires_at INTEGER CHECK (expires_at IS NULL OR expires_at > 0),
    profile_version INTEGER NOT NULL DEFAULT 1 CHECK (profile_version > 0)
) STRICT;

-- Enforce real-time owner expiration directly in EAP admission view.
DROP VIEW IF EXISTS eap_enrollments;
CREATE VIEW eap_enrollments AS
SELECT c.id AS cert_id, c.issuer_id, c.serial, f.fingerprint,
       c.not_before, c.not_after,
       (u.status='active' AND (up.expires_at IS NULL OR unixepoch()<=up.expires_at)) AS user_enabled,
       d.status='active' AS device_enabled, r.cert_id IS NOT NULL AS revoked,
       p.vlan_id, p.policy_version
FROM certificates c
JOIN users u ON u.id=c.user_id
LEFT JOIN user_profiles up ON up.user_id=u.id
JOIN devices d ON d.id=c.device_id AND d.user_id=c.user_id
LEFT JOIN certificate_fingerprints f ON f.cert_id=c.id
LEFT JOIN certificate_revocations r ON r.cert_id=c.id
LEFT JOIN device_policies p ON p.device_id=c.device_id;

-- Enforce owner expiration directly at grant insertion time.
DROP TRIGGER IF EXISTS require_active_binding;
CREATE TRIGGER require_active_binding BEFORE INSERT ON grants
WHEN NOT EXISTS (
    SELECT 1 FROM certificates c
    JOIN devices d ON d.id = c.device_id AND d.user_id = c.user_id
    JOIN users u ON u.id = c.user_id
    LEFT JOIN user_profiles up ON up.user_id = u.id
    JOIN nas_devices n ON n.id = NEW.nas_id
    WHERE c.id = NEW.cert_id AND u.status = 'active' AND d.status = 'active'
      AND (up.expires_at IS NULL OR NEW.issued_at <= up.expires_at)
      AND n.enabled = 1 AND NEW.issued_at BETWEEN c.not_before AND c.not_after
      AND NOT EXISTS (SELECT 1 FROM certificate_revocations r WHERE r.cert_id = c.id)
)
BEGIN
    SELECT RAISE(ABORT, 'inactive enrollment or NAS');
END;

PRAGMA user_version=16;
