-- Baseline browser access is implicit. Capabilities use the stable bit values
-- in OperatorCapability: diagnostics=1, audit=2, policy=4, invitations=8, revocation=16.
ALTER TABLE browser_operators ADD COLUMN access_level TEXT NOT NULL DEFAULT 'viewer'
    CHECK (access_level IN ('viewer','operator','admin'));
ALTER TABLE browser_operators ADD COLUMN capabilities INTEGER NOT NULL DEFAULT 3
    CHECK (capabilities BETWEEN 0 AND 31
        AND (access_level<>'viewer' OR capabilities BETWEEN 0 AND 3)
        AND (access_level<>'admin' OR capabilities=31));
UPDATE browser_operators SET access_level='admin',capabilities=31
WHERE operator_id IN (SELECT id FROM local_operators WHERE role='admin');

PRAGMA user_version=10;
