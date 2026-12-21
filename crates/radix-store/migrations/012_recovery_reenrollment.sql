-- Allow explicit administrator-approved re-enrollment when every prior
-- certificate for an active device is strictly expired and none are revoked.
-- Normal renewal invitations continue to require mTLS possession proof.
ALTER TABLE enrollment_invitations ADD COLUMN recovery INTEGER NOT NULL DEFAULT 0
    CHECK (recovery IN (0,1) AND (renewal=0 OR recovery=0));

CREATE TRIGGER fixed_invitation_recovery BEFORE UPDATE OF recovery ON enrollment_invitations
BEGIN
    SELECT RAISE(ABORT, 'issue a new invitation to change its binding');
END;

PRAGMA user_version=12;
