-- Approval applies at the next startup. Keep the policy digest and actor,
-- never the configuration, key material or operator token.
CREATE TABLE tls_approvals (
    version INTEGER PRIMARY KEY CHECK (version>0),
    digest BLOB NOT NULL CHECK (length(digest)=32),
    actor TEXT NOT NULL REFERENCES local_operators(id) ON DELETE RESTRICT,
    approved_at INTEGER NOT NULL CHECK (approved_at>0),
    audit_id INTEGER NOT NULL UNIQUE CHECK (audit_id>0) REFERENCES audit_logs(id) ON DELETE RESTRICT
) STRICT;
CREATE INDEX tls_approval_events ON audit_logs(id) WHERE action='tls_approved';

CREATE TRIGGER fixed_tls_approval BEFORE UPDATE ON tls_approvals
BEGIN
    SELECT RAISE(ABORT, 'approve a new TLS policy version instead');
END;
CREATE TRIGGER keep_tls_approval BEFORE DELETE ON tls_approvals
BEGIN
    SELECT RAISE(ABORT, 'retain the original TLS approval');
END;
-- INSERT OR REPLACE can bypass delete triggers without recursive triggers.
CREATE TRIGGER append_tls_approval BEFORE INSERT ON tls_approvals
WHEN NEW.version <> (SELECT coalesce(max(version),0)+1 FROM tls_approvals)
    OR EXISTS (SELECT 1 FROM tls_approvals WHERE audit_id=NEW.audit_id)
BEGIN
    SELECT RAISE(ABORT, 'TLS approvals must be appended in order');
END;

CREATE TRIGGER fixed_tls_audit BEFORE UPDATE ON audit_logs
WHEN EXISTS (SELECT 1 FROM tls_approvals WHERE audit_id IN (OLD.id,NEW.id))
BEGIN
    SELECT RAISE(ABORT, 'TLS approval evidence cannot be rewritten');
END;
CREATE TRIGGER keep_tls_audit BEFORE DELETE ON audit_logs
WHEN EXISTS (SELECT 1 FROM tls_approvals WHERE audit_id=OLD.id)
BEGIN
    SELECT RAISE(ABORT, 'retain the original TLS approval evidence');
END;
CREATE TRIGGER prevent_tls_audit_replacement BEFORE INSERT ON audit_logs
WHEN EXISTS (SELECT 1 FROM tls_approvals WHERE audit_id=NEW.id)
BEGIN
    SELECT RAISE(ABORT, 'TLS approval evidence cannot be replaced');
END;
PRAGMA user_version=8;
