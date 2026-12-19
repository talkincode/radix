//! Local approval of a validated TLS policy. Activation requires a restart.
use crate::Store;
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsApproval {
    pub version: i64,
    pub digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsApprovalError {
    Forbidden,
    Conflict,
    Storage,
}

impl From<rusqlite::Error> for TlsApprovalError {
    fn from(_: rusqlite::Error) -> Self {
        Self::Storage
    }
}

// Never fall back to an earlier version or to unmanaged startup on broken
// history. Each positive consecutive version needs exactly one matching audit.
// Later role changes do not invalidate an administrator's earlier decisions.
pub(super) fn checked(tx: &Transaction<'_>) -> rusqlite::Result<Option<TlsApproval>> {
    let intact: bool = tx.query_row(
        "SELECT count(*)=coalesce(max(t.version),0)
            AND count(*)=count(a.id)
            AND count(*)=(SELECT count(*) FROM audit_logs WHERE action='tls_approved')
         FROM tls_approvals t
         LEFT JOIN tls_approvals prev ON prev.version=t.version-1
         LEFT JOIN audit_logs a ON a.id=t.audit_id AND a.action='tls_approved'
            AND a.actor=t.actor AND a.created_at=t.approved_at
            AND a.target_id=lower(hex(t.digest)) AND a.reason='version='||t.version
            AND t.version>0 AND length(t.digest)=32 AND t.approved_at>0 AND t.audit_id>0
            AND EXISTS (SELECT 1 FROM local_operators WHERE id=t.actor)
            AND (t.version=1 OR (t.digest<>prev.digest AND t.audit_id>prev.audit_id))",
        [],
        |row| row.get(0),
    )?;
    if !intact {
        return Err(rusqlite::Error::InvalidQuery);
    }
    tx.query_row(
        "SELECT version,digest FROM tls_approvals ORDER BY version DESC LIMIT 1",
        [],
        |row| {
            Ok(TlsApproval {
                version: row.get(0)?,
                digest: row.get(1)?,
            })
        },
    )
    .optional()
}

impl Store {
    /// Read the latest approval for service startup. Recheck the same snapshot
    /// with [Self::configure_with_tls] before publishing the NAS configuration.
    pub fn approved_tls(&self) -> rusqlite::Result<Option<TlsApproval>> {
        let tx = self.0.unchecked_transaction()?;
        let approval = checked(&tx)?;
        tx.commit()?;
        Ok(approval)
    }

    /// Review the staged policy as an enabled operator. Use admin_only for
    /// write previews. Approval always checks the administrator again.
    pub fn review_tls(
        &self,
        token: &[u8; 32],
        admin_only: bool,
    ) -> Result<Option<TlsApproval>, TlsApprovalError> {
        let tx = self.0.unchecked_transaction()?;
        let allowed = if admin_only {
            crate::administrator(&tx, token)?.is_some()
        } else {
            crate::diagnostics::can_read(&tx, token, true)?
        };
        if !allowed {
            return Err(TlsApprovalError::Forbidden);
        }
        let approval = checked(&tx)?;
        tx.commit()?;
        Ok(approval)
    }

    /// Stage a new digest for the next startup. Use zero for the first
    /// approval. Restoring an older policy requires a fresh version.
    pub fn approve_tls(
        &mut self,
        token: &[u8; 32],
        expected_version: i64,
        digest: &[u8; 32],
    ) -> Result<TlsApproval, TlsApprovalError> {
        use TlsApprovalError::{Conflict, Forbidden, Storage};
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let actor = crate::administrator(&tx, token)?.ok_or(Forbidden)?;
        let current = checked(&tx)?;
        if current.map_or(0, |p| p.version) != expected_version
            || current.is_some_and(|p| p.digest == *digest)
        {
            return Err(Conflict);
        }
        let version = expected_version.checked_add(1).ok_or(Conflict)?;
        let next = TlsApproval {
            version,
            digest: *digest,
        };
        let (audit_id, now): (i64, i64) = tx.query_row(
            "INSERT INTO audit_logs(actor,action,target_id,reason,created_at)
             VALUES (?1,'tls_approved',lower(hex(?2)),'version='||?3,unixepoch())
             RETURNING id,created_at",
            params![actor, digest, version],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let inserted = tx.execute(
            "INSERT INTO tls_approvals(version,digest,actor,approved_at,audit_id)
             VALUES (?1,?2,?3,?4,?5)",
            params![version, digest, actor, now, audit_id],
        )?;
        if inserted != 1 || checked(&tx)? != Some(next) {
            return Err(Storage);
        }
        tx.commit()?;
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::{TlsApprovalError::*, *};
    use crate::Nas;
    use rusqlite::{Connection, Result};
    use sha2::{Digest, Sha256};

    const ADMIN: [u8; 32] = [1; 32];
    const VIEWER: [u8; 32] = [2; 32];
    const DISABLED: [u8; 32] = [3; 32];
    const FIRST: TlsApproval = TlsApproval {
        version: 1,
        digest: [0xab; 32],
    };
    const SECOND: TlsApproval = TlsApproval {
        version: 2,
        digest: [0xcd; 32],
    };

    fn fixture() -> Result<Store> {
        let mut db = Connection::open_in_memory()?;
        db.execute_batch(crate::MIGRATION_001)?;
        crate::migrate_v1(&mut db)?;
        crate::migrate_v2(&mut db)?;
        crate::migrate_v3(&mut db)?;
        crate::migrate_v4(&mut db)?;
        crate::migrate_v5(&mut db)?;
        crate::migrate_v6(&mut db)?;
        crate::migrate_v7(&mut db)?;
        for (actor, key, role, enabled) in [
            ("owner", ADMIN, "admin", true),
            ("reader", VIEWER, "viewer", true),
            ("retired", DISABLED, "admin", false),
        ] {
            db.execute(
                "INSERT INTO local_operators VALUES (?1,?2,?3,?4)",
                params![actor, &Sha256::digest(key)[..], role, enabled],
            )?;
        }
        Ok(Store(db))
    }

    #[test]
    fn role_and_version_are_rechecked_and_rollback_is_a_new_approval() -> Result<()> {
        let mut store = fixture()?;
        assert_eq!(store.review_tls(&ADMIN, true), Ok(None));
        assert_eq!(store.review_tls(&VIEWER, false), Ok(None));
        for token in [DISABLED, [4; 32]] {
            assert_eq!(store.review_tls(&token, false), Err(Forbidden));
        }
        for token in [DISABLED, VIEWER, [4; 32]] {
            assert_eq!(store.review_tls(&token, true), Err(Forbidden));
            assert_eq!(store.approve_tls(&token, 0, &FIRST.digest), Err(Forbidden));
        }
        assert_eq!(store.approve_tls(&ADMIN, 0, &FIRST.digest), Ok(FIRST));
        for (expected, digest) in [(0, SECOND.digest), (1, FIRST.digest), (2, SECOND.digest)] {
            assert_eq!(store.approve_tls(&ADMIN, expected, &digest), Err(Conflict));
        }
        assert_eq!(store.review_tls(&ADMIN, true), Ok(Some(FIRST)));
        store.0.execute(
            "UPDATE local_operators SET role='viewer' WHERE id='owner'",
            [],
        )?;
        assert_eq!(store.approve_tls(&ADMIN, 1, &SECOND.digest), Err(Forbidden));
        assert_eq!(store.review_tls(&VIEWER, false), Ok(Some(FIRST)));
        store.0.execute(
            "UPDATE local_operators SET role='admin' WHERE id='owner'",
            [],
        )?;
        assert_eq!(store.approve_tls(&ADMIN, 1, &SECOND.digest), Ok(SECOND));
        let restored = TlsApproval {
            version: 3,
            ..FIRST
        };
        assert_eq!(store.approve_tls(&ADMIN, 2, &FIRST.digest), Ok(restored));
        assert_eq!(store.approved_tls()?, Some(restored));
        assert!(
            store
                .0
                .prepare(
                    "SELECT 1 FROM audit_logs WHERE actor='owner' AND action='tls_approved'
                AND target_id=?1 AND reason='version=3'",
                )?
                .exists(["ab".repeat(32)])?
        );
        Ok(())
    }

    #[test]
    fn ignored_or_failed_writes_roll_back_both_records_before_retry() -> Result<()> {
        let mut store = fixture()?;
        for table in ["audit_logs", "tls_approvals"] {
            for failure in ["IGNORE", "ABORT, 'synthetic failure'"] {
                store.0.execute_batch(&format!(
                    "CREATE TEMP TRIGGER skip_write BEFORE INSERT ON {table}
                     BEGIN SELECT RAISE({failure}); END;"
                ))?;
                assert_eq!(store.approve_tls(&ADMIN, 0, &FIRST.digest), Err(Storage));
                assert_eq!(store.approved_tls()?, None);
                assert!(!store.0.prepare("SELECT 1 FROM audit_logs")?.exists([])?);
                store.0.execute_batch("DROP TRIGGER skip_write")?;
            }
        }
        assert_eq!(store.approve_tls(&ADMIN, 0, &FIRST.digest), Ok(FIRST));
        Ok(())
    }

    #[test]
    fn stale_or_missing_approval_cannot_replace_the_nas_snapshot() -> Result<()> {
        let mut store = fixture()?;
        let nas = Nas {
            id: "lab".to_owned(),
            enabled: true,
            endpoints: vec!["::1".parse().unwrap()],
        };
        store.configure(&[nas])?;
        assert_eq!(store.approve_tls(&ADMIN, 0, &FIRST.digest), Ok(FIRST));
        assert_eq!(store.approve_tls(&ADMIN, 1, &SECOND.digest), Ok(SECOND));
        assert!(store.configure(&[]).is_err());
        for stale in [
            FIRST,
            TlsApproval {
                version: 2,
                ..FIRST
            },
            TlsApproval {
                version: 1,
                ..SECOND
            },
        ] {
            assert!(store.configure_with_tls(&[], Some(stale)).is_err());
        }
        let active = "SELECT 1 FROM nas_devices WHERE id='lab' AND enabled=1";
        assert!(store.0.prepare(active)?.exists([])?);
        store.configure_with_tls(&[], Some(SECOND))?;
        assert!(!store.0.prepare(active)?.exists([])?);
        Ok(())
    }

    #[test]
    fn immutable_history_and_audit_must_still_agree_at_startup() -> Result<()> {
        let mut store = fixture()?;
        assert_eq!(store.approve_tls(&ADMIN, 0, &FIRST.digest), Ok(FIRST));
        assert_eq!(store.approve_tls(&ADMIN, 1, &SECOND.digest), Ok(SECOND));
        store.0.execute_batch("PRAGMA recursive_triggers=OFF")?;
        for sql in [
            "UPDATE tls_approvals SET digest=zeroblob(32)",
            "DELETE FROM tls_approvals",
            "INSERT OR REPLACE INTO tls_approvals SELECT * FROM tls_approvals",
            "INSERT OR REPLACE INTO tls_approvals VALUES (3,zeroblob(32),'owner',10,1)",
            "UPDATE audit_logs SET actor='reader'",
            "DELETE FROM audit_logs",
            "INSERT OR REPLACE INTO audit_logs SELECT * FROM audit_logs",
        ] {
            assert!(store.0.execute(sql, []).is_err(), "{sql}");
        }
        assert_eq!(store.approved_tls()?, Some(SECOND));
        for damage in [
            "DROP TRIGGER fixed_tls_audit; UPDATE audit_logs SET reason='version=9' WHERE id=1",
            "DROP TRIGGER fixed_tls_approval; UPDATE tls_approvals SET actor='reader' WHERE version=1",
            "DROP TRIGGER keep_tls_approval; DELETE FROM tls_approvals WHERE version=2",
            "DROP TRIGGER keep_tls_approval; DELETE FROM tls_approvals WHERE version=1;
             DELETE FROM audit_logs WHERE id=1",
        ] {
            let mut store = fixture()?;
            assert_eq!(store.approve_tls(&ADMIN, 0, &FIRST.digest), Ok(FIRST));
            assert_eq!(store.approve_tls(&ADMIN, 1, &SECOND.digest), Ok(SECOND));
            store.0.execute_batch(damage)?;
            assert!(store.approved_tls().is_err(), "{damage}");
            assert_eq!(store.review_tls(&DISABLED, false), Err(Forbidden));
            assert_eq!(store.review_tls(&VIEWER, false), Err(Storage));
            assert_eq!(store.approve_tls(&ADMIN, 2, &FIRST.digest), Err(Storage));
            assert!(store.configure_with_tls(&[], Some(SECOND)).is_err());
        }
        Ok(())
    }
}
