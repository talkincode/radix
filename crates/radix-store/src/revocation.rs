//! Local revocation commits the denial and queues work for later enforcement.
use crate::{OperatorCapability, Store, operator_with_capability};
use rusqlite::{OptionalExtension, TransactionBehavior, params};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevocationReason {
    Lost,
    Compromised,
    Retired,
}

impl RevocationReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::Lost => "lost",
            Self::Compromised => "compromised",
            Self::Retired => "retired",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Revocation {
    /// The device status or at least one certificate changed in this transaction.
    pub changed: bool,
    /// Newly revoked certificates only. A repeated request normally returns zero.
    pub revoked_certificates: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevokeError {
    Forbidden,
    NotFound,
    Storage,
}

impl From<rusqlite::Error> for RevokeError {
    fn from(_: rusqlite::Error) -> Self {
        Self::Storage
    }
}

impl Store {
    /// Disable one device and revoke every credential bound to it across issuers.
    /// Existing sessions remain evidence until accounting confirms their closure.
    pub fn revoke_device(
        &mut self,
        token: &[u8; 32],
        device_id: &str,
        reason: RevocationReason,
    ) -> Result<Revocation, RevokeError> {
        self.revoke_device_as(crate::OperatorAuth::Token(token), device_id, reason)
    }

    pub fn revoke_device_as(
        &mut self,
        auth: crate::OperatorAuth<'_>,
        device_id: &str,
        reason: RevocationReason,
    ) -> Result<Revocation, RevokeError> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let actor = operator_with_capability(&tx, auth, OperatorCapability::RevokeDevice)?
            .ok_or(RevokeError::Forbidden)?;
        let (active, pending): (bool, usize) = tx
            .query_row(
                "SELECT d.status='active', (
                    SELECT count(*) FROM certificates c
                    LEFT JOIN certificate_revocations r ON r.cert_id=c.id
                    WHERE c.device_id=d.id AND r.cert_id IS NULL
                 ) FROM devices d WHERE d.id=?1",
                [device_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?
            .ok_or(RevokeError::NotFound)?;

        let reason = reason.as_str();
        let (now, last_audit): (i64, i64) = tx.query_row(
            "SELECT unixepoch(),coalesce(max(id),0) FROM audit_logs",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        if active {
            let disabled = tx.execute(
                "UPDATE devices SET status='disabled' WHERE id=?1 AND status='active'",
                [device_id],
            )?;
            let audited = tx.execute(
                "INSERT INTO audit_logs(actor,action,target_id,reason,created_at)
                 VALUES (?1,'device_disabled',?2,?3,?4)",
                params![actor, device_id, reason, now],
            )?;
            if disabled != 1 || audited != 1 {
                return Err(RevokeError::Storage);
            }
        }
        if pending > 0 {
            let inserted = tx.execute(
                "INSERT INTO certificate_revocations(cert_id,actor,reason,revoked_at)
                 SELECT c.id,?2,?3,?4 FROM certificates c
                 LEFT JOIN certificate_revocations r ON r.cert_id=c.id
                 WHERE c.device_id=?1 AND r.cert_id IS NULL",
                params![device_id, actor, reason, now],
            )?;
            // Only fresh audit entries can prove that queue_revocation ran.
            // Previously processed certificates may no longer have outbox rows.
            let verified: usize = tx.query_row(
                "SELECT count(DISTINCT r.cert_id) FROM audit_logs a
                 JOIN certificate_revocations r ON r.cert_id=a.target_id
                 JOIN certificates c ON c.id=r.cert_id
                 JOIN revocation_outbox o ON o.cert_id=r.cert_id
                 WHERE a.id>?1 AND a.action='certificate_revoked' AND c.device_id=?2
                   AND r.actor=?3 AND r.reason=?4 AND r.revoked_at=?5
                   AND a.actor=r.actor AND a.reason=r.reason
                   AND a.created_at=r.revoked_at AND o.queued_at=r.revoked_at",
                params![last_audit, device_id, actor, reason, now],
                |row| row.get(0),
            )?;
            if inserted != pending || verified != pending {
                return Err(RevokeError::Storage);
            }
        }
        tx.commit()?;
        Ok(Revocation {
            changed: active || pending > 0,
            revoked_certificates: pending,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;
    use sha2::{Digest, Sha256};

    const ADMIN: [u8; 32] = [1; 32];

    fn fixture() -> rusqlite::Result<Store> {
        let mut db = Connection::open_in_memory()?;
        db.execute_batch(crate::MIGRATION_001)?;
        crate::migrate_v1(&mut db)?;
        crate::migrate_v2(&mut db)?;
        crate::migrate_v3(&mut db)?;
        crate::migrate_v4(&mut db)?;
        for (actor, token, role, enabled) in [
            ("operator", ADMIN, "admin", true),
            ("reader", [2; 32], "viewer", true),
            ("former", [3; 32], "admin", false),
        ] {
            db.execute(
                "INSERT INTO local_operators(id,token_hash,role,enabled) VALUES (?1,?2,?3,?4)",
                params![actor, &Sha256::digest(token)[..], role, enabled],
            )?;
        }
        db.execute_batch(
            "INSERT INTO nas_devices VALUES ('n',1);
             INSERT INTO users VALUES ('u','user','active');
             INSERT INTO devices VALUES ('a','u','active'),('b','u','active'),('empty','u','active');
             INSERT INTO certificates VALUES
               ('a-old','old',x'01','u','a',1,100),
               ('a-new','new',x'01','u','a',1,unixepoch()+3600),
               ('a-prior','old',x'02','u','a',1,100),
               ('b-only','new',x'02','u','b',1,unixepoch()+3600);
             INSERT INTO grants VALUES ('grant','n','a-new','legacy',1,10,5);
             INSERT INTO online_sessions VALUES ('n','s','grant',5);
             INSERT INTO certificate_revocations VALUES ('a-prior','original','lost',7);
             DELETE FROM revocation_outbox WHERE cert_id='a-prior';",
        )?;
        Ok(Store(db))
    }

    #[test]
    fn permissions_precede_target_lookup() -> rusqlite::Result<()> {
        let mut store = fixture()?;
        let before = store.0.total_changes();
        for token in [[2; 32], [3; 32], [4; 32]] {
            for target in ["a", "absent"] {
                assert_eq!(
                    store.revoke_device(&token, target, RevocationReason::Lost),
                    Err(RevokeError::Forbidden)
                );
            }
        }
        assert_eq!(
            store.revoke_device(&ADMIN, "absent", RevocationReason::Lost),
            Err(RevokeError::NotFound)
        );
        assert_eq!(store.0.total_changes(), before);
        Ok(())
    }

    #[test]
    fn revoke_across_issuers_once_without_claiming_disconnection() -> rusqlite::Result<()> {
        let mut store = fixture()?;
        assert_eq!(
            store.revoke_device(&ADMIN, "a", RevocationReason::Compromised),
            Ok(Revocation {
                changed: true,
                revoked_certificates: 2
            })
        );
        let before = store.0.total_changes();
        assert_eq!(
            store.revoke_device(&ADMIN, "a", RevocationReason::Retired),
            Ok(Revocation {
                changed: false,
                revoked_certificates: 0
            })
        );
        assert_eq!(store.0.total_changes(), before);
        for sql in [
            "SELECT 1 FROM devices WHERE id='a' AND status='disabled'",
            "SELECT 1 FROM devices WHERE id='b' AND status='active'",
            "SELECT 1 FROM online_sessions WHERE nas_id='n' AND grant_id='grant'",
            "SELECT 1 FROM certificate_revocations WHERE cert_id='a-prior' AND actor='original' AND revoked_at=7",
            "SELECT 1 FROM audit_logs WHERE actor='operator' AND reason='compromised'
               AND target_id='a' AND action='device_disabled'",
            "SELECT count(*)=4 FROM audit_logs",
            "SELECT count(*)=2 FROM revocation_outbox",
            "SELECT count(*)=2 FROM certificate_revocations WHERE actor='operator'
               AND reason='compromised' AND cert_id IN ('a-old','a-new')",
            "SELECT count(*)=0 FROM certificate_revocations WHERE cert_id='b-only'",
        ] {
            assert!(
                store.0.query_row(sql, [], |row| row.get::<_, bool>(0))?,
                "{sql}"
            );
        }
        Ok(())
    }

    #[test]
    fn missing_trigger_effect_rolls_back_every_change_and_allows_retry() -> rusqlite::Result<()> {
        let mut store = fixture()?;
        store.0.execute_batch(
            "CREATE TEMP TRIGGER skip_queue BEFORE INSERT ON revocation_outbox
             WHEN NEW.cert_id='a-old' BEGIN SELECT RAISE(IGNORE); END;",
        )?;
        assert_eq!(
            store.revoke_device(&ADMIN, "a", RevocationReason::Lost),
            Err(RevokeError::Storage)
        );
        assert!(
            store
                .0
                .prepare(
                    "SELECT 1 FROM devices WHERE id='a' AND status='active'
               AND (SELECT count(*) FROM audit_logs)=1
               AND (SELECT count(*) FROM certificate_revocations)=1
               AND NOT EXISTS (SELECT 1 FROM revocation_outbox)"
                )?
                .exists([])?
        );
        store.0.execute_batch("DROP TRIGGER skip_queue;")?;
        assert_eq!(
            store.revoke_device(&ADMIN, "a", RevocationReason::Lost),
            Ok(Revocation {
                changed: true,
                revoked_certificates: 2
            })
        );
        Ok(())
    }

    #[test]
    fn disabled_device_and_missing_credentials_are_independent() -> rusqlite::Result<()> {
        let mut store = fixture()?;
        store
            .0
            .execute("UPDATE devices SET status='disabled' WHERE id='b'", [])?;
        assert_eq!(
            store.revoke_device(&ADMIN, "b", RevocationReason::Retired),
            Ok(Revocation {
                changed: true,
                revoked_certificates: 1
            })
        );
        assert_eq!(
            store.revoke_device(&ADMIN, "empty", RevocationReason::Retired),
            Ok(Revocation {
                changed: true,
                revoked_certificates: 0
            })
        );
        assert_eq!(
            store.0.query_row(
                "SELECT target_id FROM audit_logs WHERE action='device_disabled'",
                [],
                |row| row.get::<_, String>(0)
            )?,
            "empty"
        );
        Ok(())
    }
}
