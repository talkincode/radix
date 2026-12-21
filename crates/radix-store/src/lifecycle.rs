//! Audited lifecycle management for local operator tokens, owners and devices.
use crate::{
    ConsoleError, ConsolePage, ConsoleRole, OperatorAuth, Paged, Store, administrator_as,
    console::{check_text, list, profile_field},
};
use rusqlite::{ErrorCode, OptionalExtension, Transaction, TransactionBehavior, params};
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsoleUser {
    pub id: String,
    pub username: String,
    pub active: bool,
    pub device_count: i64,
}

fn valid_id(value: &str, max: usize) -> Result<&str, ConsoleError> {
    if value.is_empty()
        || value.len() > max
        || value.trim() != value
        || value.chars().any(char::is_control)
    {
        return Err(ConsoleError::Invalid);
    }
    Ok(value)
}

fn valid_local_operator_id(id: &str) -> Result<&str, ConsoleError> {
    let id = valid_id(id, 128)?;
    if id.starts_with("browser/") {
        return Err(ConsoleError::Invalid);
    }
    Ok(id)
}

pub(crate) fn audit(
    tx: &Transaction<'_>,
    actor: &str,
    action: &str,
    target: &str,
    reason: &str,
) -> Result<(), ConsoleError> {
    let count = tx.execute(
        "INSERT INTO audit_logs(actor,action,target_id,reason,created_at)
         VALUES (?1,?2,?3,?4,unixepoch())",
        params![actor, action, target, reason],
    )?;
    if count != 1 {
        return Err(ConsoleError::Storage);
    }
    Ok(())
}

fn insert_local_operator(
    tx: &Transaction<'_>,
    id: &str,
    role: ConsoleRole,
    token: &[u8; 32],
) -> Result<(), ConsoleError> {
    let digest = Sha256::digest(token);
    match tx.execute(
        "INSERT INTO local_operators(id,token_hash,role,enabled)
         VALUES (?1,?2,?3,1)",
        params![id, &digest[..], role.as_str()],
    ) {
        Ok(1) => Ok(()),
        Ok(_) => Err(ConsoleError::Storage),
        Err(rusqlite::Error::SqliteFailure(err, _))
            if err.code == ErrorCode::ConstraintViolation =>
        {
            Err(ConsoleError::Conflict)
        }
        Err(err) => Err(err.into()),
    }
}

impl Store {
    /// Provision the first token-based local administrator on an initialized database.
    pub fn bootstrap_local_operator(
        &mut self,
        id: &str,
        token: &[u8; 32],
    ) -> Result<(), ConsoleError> {
        let id = valid_local_operator_id(id)?;
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let exists = tx
            .prepare(
                "SELECT 1 FROM local_operators l
                 WHERE l.enabled=1 AND l.role='admin'
                   AND NOT EXISTS (SELECT 1 FROM browser_operators b WHERE b.operator_id=l.id)
                 LIMIT 1",
            )?
            .exists([])?;
        if exists {
            return Err(ConsoleError::Conflict);
        }
        insert_local_operator(&tx, id, ConsoleRole::Admin, token)?;
        audit(&tx, "host", "local_operator_bootstrapped", id, "admin")?;
        tx.commit()?;
        Ok(())
    }

    /// Create a token-based local operator while leaving browser accounts isolated.
    pub fn create_local_operator_as(
        &mut self,
        auth: OperatorAuth<'_>,
        id: &str,
        role: ConsoleRole,
        token: &[u8; 32],
    ) -> Result<(), ConsoleError> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let actor = administrator_as(&tx, auth)?.ok_or(ConsoleError::Forbidden)?;
        let id = valid_local_operator_id(id)?;
        insert_local_operator(&tx, id, role, token)?;
        audit(&tx, &actor, "local_operator_created", id, role.as_str())?;
        tx.commit()?;
        Ok(())
    }

    /// Replace the secret token hash for an existing token-based local operator.
    pub fn rotate_local_operator_as(
        &mut self,
        auth: OperatorAuth<'_>,
        id: &str,
        token: &[u8; 32],
    ) -> Result<(), ConsoleError> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let actor = administrator_as(&tx, auth)?.ok_or(ConsoleError::Forbidden)?;
        let id = valid_local_operator_id(id)?;
        let digest = Sha256::digest(token);
        let updated = match tx.execute(
            "UPDATE local_operators SET token_hash=?2
             WHERE id=?1
               AND NOT EXISTS (SELECT 1 FROM browser_operators b WHERE b.operator_id=id)",
            params![id, &digest[..]],
        ) {
            Ok(count) => count,
            Err(rusqlite::Error::SqliteFailure(err, _))
                if err.code == ErrorCode::ConstraintViolation =>
            {
                return Err(ConsoleError::Conflict);
            }
            Err(err) => return Err(err.into()),
        };
        if updated != 1 {
            return Err(ConsoleError::Conflict);
        }
        audit(&tx, &actor, "local_operator_rotated", id, "rotated")?;
        tx.commit()?;
        Ok(())
    }

    /// Enable or disable a token-based local operator, retaining at least one admin.
    pub fn set_local_operator_enabled_as(
        &mut self,
        auth: OperatorAuth<'_>,
        id: &str,
        enabled: bool,
    ) -> Result<(), ConsoleError> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let actor = administrator_as(&tx, auth)?.ok_or(ConsoleError::Forbidden)?;
        let id = valid_local_operator_id(id)?;
        let (role, current): (String, bool) = tx
            .query_row(
                "SELECT role,enabled FROM local_operators
                 WHERE id=?1
                   AND NOT EXISTS (SELECT 1 FROM browser_operators b WHERE b.operator_id=id)",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?
            .ok_or(ConsoleError::Conflict)?;
        if current == enabled {
            return Ok(());
        }
        if !enabled && role == "admin" {
            let other = tx
                .prepare(
                    "SELECT 1 FROM local_operators l
                     WHERE l.id<>?1 AND l.enabled=1 AND l.role='admin'
                       AND NOT EXISTS (SELECT 1 FROM browser_operators b WHERE b.operator_id=l.id)
                     LIMIT 1",
                )?
                .exists([id])?;
            if !other {
                return Err(ConsoleError::Conflict);
            }
        }
        if tx.execute(
            "UPDATE local_operators SET enabled=?2 WHERE id=?1",
            params![id, enabled],
        )? != 1
        {
            return Err(ConsoleError::Storage);
        }
        let reason = if enabled { "enabled" } else { "disabled" };
        audit(&tx, &actor, "local_operator_status", id, reason)?;
        tx.commit()?;
        Ok(())
    }

    /// Create an active device owner account.
    pub fn create_user_as(
        &mut self,
        auth: OperatorAuth<'_>,
        user_id: &str,
        username: &str,
    ) -> Result<(), ConsoleError> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let actor = administrator_as(&tx, auth)?.ok_or(ConsoleError::Forbidden)?;
        let user_id = valid_id(user_id, 64)?;
        let username = valid_id(username, 128)?;
        let inserted = tx.execute(
            "INSERT INTO users(id,username,status) VALUES (?1,?2,'active') ON CONFLICT DO NOTHING",
            params![user_id, username],
        )?;
        if inserted != 1 {
            return Err(ConsoleError::Conflict);
        }
        audit(&tx, &actor, "user_created", user_id, "active")?;
        tx.commit()?;
        Ok(())
    }

    /// Disable or re-enable a device owner. Disabling blocks new grants without altering revocations.
    pub fn set_user_status_as(
        &mut self,
        auth: OperatorAuth<'_>,
        user_id: &str,
        active: bool,
    ) -> Result<(), ConsoleError> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let actor = administrator_as(&tx, auth)?.ok_or(ConsoleError::Forbidden)?;
        let user_id = valid_id(user_id, 64)?;
        let current: String = tx
            .query_row("SELECT status FROM users WHERE id=?1", [user_id], |row| {
                row.get(0)
            })
            .optional()?
            .ok_or(ConsoleError::Conflict)?;
        let next = if active { "active" } else { "disabled" };
        if current == next {
            return Ok(());
        }
        if tx.execute(
            "UPDATE users SET status=?2 WHERE id=?1",
            params![user_id, next],
        )? != 1
        {
            return Err(ConsoleError::Storage);
        }
        let action = if active {
            "user_enabled"
        } else {
            "user_disabled"
        };
        audit(&tx, &actor, action, user_id, next)?;
        tx.commit()?;
        Ok(())
    }

    /// Provision an active device with its initial VLAN policy, history v1 and optional profile.
    pub fn create_device_as(
        &mut self,
        auth: OperatorAuth<'_>,
        device_id: &str,
        user_id: &str,
        vlan: u16,
        display_name: Option<&str>,
        device_type: Option<&str>,
    ) -> Result<(), ConsoleError> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let actor = administrator_as(&tx, auth)?.ok_or(ConsoleError::Forbidden)?;
        let device_id = valid_id(device_id, 64)?;
        let user_id = valid_id(user_id, 64)?;
        if !(1..=4094).contains(&vlan) {
            return Err(ConsoleError::Invalid);
        }
        let name = display_name
            .map(|value| profile_field(value, 80))
            .transpose()?
            .flatten();
        let kind = device_type
            .map(|value| profile_field(value, 40))
            .transpose()?
            .flatten();
        let owner_active: bool = tx
            .query_row(
                "SELECT status='active' FROM users WHERE id=?1",
                [user_id],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(ConsoleError::Conflict)?;
        if !owner_active {
            return Err(ConsoleError::Conflict);
        }
        if tx.execute(
            "INSERT INTO devices(id,user_id,status) VALUES (?1,?2,'active') ON CONFLICT DO NOTHING",
            params![device_id, user_id],
        )? != 1
        {
            return Err(ConsoleError::Conflict);
        }
        if tx.execute(
            "INSERT INTO device_policies(device_id,vlan_id,policy_version) VALUES (?1,?2,1)",
            params![device_id, vlan],
        )? != 1
        {
            return Err(ConsoleError::Storage);
        }
        if tx.execute(
            "INSERT INTO policy_history(device_id,policy_version,vlan_id) VALUES (?1,1,?2)",
            params![device_id, vlan],
        )? != 1
        {
            return Err(ConsoleError::Storage);
        }
        if (name.is_some() || kind.is_some())
            && tx.execute(
                "INSERT INTO device_profiles(device_id,display_name,device_type,profile_version)
                 VALUES (?1,?2,?3,1)",
                params![device_id, name, kind],
            )? != 1
        {
            return Err(ConsoleError::Storage);
        }
        audit(
            &tx,
            &actor,
            "device_created",
            device_id,
            &format!("vlan={vlan}"),
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Reassign an existing device to a different active owner.
    /// Atomically revokes all unrevoked certificates on the device, removes unredeemed
    /// invitations for the device, preserves historical certificate bindings for audit,
    /// and updates the current owner in `devices`.
    pub fn reassign_device_as(
        &mut self,
        auth: OperatorAuth<'_>,
        device_id: &str,
        new_user_id: &str,
    ) -> Result<u64, ConsoleError> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let actor = administrator_as(&tx, auth)?.ok_or(ConsoleError::Forbidden)?;
        let device_id = valid_id(device_id, 64)?;
        let new_user_id = valid_id(new_user_id, 64)?;
        let current_user_id: String = tx
            .query_row(
                "SELECT user_id FROM devices WHERE id=?1",
                [device_id],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(ConsoleError::Conflict)?;
        if current_user_id == new_user_id {
            return Err(ConsoleError::Conflict);
        }
        let target_active: bool = tx
            .query_row(
                "SELECT status='active' FROM users WHERE id=?1",
                [new_user_id],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(ConsoleError::Conflict)?;
        if !target_active {
            return Err(ConsoleError::Conflict);
        }
        let revoked = tx.execute(
            "INSERT INTO certificate_revocations(cert_id,actor,reason,revoked_at)
             SELECT c.id,?2,'reassigned',unixepoch()
             FROM certificates c
             WHERE c.device_id=?1
               AND NOT EXISTS (SELECT 1 FROM certificate_revocations r WHERE r.cert_id=c.id)",
            params![device_id, &actor],
        )? as u64;
        tx.execute(
            "DELETE FROM enrollment_invitations
             WHERE device_id=?1
               AND NOT EXISTS (
                   SELECT 1 FROM certificate_issuances ci
                   WHERE ci.token_hash=enrollment_invitations.token_hash
               )",
            [device_id],
        )?;
        if tx.execute(
            "UPDATE devices SET user_id=?2 WHERE id=?1",
            params![device_id, new_user_id],
        )? != 1
        {
            return Err(ConsoleError::Storage);
        }
        audit(
            &tx,
            &actor,
            "device_reassigned",
            device_id,
            &format!("from={current_user_id} to={new_user_id}"),
        )?;
        tx.commit()?;
        Ok(revoked)
    }

    /// Fetch one owner record by exact ID.
    pub fn console_user_detail<'a>(
        &self,
        auth: impl Into<OperatorAuth<'a>>,
        user_id: &str,
    ) -> Result<Option<ConsoleUser>, ConsoleError> {
        let tx = self.0.unchecked_transaction()?;
        let _operator =
            crate::operators::resolve_operator(&tx, auth.into())?.ok_or(ConsoleError::Forbidden)?;
        check_text(Some(user_id))?;
        let row = tx
            .query_row(
                "SELECT u.id,u.username,u.status='active',count(d.id)
                 FROM users u LEFT JOIN devices d ON d.user_id=u.id
                 WHERE u.id=?1
                 GROUP BY u.id",
                [user_id],
                |row| {
                    Ok(ConsoleUser {
                        id: row.get(0)?,
                        username: row.get(1)?,
                        active: row.get(2)?,
                        device_count: row.get(3)?,
                    })
                },
            )
            .optional()?;
        tx.commit()?;
        Ok(row)
    }

    /// Page registered device owners for inventory management.
    pub fn console_users_page<'a>(
        &self,
        auth: impl Into<OperatorAuth<'a>>,
        query: Option<&str>,
        window: ConsolePage,
    ) -> Result<Paged<Vec<ConsoleUser>>, ConsoleError> {
        let tx = self.0.unchecked_transaction()?;
        let _operator =
            crate::operators::resolve_operator(&tx, auth.into())?.ok_or(ConsoleError::Forbidden)?;
        let (limit, offset) = window.sql()?;
        check_text(query)?;
        let rows = list(
            &tx,
            "SELECT u.id,u.username,u.status='active',count(d.id)
             FROM users u LEFT JOIN devices d ON d.user_id=u.id
             WHERE ?1 IS NULL OR instr(lower(u.id),lower(?1))>0
                OR instr(lower(u.username),lower(?1))>0
             GROUP BY u.id
             ORDER BY u.username COLLATE NOCASE,u.id LIMIT ?2 OFFSET ?3",
            params![query, limit, offset],
            |row| {
                Ok(ConsoleUser {
                    id: row.get(0)?,
                    username: row.get(1)?,
                    active: row.get(2)?,
                    device_count: row.get(3)?,
                })
            },
        )?;
        tx.commit()?;
        Ok(window.finish(rows))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;

    const ADMIN: [u8; 32] = [1; 32];
    const VIEWER: [u8; 32] = [2; 32];
    const EXTRA: [u8; 32] = [3; 32];
    const ROTATED: [u8; 32] = [4; 32];

    fn empty_store() -> rusqlite::Result<Store> {
        let mut db = Connection::open_in_memory()?;
        db.execute_batch(crate::MIGRATION_001)?;
        crate::migrate_v1(&mut db)?;
        crate::migrate_v2(&mut db)?;
        crate::migrate_v3(&mut db)?;
        crate::migrate_v4(&mut db)?;
        crate::migrate_v5(&mut db)?;
        crate::migrate_v6(&mut db)?;
        crate::migrate_v7(&mut db)?;
        crate::migrate_v8(&mut db)?;
        crate::migrate_v9(&mut db)?;
        crate::migrate_v10(&mut db)?;
        crate::migrate_v11(&mut db)?;
        crate::migrate_v12(&mut db)?;
        crate::migrate_v13(&mut db)?;
        crate::migrate_v14(&mut db)?;
        Ok(Store(db))
    }

    #[test]
    fn local_operator_lifecycle_separates_browser_accounts_and_rolls_back() {
        let mut store = empty_store().unwrap();
        // Browser admin does not block bootstrapping the first local token admin.
        store
            .bootstrap_operator("console-admin", "$argon2id$fixture-password", [9; 16])
            .unwrap();
        assert_eq!(
            store.bootstrap_local_operator("browser/admin", &ADMIN),
            Err(ConsoleError::Invalid)
        );
        store
            .bootstrap_local_operator("host-admin", &ADMIN)
            .unwrap();
        assert_eq!(
            store.bootstrap_local_operator("second-admin", &EXTRA),
            Err(ConsoleError::Conflict)
        );

        let admin = OperatorAuth::Token(&ADMIN);
        store
            .create_local_operator_as(admin, "mcp-viewer", ConsoleRole::Viewer, &VIEWER)
            .unwrap();
        let viewer = OperatorAuth::Token(&VIEWER);
        assert_eq!(
            store.create_local_operator_as(viewer, "other", ConsoleRole::Viewer, &EXTRA),
            Err(ConsoleError::Forbidden)
        );
        assert_eq!(
            store.rotate_local_operator_as(viewer, "mcp-viewer", &ROTATED),
            Err(ConsoleError::Forbidden)
        );
        assert_eq!(
            store.set_local_operator_enabled_as(viewer, "mcp-viewer", false),
            Err(ConsoleError::Forbidden)
        );
        // Cannot touch browser accounts or disable the last local token admin.
        assert_eq!(
            store.rotate_local_operator_as(admin, "browser/console-admin", &ROTATED),
            Err(ConsoleError::Invalid)
        );
        assert_eq!(
            store.set_local_operator_enabled_as(admin, "host-admin", false),
            Err(ConsoleError::Conflict)
        );

        // Audit failure rolls back rotation and keeps old viewer token working.
        store
            .0
            .execute_batch(
                "CREATE TEMP TRIGGER fail_op_audit BEFORE INSERT ON audit_logs
                 WHEN NEW.action='local_operator_rotated'
                 BEGIN SELECT RAISE(ABORT, 'audit full'); END;",
            )
            .unwrap();
        assert_eq!(
            store.rotate_local_operator_as(admin, "mcp-viewer", &ROTATED),
            Err(ConsoleError::Storage)
        );
        assert!(store.console_operator(&VIEWER).is_ok());
        store.0.execute_batch("DROP TRIGGER fail_op_audit").unwrap();

        store
            .rotate_local_operator_as(admin, "mcp-viewer", &ROTATED)
            .unwrap();
        assert_eq!(
            store.console_operator(&VIEWER),
            Err(ConsoleError::Forbidden)
        );
        assert!(store.console_operator(&ROTATED).is_ok());

        store
            .set_local_operator_enabled_as(admin, "mcp-viewer", false)
            .unwrap();
        assert_eq!(
            store.console_operator(&ROTATED),
            Err(ConsoleError::Forbidden)
        );
    }

    #[test]
    fn user_and_device_provisioning_commits_initial_policy_history_and_rolls_back() {
        let mut store = empty_store().unwrap();
        store
            .bootstrap_local_operator("host-admin", &ADMIN)
            .unwrap();
        let admin = OperatorAuth::Token(&ADMIN);
        store
            .create_local_operator_as(admin, "viewer", ConsoleRole::Viewer, &VIEWER)
            .unwrap();
        let viewer = OperatorAuth::Token(&VIEWER);

        assert_eq!(
            store.create_user_as(viewer, "u1", "Alice"),
            Err(ConsoleError::Forbidden)
        );
        store.create_user_as(admin, "u1", "Alice").unwrap();
        assert_eq!(
            store.create_user_as(admin, "u1", "Alice 2"),
            Err(ConsoleError::Conflict)
        );
        assert_eq!(
            store.create_user_as(admin, "u2", "Alice"),
            Err(ConsoleError::Conflict)
        );
        assert_eq!(
            store.create_device_as(viewer, "d1", "u1", 10, None, None),
            Err(ConsoleError::Forbidden)
        );
        assert_eq!(
            store.create_device_as(admin, "d1", "u1", 0, None, None),
            Err(ConsoleError::Invalid)
        );

        // Failed audit rolls back device, policy, history and profile together.
        store
            .0
            .execute_batch(
                "CREATE TEMP TRIGGER fail_dev_audit BEFORE INSERT ON audit_logs
                 WHEN NEW.action='device_created'
                 BEGIN SELECT RAISE(ABORT, 'audit full'); END;",
            )
            .unwrap();
        assert_eq!(
            store.create_device_as(admin, "d1", "u1", 10, Some("Laptop"), Some("Workstation")),
            Err(ConsoleError::Storage)
        );
        assert!(
            store
                .console_devices(&ADMIN, None, Some("d1"), 1)
                .unwrap()
                .is_empty()
        );
        store
            .0
            .execute_batch("DROP TRIGGER fail_dev_audit")
            .unwrap();

        store
            .create_device_as(admin, "d1", "u1", 10, Some("Laptop"), Some("Workstation"))
            .unwrap();
        let dev = &store.console_devices(&ADMIN, None, Some("d1"), 1).unwrap()[0];
        assert_eq!(dev.vlan, Some(10));
        assert_eq!(dev.policy_version, Some(1));
        assert_eq!(dev.display_name.as_deref(), Some("Laptop"));
        assert_eq!(dev.device_type.as_deref(), Some("Workstation"));
        assert_eq!(dev.profile_version, 1);
        let policy = store.console_policy(&ADMIN, "d1", 10).unwrap();
        assert_eq!(policy.current.version, 1);
        assert_eq!(policy.history.len(), 1);

        store.set_user_status_as(admin, "u1", false).unwrap();
        assert_eq!(
            store.create_device_as(admin, "d2", "u1", 20, None, None),
            Err(ConsoleError::Conflict)
        );
        let users = store
            .console_users_page(viewer, None, ConsolePage::first(10))
            .unwrap();
        assert_eq!(users.data.len(), 1);
        assert!(!users.data[0].active);
        assert_eq!(users.data[0].device_count, 1);
    }
}
