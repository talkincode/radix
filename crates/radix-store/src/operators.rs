//! Trusted browser principals, local account management and credential persistence.
use crate::{
    ConsoleError, ConsolePage, ConsoleRole, OperatorAccess, OperatorLevel, Paged, Store,
    administrator_as,
};
use rusqlite::{Connection, OptionalExtension, Row, Transaction, TransactionBehavior, params};
use sha2::{Digest, Sha256};

type Result<T> = std::result::Result<T, ConsoleError>;

const MAX_PASSKEYS: usize = 8;
const ACCOUNT_FIELDS: &str = "l.id,b.username,l.role='admin',l.enabled,b.revision,
                             b.user_handle,b.must_change_password,b.access_level,b.capabilities";
const ACCOUNT_JOIN: &str = "FROM browser_operators b JOIN local_operators l ON l.id=b.operator_id";

/// Trusted caller proof. The Browser variant must only be constructed after
/// verifying a server-owned browser session for this account and revision.
#[derive(Clone, Copy)]
pub enum OperatorAuth<'a> {
    Token(&'a [u8; 32]),
    Browser { id: &'a str, revision: i64 },
}

impl<'a> From<&'a [u8; 32]> for OperatorAuth<'a> {
    fn from(token: &'a [u8; 32]) -> Self {
        Self::Token(token)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperatorAccount {
    pub id: String,
    pub username: String,
    pub role: ConsoleRole,
    pub access: OperatorAccess,
    pub enabled: bool,
    pub revision: i64,
    pub user_handle: [u8; 16],
    pub must_change_password: bool,
}

pub struct OperatorLogin {
    pub account: OperatorAccount,
    pub password_hash: String,
}

pub struct OperatorPasskey {
    pub id: Vec<u8>,
    pub label: String,
    /// Opaque public WebAuthn credential material serialized by the verifier.
    pub material: String,
    pub created_at: i64,
}

pub struct PasskeyUpdate<'a> {
    pub id: &'a [u8],
    pub previous: &'a str,
    pub material: &'a str,
}

/// Normalize the same way at account creation, login and rate limiting.
/// ASCII case is folded. Whitespace and confusable Unicode are rejected.
pub fn normalize_operator_username(username: &str) -> Option<String> {
    let name = username.to_ascii_lowercase();
    ((3..=64).contains(&name.len())
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')))
    .then_some(name)
}

fn role(admin: bool) -> ConsoleRole {
    if admin {
        ConsoleRole::Admin
    } else {
        ConsoleRole::Viewer
    }
}

pub(crate) struct ResolvedOperator {
    pub(crate) id: String,
    pub(crate) role: ConsoleRole,
    pub(crate) access: OperatorAccess,
}

pub(crate) fn resolve_operator(
    db: &Connection,
    auth: OperatorAuth<'_>,
) -> rusqlite::Result<Option<ResolvedOperator>> {
    match auth {
        OperatorAuth::Token(token) => db
            .query_row(
                "SELECT id,role='admin' FROM local_operators
                 WHERE token_hash=?1 AND enabled=1",
                [&Sha256::digest(token)[..]],
                |row| {
                    let role = role(row.get(1)?);
                    Ok(ResolvedOperator {
                        id: row.get(0)?,
                        role,
                        access: OperatorAccess::standard(role.into()),
                    })
                },
            )
            .optional(),
        OperatorAuth::Browser { id, revision } => db
            .query_row(
                "SELECT l.id,l.role='admin',b.access_level,b.capabilities FROM local_operators l
                 JOIN browser_operators b ON b.operator_id=l.id
                 WHERE l.id=?1 AND l.enabled=1 AND b.revision=?2 AND b.must_change_password=0",
                params![id, revision],
                |row| {
                    let role = role(row.get(1)?);
                    Ok(ResolvedOperator {
                        id: row.get(0)?,
                        role,
                        access: OperatorAccess::from_storage(
                            &row.get::<_, String>(2)?,
                            row.get(3)?,
                            role,
                        )?,
                    })
                },
            )
            .optional(),
    }
}

fn account_row(row: &Row<'_>) -> rusqlite::Result<OperatorAccount> {
    let role = role(row.get(2)?);
    Ok(OperatorAccount {
        id: row.get(0)?,
        username: row.get(1)?,
        role,
        access: OperatorAccess::from_storage(&row.get::<_, String>(7)?, row.get(8)?, role)?,
        enabled: row.get(3)?,
        revision: row.get(4)?,
        user_handle: row.get(5)?,
        must_change_password: row.get(6)?,
    })
}

fn account(db: &Connection, id: &str) -> Result<OperatorAccount> {
    db.query_row(
        &format!("SELECT {ACCOUNT_FIELDS} {ACCOUNT_JOIN} WHERE l.id=?1"),
        [id],
        account_row,
    )
    .optional()?
    .ok_or(ConsoleError::Conflict)
}

fn own_account(db: &Connection, auth: OperatorAuth<'_>) -> Result<OperatorAccount> {
    let OperatorAuth::Browser { id, revision } = auth else {
        return Err(ConsoleError::Forbidden);
    };
    let current = account(db, id).map_err(|error| match error {
        ConsoleError::Conflict => ConsoleError::Forbidden,
        other => other,
    })?;
    if !current.enabled || current.revision != revision {
        return Err(ConsoleError::Forbidden);
    }
    Ok(current)
}

fn reset_target(
    tx: &Transaction<'_>,
    auth: OperatorAuth<'_>,
    id: &str,
    expected_revision: i64,
) -> Result<(String, OperatorAccount)> {
    let actor = administrator_as(tx, auth)?.ok_or(ConsoleError::Forbidden)?;
    if actor == id {
        return Err(ConsoleError::Forbidden);
    }
    let target = account(tx, id)?;
    if target.revision != expected_revision {
        return Err(ConsoleError::Conflict);
    }
    Ok((actor, target))
}

fn require_hash(hash: &str) -> Result<()> {
    if !hash.starts_with("$argon2id$")
        || !(24..=512).contains(&hash.len())
        || !hash.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(ConsoleError::Invalid);
    }
    Ok(())
}

fn exactly_one(changed: usize) -> Result<()> {
    if changed != 1 {
        return Err(ConsoleError::Storage);
    }
    Ok(())
}

fn audit(
    tx: &Transaction<'_>,
    actor: &str,
    action: &str,
    target: &str,
    reason: &str,
) -> Result<()> {
    exactly_one(tx.execute(
        "INSERT INTO audit_logs(actor,action,target_id,reason,created_at)
         VALUES (?1,?2,?3,?4,unixepoch())",
        params![actor, action, target, reason],
    )?)
}

fn access_reason(access: OperatorAccess, enabled: bool) -> String {
    let capabilities = access
        .capabilities()
        .map(|capability| capability.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "{} {} ({})",
        access.level().as_str(),
        if enabled { "enabled" } else { "disabled" },
        if capabilities.is_empty() {
            "no assigned capabilities"
        } else {
            &capabilities
        },
    )
}

fn insert_account(
    tx: &Transaction<'_>,
    username: &str,
    password_hash: &str,
    user_handle: [u8; 16],
    access: OperatorAccess,
    must_change_password: bool,
) -> Result<OperatorAccount> {
    let username = normalize_operator_username(username).ok_or(ConsoleError::Invalid)?;
    require_hash(password_hash)?;
    let id = format!("browser/{username}");
    // Match the historical non-null token digest field with a random
    // placeholder. No API token is produced by browser account provisioning.
    let inserted = tx.execute(
        "INSERT INTO local_operators(id,token_hash,role,enabled)
         VALUES (?1,randomblob(32),?2,1) ON CONFLICT(id) DO NOTHING",
        params![id, access.level().legacy_role().as_str()],
    )?;
    if inserted != 1 {
        return Err(ConsoleError::Conflict);
    }
    let inserted = tx.execute(
        "INSERT INTO browser_operators(operator_id,username,password_hash,user_handle,
                                       must_change_password,access_level,capabilities)
         VALUES (?1,?2,?3,?4,?5,?6,?7) ON CONFLICT DO NOTHING",
        params![
            id,
            username,
            password_hash,
            &user_handle[..],
            must_change_password,
            access.level().as_str(),
            access.mask()
        ],
    )?;
    if inserted != 1 {
        return Err(ConsoleError::Conflict);
    }
    account(tx, &id)
}

fn has_enabled_admin(db: &Connection) -> rusqlite::Result<bool> {
    db.prepare(
        "SELECT 1 FROM local_operators l JOIN browser_operators b ON b.operator_id=l.id
         WHERE l.enabled=1 AND l.role='admin' AND b.access_level='admin' LIMIT 1",
    )?
    .exists([])
}

fn change_password(
    tx: &Transaction<'_>,
    id: &str,
    hash: &str,
    temporary: bool,
    reset_passkeys: bool,
) -> Result<()> {
    require_hash(hash)?;
    exactly_one(tx.execute(
        "UPDATE browser_operators SET password_hash=?1,must_change_password=?2,
         revision=revision+1 WHERE operator_id=?3",
        params![hash, temporary, id],
    )?)?;
    if reset_passkeys {
        tx.execute("DELETE FROM operator_passkeys WHERE operator_id=?1", [id])?;
        if tx
            .prepare("SELECT 1 FROM operator_passkeys WHERE operator_id=?1")?
            .exists([id])?
        {
            return Err(ConsoleError::Storage);
        }
    }
    Ok(())
}

fn require_key(id: &[u8], material: &str) -> Result<()> {
    if !(1..=1024).contains(&id.len())
        || !(1..=32768).contains(&material.len())
        || material.as_bytes().contains(&0)
    {
        return Err(ConsoleError::Invalid);
    }
    Ok(())
}

impl Store {
    /// Trusted authentication lookup. Perform actual password verification
    /// and rate limiting in the server before asking to confirm login.
    pub fn operator_login(&self, username: &str) -> Result<Option<OperatorLogin>> {
        let Some(username) = normalize_operator_username(username) else {
            return Ok(None);
        };
        Ok(self
            .0
            .query_row(
                &format!(
                    "SELECT {ACCOUNT_FIELDS},b.password_hash {ACCOUNT_JOIN} WHERE b.username=?1"
                ),
                [username],
                |row| {
                    Ok(OperatorLogin {
                        account: account_row(row)?,
                        password_hash: row.get(9)?,
                    })
                },
            )
            .optional()?)
    }

    /// Read the currently authenticated browser's state for the account page
    /// or the mandatory password change gate.
    pub fn operator_account(&self, auth: OperatorAuth<'_>) -> Result<OperatorAccount> {
        let tx = self.0.unchecked_transaction()?;
        let current = own_account(&tx, auth)?;
        tx.commit()?;
        Ok(current)
    }

    pub fn list_operators(
        &self,
        auth: OperatorAuth<'_>,
        limit: u16,
    ) -> Result<Vec<OperatorAccount>> {
        Ok(self
            .list_operators_page(auth, ConsolePage::first(limit))?
            .data)
    }

    pub fn list_operators_page(
        &self,
        auth: OperatorAuth<'_>,
        window: ConsolePage,
    ) -> Result<Paged<Vec<OperatorAccount>>> {
        let tx = self.0.unchecked_transaction()?;
        administrator_as(&tx, auth)?.ok_or(ConsoleError::Forbidden)?;
        let (limit, offset) = window.sql()?;
        let rows: Vec<_> = {
            let mut statement = tx.prepare(&format!(
                "SELECT {ACCOUNT_FIELDS} {ACCOUNT_JOIN} ORDER BY b.username LIMIT ?1 OFFSET ?2"
            ))?;
            statement
                .query_map(params![limit, offset], account_row)?
                .collect::<rusqlite::Result<_>>()?
        };
        tx.commit()?;
        Ok(window.finish(rows))
    }

    /// Read the current target of an administrator's password reset.
    pub fn operator_reset_target(
        &self,
        auth: OperatorAuth<'_>,
        id: &str,
        expected_revision: i64,
    ) -> Result<OperatorAccount> {
        let tx = self.0.unchecked_transaction()?;
        let (_, current) = reset_target(&tx, auth, id, expected_revision)?;
        tx.commit()?;
        Ok(current)
    }

    /// Create the first browser operator with privileged local store access.
    pub fn bootstrap_operator(
        &mut self,
        username: &str,
        password_hash: &str,
        user_handle: [u8; 16],
    ) -> Result<OperatorAccount> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if tx
            .prepare("SELECT 1 FROM browser_operators LIMIT 1")?
            .exists([])?
        {
            return Err(ConsoleError::Conflict);
        }
        let current = insert_account(
            &tx,
            username,
            password_hash,
            user_handle,
            OperatorAccess::standard(OperatorLevel::Admin),
            false,
        )?;
        audit(
            &tx,
            &current.id,
            "operator_bootstrapped",
            &current.id,
            "local console bootstrap",
        )?;
        tx.commit()?;
        Ok(current)
    }

    /// Recover an existing browser administrator from trusted local host
    /// access. Revoke its previous sessions and registered credentials.
    pub fn recover_operator(
        &mut self,
        username: &str,
        password_hash: &str,
    ) -> Result<OperatorAccount> {
        let username = normalize_operator_username(username).ok_or(ConsoleError::Invalid)?;
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let id: String = tx
            .query_row(
                "SELECT l.id FROM local_operators l JOIN browser_operators b ON b.operator_id=l.id
             WHERE b.username=?1 AND l.role='admin' AND b.access_level='admin'",
                [username],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(ConsoleError::Conflict)?;
        change_password(&tx, &id, password_hash, false, true)?;
        exactly_one(tx.execute("UPDATE local_operators SET enabled=1 WHERE id=?1", [&id])?)?;
        audit(
            &tx,
            &id,
            "operator_recovered",
            &id,
            "local console recovery",
        )?;
        let current = account(&tx, &id)?;
        tx.commit()?;
        Ok(current)
    }

    pub fn create_operator(
        &mut self,
        auth: OperatorAuth<'_>,
        username: &str,
        password_hash: &str,
        user_handle: [u8; 16],
        role: ConsoleRole,
    ) -> Result<OperatorAccount> {
        self.create_operator_with_access(
            auth,
            username,
            password_hash,
            user_handle,
            OperatorAccess::standard(role.into()),
        )
    }

    pub fn create_operator_with_access(
        &mut self,
        auth: OperatorAuth<'_>,
        username: &str,
        password_hash: &str,
        user_handle: [u8; 16],
        access: OperatorAccess,
    ) -> Result<OperatorAccount> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let actor = administrator_as(&tx, auth)?.ok_or(ConsoleError::Forbidden)?;
        if access.level() != OperatorLevel::Admin && !has_enabled_admin(&tx)? {
            return Err(ConsoleError::Conflict);
        }
        let current = insert_account(&tx, username, password_hash, user_handle, access, true)?;
        audit(
            &tx,
            &actor,
            "operator_created",
            &current.id,
            &access_reason(access, true),
        )?;
        tx.commit()?;
        Ok(current)
    }

    pub fn set_operator_access(
        &mut self,
        auth: OperatorAuth<'_>,
        id: &str,
        expected_revision: i64,
        role: ConsoleRole,
        enabled: bool,
    ) -> Result<OperatorAccount> {
        self.set_operator_access_profile(
            auth,
            id,
            expected_revision,
            OperatorAccess::standard(role.into()),
            enabled,
        )
    }

    pub fn set_operator_access_profile(
        &mut self,
        auth: OperatorAuth<'_>,
        id: &str,
        expected_revision: i64,
        access: OperatorAccess,
        enabled: bool,
    ) -> Result<OperatorAccount> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let actor = administrator_as(&tx, auth)?.ok_or(ConsoleError::Forbidden)?;
        if actor == id {
            return Err(ConsoleError::Forbidden);
        }
        let previous = account(&tx, id)?;
        if previous.revision != expected_revision {
            return Err(ConsoleError::Conflict);
        }
        if previous.access == access && previous.enabled == enabled {
            return Ok(previous);
        }
        exactly_one(tx.execute(
            "UPDATE local_operators SET role=?1,enabled=?2 WHERE id=?3",
            params![access.level().legacy_role().as_str(), enabled, id],
        )?)?;
        exactly_one(tx.execute(
            "UPDATE browser_operators SET access_level=?1,capabilities=?2,revision=revision+1
             WHERE operator_id=?3",
            params![access.level().as_str(), access.mask(), id],
        )?)?;
        if !has_enabled_admin(&tx)? {
            return Err(ConsoleError::Conflict);
        }
        audit(
            &tx,
            &actor,
            "operator_access_changed",
            id,
            &access_reason(access, enabled),
        )?;
        let current = account(&tx, id)?;
        tx.commit()?;
        Ok(current)
    }

    pub fn reset_operator_password(
        &mut self,
        auth: OperatorAuth<'_>,
        id: &str,
        expected_revision: i64,
        hash: &str,
    ) -> Result<OperatorAccount> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (actor, _) = reset_target(&tx, auth, id, expected_revision)?;
        change_password(&tx, id, hash, true, true)?;
        audit(
            &tx,
            &actor,
            "operator_password_reset",
            id,
            "temporary password and passkey revocation",
        )?;
        let current = account(&tx, id)?;
        tx.commit()?;
        Ok(current)
    }

    pub fn change_operator_password(
        &mut self,
        auth: OperatorAuth<'_>,
        hash: &str,
    ) -> Result<OperatorAccount> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current = own_account(&tx, auth)?;
        change_password(&tx, &current.id, hash, false, false)?;
        audit(
            &tx,
            &current.id,
            "operator_password_changed",
            &current.id,
            "operator password",
        )?;
        let updated = account(&tx, &current.id)?;
        tx.commit()?;
        Ok(updated)
    }

    /// Trusted authentication/UI projection for one operator ID. The caller
    /// must scope the ID to either the verified session or the login lookup.
    pub fn operator_passkeys(&self, id: &str) -> Result<Vec<OperatorPasskey>> {
        let mut statement = self.0.prepare(
            "SELECT id,label,material,created_at FROM operator_passkeys
             WHERE operator_id=?1 ORDER BY created_at,id LIMIT ?2",
        )?;
        Ok(statement
            .query_map(params![id, MAX_PASSKEYS], |row| {
                Ok(OperatorPasskey {
                    id: row.get(0)?,
                    label: row.get(1)?,
                    material: row.get(2)?,
                    created_at: row.get(3)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn add_operator_passkey(
        &mut self,
        auth: OperatorAuth<'_>,
        id: &[u8],
        label: &str,
        material: &str,
    ) -> Result<OperatorAccount> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current = own_account(&tx, auth)?;
        if current.must_change_password {
            return Err(ConsoleError::Forbidden);
        }
        require_key(id, material)?;
        let label = label.trim();
        if !(1..=80).contains(&label.chars().count()) || label.chars().any(char::is_control) {
            return Err(ConsoleError::Invalid);
        }
        let count: usize = tx.query_row(
            "SELECT count(*) FROM operator_passkeys WHERE operator_id=?1",
            [&current.id],
            |row| row.get(0),
        )?;
        if count >= MAX_PASSKEYS {
            return Err(ConsoleError::Conflict);
        }
        if tx.execute(
            "INSERT INTO operator_passkeys(id,operator_id,label,material,created_at)
             VALUES (?1,?2,?3,?4,unixepoch()) ON CONFLICT(id) DO NOTHING",
            params![id, current.id, label, material],
        )? != 1
        {
            return Err(ConsoleError::Conflict);
        }
        let updated = passkey_changed(&tx, &current.id, "operator_passkey_added")?;
        tx.commit()?;
        Ok(updated)
    }

    pub fn remove_operator_passkey(
        &mut self,
        auth: OperatorAuth<'_>,
        id: &[u8],
    ) -> Result<OperatorAccount> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current = own_account(&tx, auth)?;
        if current.must_change_password {
            return Err(ConsoleError::Forbidden);
        }
        if !(1..=1024).contains(&id.len()) {
            return Err(ConsoleError::Invalid);
        }
        if tx.execute(
            "DELETE FROM operator_passkeys WHERE id=?1 AND operator_id=?2",
            params![id, current.id],
        )? != 1
        {
            return Err(ConsoleError::Conflict);
        }
        let updated = passkey_changed(&tx, &current.id, "operator_passkey_removed")?;
        tx.commit()?;
        Ok(updated)
    }

    /// Call only after verifying a password or WebAuthn proof. A concurrent
    /// role, status or credential change invalidates the prior proof.
    pub fn confirm_operator_login(
        &mut self,
        id: &str,
        revision: i64,
        passkey: Option<PasskeyUpdate<'_>>,
    ) -> Result<OperatorAccount> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current = own_account(&tx, OperatorAuth::Browser { id, revision })?;
        let method = if let Some(update) = passkey {
            if current.must_change_password {
                return Err(ConsoleError::Forbidden);
            }
            require_key(update.id, update.material)?;
            if tx.execute(
                "UPDATE operator_passkeys SET material=?1 WHERE id=?2 AND operator_id=?3 AND material=?4",
                params![update.material, update.id, id, update.previous],
            )? != 1 {
                return Err(ConsoleError::Forbidden);
            }
            "passkey"
        } else {
            "password"
        };
        audit(&tx, id, "operator_signed_in", id, method)?;
        tx.commit()?;
        Ok(current)
    }
}

fn passkey_changed(
    tx: &Transaction<'_>,
    id: &str,
    action: &'static str,
) -> Result<OperatorAccount> {
    exactly_one(tx.execute(
        "UPDATE browser_operators SET revision=revision+1 WHERE operator_id=?1",
        [id],
    )?)?;
    audit(tx, id, action, id, "operator passkey")?;
    account(tx, id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PolicyAction;

    const HASH: &str = "$argon2id$v=19$m=65536,t=3,p=1$example$first_value";
    const OTHER_HASH: &str = "$argon2id$v=19$m=65536,t=3,p=1$example$second_value";
    const LEGACY: [u8; 32] = [7; 32];

    fn fixture() -> Store {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(crate::MIGRATION_001).unwrap();
        crate::migrate_v1(&mut db).unwrap();
        crate::migrate_v2(&mut db).unwrap();
        crate::migrate_v3(&mut db).unwrap();
        crate::migrate_v4(&mut db).unwrap();
        crate::migrate_v5(&mut db).unwrap();
        crate::migrate_v6(&mut db).unwrap();
        crate::migrate_v7(&mut db).unwrap();
        crate::migrate_v8(&mut db).unwrap();
        crate::migrate_v9(&mut db).unwrap();
        crate::migrate_v10(&mut db).unwrap();
        crate::migrate_v11(&mut db).unwrap();
        crate::migrate_v12(&mut db).unwrap();
        crate::migrate_v13(&mut db).unwrap();
        crate::migrate_v14(&mut db).unwrap();
        crate::migrate_v15(&mut db).unwrap();
        crate::migrate_v16(&mut db).unwrap();
        db.execute(
            "INSERT INTO local_operators VALUES ('legacy',?1,'admin',1)",
            [&Sha256::digest(LEGACY)[..]],
        )
        .unwrap();
        db.execute_batch(
            "INSERT INTO users VALUES ('user','person','active');
             INSERT INTO devices VALUES ('device','user','active');
             INSERT INTO device_policies VALUES ('device',10,1);",
        )
        .unwrap();
        Store(db)
    }

    fn proof(account: &OperatorAccount) -> OperatorAuth<'_> {
        OperatorAuth::Browser {
            id: &account.id,
            revision: account.revision,
        }
    }

    #[test]
    fn temporary_password_is_restricted_and_password_change_rotates_authority() {
        let mut store = fixture();
        let admin = store
            .bootstrap_operator("Supervisor", HASH, [1; 16])
            .unwrap();
        assert_eq!(admin.username, "supervisor");
        assert_eq!(
            store.bootstrap_operator("another", HASH, [2; 16]),
            Err(ConsoleError::Conflict)
        );
        assert_eq!(
            store.operator_login("SUPERVISOR").unwrap().unwrap().account,
            admin
        );
        assert!(store.operator_login(" supervisor").unwrap().is_none());
        assert!(store.operator_login("supervіsor").unwrap().is_none());
        assert!(store.console_overview(&LEGACY, 10).is_ok());

        let viewer = store
            .create_operator(proof(&admin), "Viewer1", HASH, [2; 16], ConsoleRole::Viewer)
            .unwrap();
        assert!(viewer.must_change_password);
        assert_eq!(
            store
                .confirm_operator_login(&viewer.id, viewer.revision, None)
                .unwrap(),
            viewer
        );
        assert_eq!(store.operator_account(proof(&viewer)).unwrap(), viewer);
        assert!(matches!(
            store.console_overview(proof(&viewer), 10),
            Err(ConsoleError::Forbidden)
        ));
        assert_eq!(
            store.add_operator_passkey(proof(&viewer), b"id", "Portable key", "{}"),
            Err(ConsoleError::Forbidden)
        );

        let changed = store
            .change_operator_password(proof(&viewer), OTHER_HASH)
            .unwrap();
        assert!(!changed.must_change_password);
        assert_eq!(changed.revision, viewer.revision + 1);
        assert!(store.console_overview(proof(&changed), 10).is_ok());
        assert_eq!(
            store.operator_account(proof(&viewer)),
            Err(ConsoleError::Forbidden)
        );
        assert_eq!(
            store.list_operators(proof(&changed), 10),
            Err(ConsoleError::Forbidden)
        );
        assert_eq!(
            store.change_policy_as(proof(&changed), "device", 1, PolicyAction::Set(20)),
            Err(crate::PolicyError::Forbidden)
        );

        let elevated = store
            .set_operator_access(
                proof(&admin),
                &changed.id,
                changed.revision,
                ConsoleRole::Admin,
                true,
            )
            .unwrap();
        assert!(matches!(
            store.console_overview(proof(&changed), 10),
            Err(ConsoleError::Forbidden)
        ));
        store
            .change_policy_as(proof(&elevated), "device", 1, PolicyAction::Set(20))
            .unwrap();
        assert!(store.console_operator(&[2; 32]).is_err());
    }

    #[test]
    fn credential_updates_are_owner_bound_and_optimistic() {
        let mut store = fixture();
        let first = store
            .bootstrap_operator("admin-one", HASH, [1; 16])
            .unwrap();
        let owner = store
            .create_operator(proof(&first), "owner", HASH, [2; 16], ConsoleRole::Viewer)
            .unwrap();
        let owner = store
            .change_operator_password(proof(&owner), OTHER_HASH)
            .unwrap();
        let old = owner.clone();
        let owner = store
            .add_operator_passkey(proof(&owner), b"passkey", "Security key", "registered")
            .unwrap();
        assert_eq!(
            store.operator_account(proof(&old)),
            Err(ConsoleError::Forbidden)
        );
        assert_eq!(
            store.remove_operator_passkey(proof(&first), b"passkey"),
            Err(ConsoleError::Conflict)
        );
        assert_eq!(
            store.add_operator_passkey(proof(&first), b"passkey", "Cannot transfer", "registered"),
            Err(ConsoleError::Conflict)
        );
        assert!(store.operator_passkeys(&first.id).unwrap().is_empty());

        store
            .confirm_operator_login(
                &owner.id,
                owner.revision,
                Some(PasskeyUpdate {
                    id: b"passkey",
                    previous: "registered",
                    material: "updated",
                }),
            )
            .unwrap();
        assert_eq!(
            store.operator_passkeys(&owner.id).unwrap()[0].material,
            "updated"
        );
        assert_eq!(
            store.confirm_operator_login(
                &owner.id,
                owner.revision,
                Some(PasskeyUpdate {
                    id: b"passkey",
                    previous: "registered",
                    material: "stale"
                }),
            ),
            Err(ConsoleError::Forbidden)
        );

        store
            .0
            .execute_batch(
                "CREATE TRIGGER block_reset BEFORE INSERT ON audit_logs
             WHEN NEW.action='operator_password_reset' BEGIN SELECT RAISE(IGNORE); END;",
            )
            .unwrap();
        assert_eq!(
            store.reset_operator_password(proof(&first), &owner.id, owner.revision, HASH),
            Err(ConsoleError::Storage),
        );
        assert_eq!(store.operator_account(proof(&owner)).unwrap(), owner);
        assert_eq!(store.operator_passkeys(&owner.id).unwrap().len(), 1);
        store.0.execute_batch("DROP TRIGGER block_reset").unwrap();

        let reset = store
            .reset_operator_password(proof(&first), &owner.id, owner.revision, HASH)
            .unwrap();
        assert!(reset.must_change_password);
        assert!(store.operator_passkeys(&owner.id).unwrap().is_empty());
        assert_eq!(
            store.operator_account(proof(&owner)),
            Err(ConsoleError::Forbidden)
        );
    }

    #[test]
    fn local_recovery_and_role_changes_preserve_at_least_one_admin() {
        let mut store = fixture();
        let admin = store
            .bootstrap_operator("administrator", HASH, [1; 16])
            .unwrap();
        let admin = store
            .add_operator_passkey(proof(&admin), b"registered", "Security key", "{}")
            .unwrap();
        assert_eq!(
            store.set_operator_access(
                OperatorAuth::Token(&LEGACY),
                &admin.id,
                admin.revision,
                ConsoleRole::Admin,
                false,
            ),
            Err(ConsoleError::Conflict)
        );
        assert!(store.operator_account(proof(&admin)).unwrap().enabled);
        let recovered = store.recover_operator("administrator", OTHER_HASH).unwrap();
        assert!(recovered.enabled && !recovered.must_change_password);
        assert_eq!(
            store.operator_account(proof(&admin)),
            Err(ConsoleError::Forbidden)
        );
        assert!(store.operator_passkeys(&admin.id).unwrap().is_empty());
    }

    #[test]
    fn permissions_are_independent_and_failed_changes_keep_the_live_profile() {
        use crate::OperatorCapability::{
            Audit, ChangePolicy, Diagnostics, IssueInvitation, RevokeDevice,
        };

        let mut store = fixture();
        let admin = store.bootstrap_operator("admin", HASH, [1; 16]).unwrap();
        assert_eq!(
            OperatorAccess::new(OperatorLevel::Viewer, &[RevokeDevice]),
            Err(ConsoleError::Invalid)
        );
        let profile = OperatorAccess::new(OperatorLevel::Operator, &[ChangePolicy]).unwrap();
        let operator = store
            .create_operator_with_access(proof(&admin), "operator", HASH, [2; 16], profile)
            .unwrap();
        let operator = store
            .change_operator_password(proof(&operator), OTHER_HASH)
            .unwrap();
        assert_eq!(operator.access, profile);
        assert_eq!(operator.role, ConsoleRole::Viewer);
        assert!(
            store
                .console_devices(proof(&operator), None, None, 10)
                .is_ok()
        );
        assert!(
            store
                .console_overview(proof(&operator), 10)
                .unwrap()
                .audit
                .is_empty()
        );
        assert!(matches!(
            store.console_audit(proof(&operator), None, None, 10),
            Err(ConsoleError::Forbidden)
        ));
        assert_eq!(
            store.list_operators(proof(&operator), 10),
            Err(ConsoleError::Forbidden)
        );
        let filter = "192.0.2.1".parse().unwrap();
        assert!(matches!(
            store.audit_search_as(proof(&operator), filter, 10),
            Err(crate::AuditError::Forbidden)
        ));
        store
            .change_policy_as(proof(&operator), "device", 1, PolicyAction::Set(20))
            .unwrap();
        assert_eq!(
            store.invite_as(proof(&operator), "device", &[9; 32], &[8; 32], 60),
            Err(crate::EnrollmentError::Forbidden)
        );
        assert_eq!(
            store.revoke_device_as(proof(&operator), "device", crate::RevocationReason::Lost),
            Err(crate::RevokeError::Forbidden)
        );

        let profile = OperatorAccess::new(
            OperatorLevel::Operator,
            &[Diagnostics, IssueInvitation, RevokeDevice],
        )
        .unwrap();
        store
            .0
            .execute_batch(
                "CREATE TRIGGER block_access BEFORE INSERT ON audit_logs
             WHEN NEW.action='operator_access_changed' BEGIN SELECT RAISE(IGNORE); END;",
            )
            .unwrap();
        assert_eq!(
            store.set_operator_access_profile(
                proof(&admin),
                &operator.id,
                operator.revision,
                profile,
                true
            ),
            Err(ConsoleError::Storage)
        );
        assert_eq!(store.operator_account(proof(&operator)).unwrap(), operator);
        store.0.execute_batch("DROP TRIGGER block_access").unwrap();

        let previous = operator;
        let operator = store
            .set_operator_access_profile(
                proof(&admin),
                &previous.id,
                previous.revision,
                profile,
                true,
            )
            .unwrap();
        assert_eq!(operator.revision, previous.revision + 1);
        assert_eq!(
            store.operator_account(proof(&previous)),
            Err(ConsoleError::Forbidden)
        );
        assert_eq!(
            store.set_operator_access_profile(
                proof(&admin),
                &previous.id,
                previous.revision,
                profile,
                true
            ),
            Err(ConsoleError::Conflict)
        );
        assert_eq!(
            store.change_policy_as(proof(&operator), "device", 2, PolicyAction::Set(30)),
            Err(crate::PolicyError::Forbidden)
        );
        assert!(store.audit_search_as(proof(&operator), filter, 10).is_ok());
        store
            .invite_as(proof(&operator), "device", &[9; 32], &[8; 32], 60)
            .unwrap();
        store
            .revoke_device_as(proof(&operator), "device", crate::RevocationReason::Lost)
            .unwrap();
        let evidence = store
            .console_enforcement(proof(&operator), Some("device"), 10)
            .unwrap();
        assert_eq!(evidence.devices[0].target_id, "device");
        assert!(evidence.devices[0].actor.is_empty() && evidence.devices[0].reason.is_empty());
        let evidence = store
            .console_enforcement(proof(&admin), Some("device"), 10)
            .unwrap();
        assert_eq!(evidence.devices[0].actor, operator.id);
        assert_eq!(evidence.devices[0].reason, "lost");

        let viewer_profile = OperatorAccess::new(OperatorLevel::Viewer, &[Audit]).unwrap();
        let viewer = store
            .set_operator_access_profile(
                proof(&admin),
                &operator.id,
                operator.revision,
                viewer_profile,
                true,
            )
            .unwrap();
        assert!(matches!(
            store.audit_search_as(proof(&viewer), filter, 10),
            Err(crate::AuditError::Forbidden)
        ));
        assert!(
            !store
                .console_audit(proof(&viewer), None, None, 10)
                .unwrap()
                .is_empty()
        );
        assert!(
            !store
                .console_overview(proof(&viewer), 10)
                .unwrap()
                .audit
                .is_empty()
        );
    }
}
