//! Device VLAN changes and rollback share a transaction with their audit record.
use crate::{OperatorCapability, PolicySnapshot, Store, operator_with_capability};
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyAction {
    /// Apply a VLAN ID in the range 1 through 4094.
    Set(u16),
    /// Restore the VLAN of an earlier version of this device's policy.
    Rollback(i64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyError {
    Forbidden,
    Conflict,
    Invalid,
    Storage,
}

impl From<rusqlite::Error> for PolicyError {
    fn from(_: rusqlite::Error) -> Self {
        Self::Storage
    }
}

fn valid_nas_id(nas_id: &str) -> bool {
    !nas_id.is_empty()
        && nas_id.len() <= 64
        && nas_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
}

fn remember(tx: &Transaction<'_>, device: &str, policy: PolicySnapshot) -> Result<(), PolicyError> {
    let inserted = tx.execute(
        "INSERT INTO policy_history(device_id,policy_version,vlan_id) VALUES (?1,?2,?3)",
        params![device, policy.version, policy.vlan],
    )?;
    if inserted != 1 {
        return Err(PolicyError::Storage);
    }
    Ok(())
}

// Direct provisioning can precede the first managed change. Reads and writes
// must agree on whether this version identifies a single, current VLAN.
pub(crate) fn checked_policy(
    tx: &Transaction<'_>,
    device: &str,
) -> Result<(PolicySnapshot, bool), PolicyError> {
    tx.query_row(
        "SELECT p.vlan_id,p.policy_version,h.device_id IS NOT NULL
         FROM device_policies p
         JOIN devices d ON d.id=p.device_id
         JOIN users u ON u.id=d.user_id
         LEFT JOIN policy_history h USING(device_id,policy_version)
         WHERE p.device_id=?1 AND d.status='active' AND u.status='active'
           AND (h.device_id IS NULL OR h.vlan_id=p.vlan_id)
           AND NOT EXISTS (SELECT 1 FROM policy_history newer
                           WHERE newer.device_id=p.device_id AND newer.policy_version>p.policy_version)
           AND NOT EXISTS (
               SELECT 1 FROM certificates c JOIN grants g ON g.cert_id=c.id
               WHERE c.device_id=p.device_id
                 AND NOT EXISTS (
                     SELECT 1 FROM nas_policy_history nh
                     WHERE nh.nas_id=g.nas_id AND nh.device_id=c.device_id
                       AND nh.policy_version=g.policy_version
                 )
                 AND (g.policy_version>p.policy_version
                  OR (g.policy_version=p.policy_version AND g.vlan_id<>p.vlan_id)))",
        [device],
        |row| {
            Ok((
                PolicySnapshot {
                    vlan: row.get(0)?,
                    version: row.get(1)?,
                },
                row.get(2)?,
            ))
        },
    )
    .optional()?
    .ok_or(PolicyError::Conflict)
}

fn target_vlan(
    tx: &Transaction<'_>,
    device: &str,
    expected_version: i64,
    action: PolicyAction,
) -> Result<u16, PolicyError> {
    match action {
        PolicyAction::Set(vlan @ 1..=4094) => Ok(vlan),
        PolicyAction::Rollback(source) if (1..expected_version).contains(&source) => tx
            .query_row(
                "SELECT h.vlan_id FROM policy_history h
                 WHERE h.device_id=?1 AND h.policy_version=?2 AND NOT EXISTS (
                    SELECT 1 FROM certificates c JOIN grants g ON g.cert_id=c.id
                    WHERE c.device_id=?1 AND g.policy_version=?2 AND g.vlan_id<>h.vlan_id)",
                params![device, source],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(PolicyError::Conflict),
        _ => Err(PolicyError::Invalid),
    }
}

/// One registered NAS and the active per-NAS VLAN override for a device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NasPolicyEntry {
    pub nas_id: String,
    pub nas_enabled: bool,
    pub override_policy: Option<PolicySnapshot>,
}

/// Registered NAS devices with their per-NAS overrides for one device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NasPolicyList {
    pub entries: Vec<NasPolicyEntry>,
    pub truncated: bool,
}

/// Lifecycle state of one immutable per-NAS VLAN override revision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NasPolicyHistoryState {
    /// The revision is the override currently applied on that NAS.
    Active,
    /// A later revision replaced this one while the override stayed active.
    Superseded,
    /// The override was cleared while this revision was active.
    Cleared,
}

impl NasPolicyHistoryState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Superseded => "superseded",
            Self::Cleared => "cleared",
        }
    }
}

/// One immutable `nas_policy_history` revision of a per-NAS VLAN override.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NasPolicyHistoryEntry {
    pub nas_id: String,
    pub version: i64,
    pub vlan: u16,
    pub state: NasPolicyHistoryState,
    /// Version of the override currently applied on that NAS, or `None` when
    /// the override is cleared and the NAS uses the device policy.
    pub active_version: Option<i64>,
}

/// One page of per-NAS VLAN override revisions, newest first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NasPolicyHistoryPage {
    pub entries: Vec<NasPolicyHistoryEntry>,
    /// Number of newer matching revisions skipped before this page.
    pub offset: u32,
    /// Whether older matching revisions exist after this page.
    pub truncated: bool,
}

/// Largest accepted `history_offset` for per-NAS override history pages.
pub const MAX_NAS_POLICY_HISTORY_OFFSET: u32 = 1_000_000;

impl Store {
    /// Read the configured policy by exact device ID in the same snapshot as
    /// the operator check. Neither a grant nor an address observation is needed.
    pub fn current_policy(
        &self,
        token: &[u8; 32],
        device: &str,
    ) -> Result<PolicySnapshot, PolicyError> {
        self.current_policy_as(crate::OperatorAuth::Token(token), device)
    }

    pub fn current_policy_as(
        &self,
        auth: crate::OperatorAuth<'_>,
        device: &str,
    ) -> Result<PolicySnapshot, PolicyError> {
        let tx = self.0.unchecked_transaction()?;
        if crate::operators::resolve_operator(&tx, auth)?.is_none() {
            return Err(PolicyError::Forbidden);
        }
        if device.is_empty() || device.chars().any(char::is_control) {
            return Err(PolicyError::Invalid);
        }
        let (policy, _) = checked_policy(&tx, device)?;
        tx.commit()?;
        Ok(policy)
    }

    /// Preview a change against one exact current version and, for a rollback,
    /// one exact historical version, regardless of the displayed history page.
    pub fn preview_policy_change_as(
        &self,
        auth: crate::OperatorAuth<'_>,
        device: &str,
        expected_version: i64,
        action: PolicyAction,
    ) -> Result<(PolicySnapshot, u16), PolicyError> {
        let tx = self.0.unchecked_transaction()?;
        operator_with_capability(&tx, auth, OperatorCapability::ChangePolicy)?
            .ok_or(PolicyError::Forbidden)?;
        let (current, _) = checked_policy(&tx, device)?;
        if current.version != expected_version {
            return Err(PolicyError::Conflict);
        }
        let vlan = target_vlan(&tx, device, expected_version, action)?;
        tx.commit()?;
        Ok((current, vlan))
    }

    /// Change an active device's policy only if the administrator's version
    /// is still current. Even rollback issues a fresh version so that old
    /// grants and pending signed replies cannot become valid again.
    pub fn change_policy(
        &mut self,
        token: &[u8; 32],
        device: &str,
        expected_version: i64,
        action: PolicyAction,
    ) -> Result<PolicySnapshot, PolicyError> {
        self.change_policy_as(
            crate::OperatorAuth::Token(token),
            device,
            expected_version,
            action,
        )
    }

    /// Read an optional per-NAS VLAN override for one active device using a local token.
    pub fn nas_policy_for_device(
        &self,
        token: &[u8; 32],
        nas_id: &str,
        device: &str,
    ) -> Result<Option<PolicySnapshot>, PolicyError> {
        self.nas_policy_for_device_as(crate::OperatorAuth::Token(token), nas_id, device)
    }

    /// Read an optional per-NAS VLAN override for one active device.
    pub fn nas_policy_for_device_as(
        &self,
        auth: crate::OperatorAuth<'_>,
        nas_id: &str,
        device: &str,
    ) -> Result<Option<PolicySnapshot>, PolicyError> {
        let tx = self.0.unchecked_transaction()?;
        if crate::operators::resolve_operator(&tx, auth)?.is_none() {
            return Err(PolicyError::Forbidden);
        }
        if !valid_nas_id(nas_id) || device.is_empty() || device.chars().any(char::is_control) {
            return Err(PolicyError::Invalid);
        }
        let policy = tx
            .query_row(
                "SELECT vlan_id, policy_version FROM nas_device_policies
                 WHERE nas_id=?1 AND device_id=?2",
                params![nas_id, device],
                |row| {
                    Ok(PolicySnapshot {
                        vlan: row.get(0)?,
                        version: row.get(1)?,
                    })
                },
            )
            .optional()?;
        tx.commit()?;
        Ok(policy)
    }

    /// List every registered NAS with the active per-NAS VLAN override, if any,
    /// for one device. Any enabled operator may read this view. The list is
    /// bounded and reports whether more registered NAS devices exist.
    pub fn list_nas_policies_for_device_as(
        &self,
        auth: crate::OperatorAuth<'_>,
        device: &str,
        limit: u16,
    ) -> Result<crate::NasPolicyList, PolicyError> {
        self.search_nas_policies_for_device_as(auth, device, None, limit)
    }

    /// List registered NAS devices whose ID contains `nas_filter` (literal,
    /// case-sensitive substring; `None` lists all) with the active per-NAS
    /// VLAN override, if any, for one device. Any enabled operator may read
    /// this view. The list is bounded and reports whether more matching NAS
    /// devices exist, so deployments with more than 100 NAS devices can
    /// still reach every NAS through a narrower filter.
    pub fn search_nas_policies_for_device_as(
        &self,
        auth: crate::OperatorAuth<'_>,
        device: &str,
        nas_filter: Option<&str>,
        limit: u16,
    ) -> Result<crate::NasPolicyList, PolicyError> {
        let filter = nas_filter.unwrap_or("");
        let tx = self.0.unchecked_transaction()?;
        if crate::operators::resolve_operator(&tx, auth)?.is_none() {
            return Err(PolicyError::Forbidden);
        }
        if !filter.is_empty() && !valid_nas_id(filter) {
            return Err(PolicyError::Invalid);
        }
        if device.is_empty() || device.chars().any(char::is_control) || !(1..=100).contains(&limit)
        {
            return Err(PolicyError::Invalid);
        }
        let mut statement = tx.prepare(
            "SELECT n.id, n.enabled, p.vlan_id, p.policy_version
             FROM nas_devices n
             LEFT JOIN nas_device_policies p ON p.nas_id=n.id AND p.device_id=?1
             WHERE ?3='' OR instr(n.id, ?3)>0
             ORDER BY n.id LIMIT ?2",
        )?;
        let mut rows = statement
            .query_map(params![device, i64::from(limit) + 1, filter], |row| {
                let vlan: Option<u16> = row.get(2)?;
                let version: Option<i64> = row.get(3)?;
                Ok(crate::NasPolicyEntry {
                    nas_id: row.get(0)?,
                    nas_enabled: row.get(1)?,
                    override_policy: match (vlan, version) {
                        (Some(vlan), Some(version)) => Some(PolicySnapshot { vlan, version }),
                        _ => None,
                    },
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        drop(statement);
        let truncated = rows.len() > usize::from(limit);
        rows.truncate(usize::from(limit));
        tx.commit()?;
        Ok(crate::NasPolicyList {
            entries: rows,
            truncated,
        })
    }

    /// Optional read-only integrations such as MCP must never receive an
    /// administrator credential. Only an enabled viewer token passes.
    pub fn mcp_viewer_authorized(&self, token: &[u8; 32]) -> Result<bool, PolicyError> {
        let tx = self.0.unchecked_transaction()?;
        let allowed = crate::diagnostics::can_read(&tx, token, false)?;
        tx.commit()?;
        Ok(allowed)
    }

    /// Read the most recently recorded per-NAS VLAN override revisions for one
    /// device, newest first, optionally restricted to NAS IDs containing
    /// `nas_filter`. Any enabled operator may read this view. Each revision is
    /// classified as active, superseded or cleared: a clear is recognized from
    /// the immutable `nas_policy_cleared` audit record, or, when that record is
    /// unavailable, from a newest revision that is no longer active.
    pub fn nas_policy_history_for_device_as(
        &self,
        auth: crate::OperatorAuth<'_>,
        device: &str,
        nas_filter: Option<&str>,
        limit: u16,
    ) -> Result<Vec<NasPolicyHistoryEntry>, PolicyError> {
        Ok(self
            .nas_policy_history_page_for_device_as(auth, device, nas_filter, limit, 0)?
            .entries)
    }

    /// Read one page of the recorded per-NAS VLAN override revisions for one
    /// device, newest first, skipping the `offset` newest matching revisions.
    /// The page reports whether older matching revisions exist beyond it, so
    /// revisions older than the most recent 100 stay reachable. Same
    /// authorization, filter and classification rules as
    /// [`Store::nas_policy_history_for_device_as`].
    pub fn nas_policy_history_page_for_device_as(
        &self,
        auth: crate::OperatorAuth<'_>,
        device: &str,
        nas_filter: Option<&str>,
        limit: u16,
        offset: u32,
    ) -> Result<NasPolicyHistoryPage, PolicyError> {
        let filter = nas_filter.unwrap_or("");
        let tx = self.0.unchecked_transaction()?;
        if crate::operators::resolve_operator(&tx, auth)?.is_none() {
            return Err(PolicyError::Forbidden);
        }
        if device.is_empty()
            || device.chars().any(char::is_control)
            || (!filter.is_empty() && !valid_nas_id(filter))
            || !(1..=100).contains(&limit)
            || offset > MAX_NAS_POLICY_HISTORY_OFFSET
        {
            return Err(PolicyError::Invalid);
        }
        let mut statement = tx.prepare(
            "SELECT h.nas_id, h.policy_version, h.vlan_id,
                    p.policy_version,
                    h.policy_version = (SELECT MAX(n.policy_version) FROM nas_policy_history n
                                        WHERE n.nas_id=h.nas_id AND n.device_id=h.device_id),
                    EXISTS (SELECT 1 FROM audit_logs a
                            WHERE a.action='nas_policy_cleared'
                              AND a.target_id=h.nas_id || ':' || h.device_id
                              AND a.reason='cleared_version=' || h.policy_version)
             FROM nas_policy_history h
             LEFT JOIN nas_device_policies p
               ON p.nas_id=h.nas_id AND p.device_id=h.device_id
             WHERE h.device_id=?1 AND (?2='' OR instr(h.nas_id, ?2)>0)
             ORDER BY h.rowid DESC LIMIT ?3 OFFSET ?4",
        )?;
        let mut rows = statement
            .query_map(
                params![device, filter, i64::from(limit) + 1, i64::from(offset)],
                |row| {
                    let version: i64 = row.get(1)?;
                    let active: Option<i64> = row.get(3)?;
                    let newest: bool = row.get(4)?;
                    let cleared: bool = row.get(5)?;
                    let state = if active == Some(version) {
                        NasPolicyHistoryState::Active
                    } else if cleared || (newest && active.is_none()) {
                        NasPolicyHistoryState::Cleared
                    } else {
                        NasPolicyHistoryState::Superseded
                    };
                    Ok(NasPolicyHistoryEntry {
                        nas_id: row.get(0)?,
                        version,
                        vlan: row.get(2)?,
                        state,
                        active_version: active,
                    })
                },
            )?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        drop(statement);
        let truncated = rows.len() > usize::from(limit);
        rows.truncate(usize::from(limit));
        tx.commit()?;
        Ok(NasPolicyHistoryPage {
            entries: rows,
            offset,
            truncated,
        })
    }

    /// Create or update an audited per-NAS VLAN override using a local token.
    pub fn set_nas_policy(
        &mut self,
        token: &[u8; 32],
        nas_id: &str,
        device: &str,
        expected_version: i64,
        vlan: u16,
    ) -> Result<PolicySnapshot, PolicyError> {
        self.set_nas_policy_as(
            crate::OperatorAuth::Token(token),
            nas_id,
            device,
            expected_version,
            vlan,
        )
    }

    /// Create or update an audited per-NAS VLAN override for an active device.
    /// Pass `expected_version = 0` to create an override when none is active
    /// (monotonically advancing past any prior cleared override history), or
    /// the current override version to advance it atomically.
    pub fn set_nas_policy_as(
        &mut self,
        auth: crate::OperatorAuth<'_>,
        nas_id: &str,
        device: &str,
        expected_version: i64,
        vlan: u16,
    ) -> Result<PolicySnapshot, PolicyError> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let actor = operator_with_capability(&tx, auth, OperatorCapability::ChangePolicy)?
            .ok_or(PolicyError::Forbidden)?;
        if !valid_nas_id(nas_id)
            || device.is_empty()
            || device.chars().any(char::is_control)
            || !(1..=4094).contains(&vlan)
            || expected_version < 0
        {
            return Err(PolicyError::Invalid);
        }
        let nas_exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM nas_devices WHERE id=?1)",
            [nas_id],
            |r| r.get(0),
        )?;
        let device_active: bool = tx.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM devices d JOIN users u ON u.id=d.user_id
                WHERE d.id=?1 AND d.status='active' AND u.status='active'
            )",
            [device],
            |r| r.get(0),
        )?;
        if !nas_exists || !device_active {
            return Err(PolicyError::Conflict);
        }
        let version = if expected_version == 0 {
            let exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM nas_device_policies WHERE nas_id=?1 AND device_id=?2)",
                params![nas_id, device],
                |r| r.get(0),
            )?;
            if exists {
                return Err(PolicyError::Conflict);
            }
            let max_history: i64 = tx.query_row(
                "SELECT COALESCE(MAX(policy_version), 0) FROM nas_policy_history
                 WHERE nas_id=?1 AND device_id=?2",
                params![nas_id, device],
                |r| r.get(0),
            )?;
            let next = max_history.checked_add(1).ok_or(PolicyError::Conflict)?;
            tx.execute(
                "INSERT INTO nas_device_policies(nas_id,device_id,vlan_id,policy_version)
                 VALUES (?1,?2,?3,?4)",
                params![nas_id, device, vlan, next],
            )?;
            next
        } else {
            let next = expected_version
                .checked_add(1)
                .ok_or(PolicyError::Conflict)?;
            let changed = tx.execute(
                "UPDATE nas_device_policies SET vlan_id=?1,policy_version=?2
                 WHERE nas_id=?3 AND device_id=?4 AND policy_version=?5",
                params![vlan, next, nas_id, device, expected_version],
            )?;
            if changed != 1 {
                return Err(PolicyError::Conflict);
            }
            next
        };
        tx.execute(
            "INSERT INTO nas_policy_history(nas_id,device_id,policy_version,vlan_id)
             VALUES (?1,?2,?3,?4)",
            params![nas_id, device, version, vlan],
        )?;
        tx.execute(
            "INSERT INTO audit_logs(actor,action,target_id,reason,created_at)
             VALUES (?1,'nas_policy_set',?2,?3,unixepoch())",
            params![
                actor,
                format!("{nas_id}:{device}"),
                format!("version={version},vlan={vlan}")
            ],
        )?;
        tx.commit()?;
        Ok(PolicySnapshot { vlan, version })
    }

    /// Remove an active per-NAS VLAN override using a local token so admission
    /// on that NAS falls back to the device's global policy.
    pub fn clear_nas_policy(
        &mut self,
        token: &[u8; 32],
        nas_id: &str,
        device: &str,
        expected_version: i64,
    ) -> Result<(), PolicyError> {
        self.clear_nas_policy_as(
            crate::OperatorAuth::Token(token),
            nas_id,
            device,
            expected_version,
        )
    }

    /// Remove an active per-NAS VLAN override atomically with optimistic
    /// version checking and an immutable audit log entry.
    pub fn clear_nas_policy_as(
        &mut self,
        auth: crate::OperatorAuth<'_>,
        nas_id: &str,
        device: &str,
        expected_version: i64,
    ) -> Result<(), PolicyError> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let actor = operator_with_capability(&tx, auth, OperatorCapability::ChangePolicy)?
            .ok_or(PolicyError::Forbidden)?;
        if !valid_nas_id(nas_id)
            || device.is_empty()
            || device.chars().any(char::is_control)
            || expected_version <= 0
        {
            return Err(PolicyError::Invalid);
        }
        let changed = tx.execute(
            "DELETE FROM nas_device_policies
             WHERE nas_id=?1 AND device_id=?2 AND policy_version=?3",
            params![nas_id, device, expected_version],
        )?;
        if changed != 1 {
            return Err(PolicyError::Conflict);
        }
        let audited = tx.execute(
            "INSERT INTO audit_logs(actor,action,target_id,reason,created_at)
             VALUES (?1,'nas_policy_cleared',?2,?3,unixepoch())",
            params![
                actor,
                format!("{nas_id}:{device}"),
                format!("cleared_version={expected_version}")
            ],
        )?;
        if audited != 1 {
            return Err(PolicyError::Storage);
        }
        tx.commit()?;
        Ok(())
    }

    /// Report whether one exact per-NAS override revision was recorded for this
    /// NAS and device, independent of any displayed history page.
    pub fn nas_policy_revision_recorded_as(
        &self,
        auth: crate::OperatorAuth<'_>,
        nas_id: &str,
        device: &str,
        version: i64,
    ) -> Result<bool, PolicyError> {
        let tx = self.0.unchecked_transaction()?;
        if crate::operators::resolve_operator(&tx, auth)?.is_none() {
            return Err(PolicyError::Forbidden);
        }
        if !valid_nas_id(nas_id) || device.is_empty() || device.chars().any(char::is_control) {
            return Err(PolicyError::Invalid);
        }
        let recorded = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM nas_policy_history
                           WHERE nas_id=?1 AND device_id=?2 AND policy_version=?3)",
            params![nas_id, device, version],
            |r| r.get(0),
        )?;
        tx.commit()?;
        Ok(recorded)
    }

    /// Restore the VLAN of an earlier recorded per-NAS override revision using a
    /// local token. The restored VLAN is always stored under a fresh revision.
    pub fn rollback_nas_policy(
        &mut self,
        token: &[u8; 32],
        nas_id: &str,
        device: &str,
        expected_version: i64,
        restore_version: i64,
    ) -> Result<PolicySnapshot, PolicyError> {
        self.rollback_nas_policy_as(
            crate::OperatorAuth::Token(token),
            nas_id,
            device,
            expected_version,
            restore_version,
        )
    }

    /// Restore the VLAN recorded by `restore_version` for the same NAS and
    /// device as a fresh monotonic revision, so grants issued under the
    /// restored or any later revision never become valid again.
    ///
    /// While an override is active, `expected_version` must be its current
    /// version and `restore_version` must be an earlier recorded revision.
    /// While no override is active, pass `expected_version = 0` to re-create
    /// it from any recorded revision, including one that was cleared.
    pub fn rollback_nas_policy_as(
        &mut self,
        auth: crate::OperatorAuth<'_>,
        nas_id: &str,
        device: &str,
        expected_version: i64,
        restore_version: i64,
    ) -> Result<PolicySnapshot, PolicyError> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let actor = operator_with_capability(&tx, auth, OperatorCapability::ChangePolicy)?
            .ok_or(PolicyError::Forbidden)?;
        if !valid_nas_id(nas_id)
            || device.is_empty()
            || device.chars().any(char::is_control)
            || expected_version < 0
            || restore_version <= 0
        {
            return Err(PolicyError::Invalid);
        }
        let available: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM nas_devices WHERE id=?1)
                AND EXISTS(
                    SELECT 1 FROM devices d JOIN users u ON u.id=d.user_id
                    WHERE d.id=?2 AND d.status='active' AND u.status='active'
                )",
            params![nas_id, device],
            |r| r.get(0),
        )?;
        if !available {
            return Err(PolicyError::Conflict);
        }
        let current: Option<i64> = tx
            .query_row(
                "SELECT policy_version FROM nas_device_policies
                 WHERE nas_id=?1 AND device_id=?2",
                params![nas_id, device],
                |r| r.get(0),
            )
            .optional()?;
        let max_history: i64 = tx.query_row(
            "SELECT COALESCE(MAX(policy_version), 0) FROM nas_policy_history
             WHERE nas_id=?1 AND device_id=?2",
            params![nas_id, device],
            |r| r.get(0),
        )?;
        let version = match current {
            Some(active) => {
                if expected_version != active {
                    return Err(PolicyError::Conflict);
                }
                if restore_version >= active {
                    return Err(PolicyError::Invalid);
                }
                active.checked_add(1).ok_or(PolicyError::Conflict)?
            }
            None => {
                if expected_version != 0 {
                    return Err(PolicyError::Conflict);
                }
                if restore_version > max_history {
                    return Err(PolicyError::Conflict);
                }
                max_history.checked_add(1).ok_or(PolicyError::Conflict)?
            }
        };
        let vlan: u16 = tx
            .query_row(
                "SELECT vlan_id FROM nas_policy_history
                 WHERE nas_id=?1 AND device_id=?2 AND policy_version=?3",
                params![nas_id, device, restore_version],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(PolicyError::Conflict)?;
        if !(1..=4094).contains(&vlan) {
            return Err(PolicyError::Storage);
        }
        if current.is_some() {
            let changed = tx.execute(
                "UPDATE nas_device_policies SET vlan_id=?1,policy_version=?2
                 WHERE nas_id=?3 AND device_id=?4 AND policy_version=?5",
                params![vlan, version, nas_id, device, expected_version],
            )?;
            if changed != 1 {
                return Err(PolicyError::Conflict);
            }
        } else {
            tx.execute(
                "INSERT INTO nas_device_policies(nas_id,device_id,vlan_id,policy_version)
                 VALUES (?1,?2,?3,?4)",
                params![nas_id, device, vlan, version],
            )?;
        }
        let recorded = tx.execute(
            "INSERT INTO nas_policy_history(nas_id,device_id,policy_version,vlan_id)
             VALUES (?1,?2,?3,?4)",
            params![nas_id, device, version, vlan],
        )?;
        let audited = tx.execute(
            "INSERT INTO audit_logs(actor,action,target_id,reason,created_at)
             VALUES (?1,'nas_policy_rolled_back',?2,?3,unixepoch())",
            params![
                actor,
                format!("{nas_id}:{device}"),
                format!("version={version},restored_from={restore_version},vlan={vlan}")
            ],
        )?;
        if recorded != 1 || audited != 1 {
            return Err(PolicyError::Storage);
        }
        tx.commit()?;
        Ok(PolicySnapshot { vlan, version })
    }

    pub fn change_policy_as(
        &mut self,
        auth: crate::OperatorAuth<'_>,
        device: &str,
        expected_version: i64,
        action: PolicyAction,
    ) -> Result<PolicySnapshot, PolicyError> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let actor = operator_with_capability(&tx, auth, OperatorCapability::ChangePolicy)?
            .ok_or(PolicyError::Forbidden)?;
        if expected_version <= 0 {
            return Err(PolicyError::Invalid);
        }
        let version = expected_version
            .checked_add(1)
            .ok_or(PolicyError::Conflict)?;

        let (current, recorded) = checked_policy(&tx, device)?;
        if current.version != expected_version {
            return Err(PolicyError::Conflict);
        }

        let vlan = target_vlan(&tx, device, expected_version, action)?;
        let (event, reason) = match action {
            PolicyAction::Set(_) => ("policy_set", format!("version={version}")),
            PolicyAction::Rollback(source) => (
                "policy_rolled_back",
                format!("version={version},restored_from={source}"),
            ),
        };
        if !recorded {
            remember(&tx, device, current)?;
        }
        let next = PolicySnapshot { vlan, version };
        remember(&tx, device, next)?;
        let changed = tx.execute(
            "UPDATE device_policies SET vlan_id=?1,policy_version=?2
             WHERE device_id=?3 AND policy_version=?4",
            params![vlan, version, device, expected_version],
        )?;
        let audited = tx.execute(
            "INSERT INTO audit_logs(actor,action,target_id,reason,created_at)
             VALUES (?1,?2,?3,?4,unixepoch())",
            params![actor, event, device, reason],
        )?;
        if changed != 1 || audited != 1 {
            return Err(PolicyError::Storage);
        }
        tx.commit()?;
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::PolicyAction::{Rollback, Set};
    use super::*;
    use crate::{EapTrace, Identity};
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
        crate::migrate_v5(&mut db)?;
        db.execute_batch(
            "INSERT INTO nas_devices VALUES ('n',1);
             INSERT INTO users VALUES ('u','user','active'), ('off','inactive','disabled');
             INSERT INTO devices VALUES ('a','u','active'), ('b','u','active'),
                ('disabled','u','disabled'), ('inactive','off','active'), ('empty','u','active');
             INSERT INTO device_policies VALUES ('b',20,1), ('disabled',10,3), ('inactive',10,3);
             INSERT INTO certificates VALUES ('live','ca',x'01','u','a',0,unixepoch()+3600),
                ('old','ca',x'02','u','a',0,unixepoch()+3600);
             INSERT INTO certificate_fingerprints VALUES ('live',zeroblob(32)), ('old',randomblob(32));
             INSERT INTO certificate_revocations VALUES ('old','original','lost',7);",
        )?;
        crate::migrate_v6(&mut db)?;
        crate::migrate_v16(&mut db)?;
        db.execute("INSERT INTO device_policies VALUES ('a',10,3)", [])?;
        for (actor, token, role, enabled) in [
            ("operator", ADMIN, "admin", true),
            ("reader", [2; 32], "viewer", true),
            ("former", [3; 32], "admin", false),
        ] {
            db.execute(
                "INSERT INTO local_operators VALUES (?1,?2,?3,?4)",
                params![actor, &Sha256::digest(token)[..], role, enabled],
            )?;
        }
        Ok(Store(db))
    }

    #[test]
    fn policy_read_checks_roles_and_owner_without_requiring_a_grant() -> rusqlite::Result<()> {
        let store = fixture()?;
        let before = store.0.total_changes();
        for token in [ADMIN, [2; 32]] {
            assert_eq!(
                store.current_policy(&token, "a"),
                Ok(PolicySnapshot {
                    vlan: 10,
                    version: 3
                })
            );
            for device in ["A", "disabled", "inactive", "empty", "missing"] {
                assert_eq!(
                    store.current_policy(&token, device),
                    Err(PolicyError::Conflict)
                );
            }
        }
        for token in [[3; 32], [4; 32]] {
            for device in ["a", "missing"] {
                assert_eq!(
                    store.current_policy(&token, device),
                    Err(PolicyError::Forbidden)
                );
            }
        }
        assert_eq!(store.0.total_changes(), before);
        Ok(())
    }

    #[test]
    fn only_an_enabled_admin_can_change_an_active_current_policy() -> rusqlite::Result<()> {
        let mut store = fixture()?;
        let before = store.0.total_changes();
        for token in [[2; 32], [3; 32], [4; 32]] {
            for device in ["a", "missing"] {
                for action in [Set(20), Rollback(1)] {
                    assert_eq!(
                        store.change_policy(&token, device, 3, action),
                        Err(PolicyError::Forbidden)
                    );
                }
            }
        }
        for device in ["disabled", "inactive", "empty", "missing"] {
            assert_eq!(
                store.change_policy(&ADMIN, device, 3, Set(20)),
                Err(PolicyError::Conflict)
            );
        }
        for (version, action) in [
            (0, Set(1)),
            (3, Set(0)),
            (3, Set(4095)),
            (3, Rollback(0)),
            (3, Rollback(3)),
            (3, Rollback(4)),
        ] {
            assert_eq!(
                store.change_policy(&ADMIN, "a", version, action),
                Err(PolicyError::Invalid)
            );
        }
        // Only device b has a historical version 1.
        assert_eq!(
            store.change_policy(&ADMIN, "a", 3, Rollback(1)),
            Err(PolicyError::Conflict)
        );
        assert_eq!(store.0.total_changes(), before);
        Ok(())
    }

    #[test]
    fn conflicting_legacy_revisions_require_fresh_provisioning() -> rusqlite::Result<()> {
        let mut store = fixture()?;
        store.0.execute_batch(
            "INSERT INTO grants VALUES ('legacy','n','live','legacy',3,20,1);
             INSERT INTO policy_history VALUES ('a',3,10);",
        )?;
        // The live policy and the upgrade snapshot agree, but a legacy grant
        // would assign a different VLAN to that same revision.
        assert_eq!(
            store.current_policy(&ADMIN, "a"),
            Err(PolicyError::Conflict)
        );
        assert_eq!(
            store.change_policy(&ADMIN, "a", 3, Set(30)),
            Err(PolicyError::Conflict)
        );
        store.0.execute(
            "UPDATE device_policies SET policy_version=4 WHERE device_id='a'",
            [],
        )?;
        assert_eq!(
            store.change_policy(&ADMIN, "a", 4, Rollback(3)),
            Err(PolicyError::Conflict)
        );
        assert_eq!(
            store.change_policy(&ADMIN, "a", 4, Set(30)),
            Ok(PolicySnapshot {
                vlan: 30,
                version: 5
            })
        );
        for (version, vlan) in [(4, 10), (5, 40), (i64::MAX, 30)] {
            store.0.execute(
                "UPDATE device_policies SET policy_version=?1,vlan_id=?2 WHERE device_id='a'",
                [version, vlan],
            )?;
            assert_eq!(
                store.change_policy(&ADMIN, "a", version, Set(20)),
                Err(PolicyError::Conflict)
            );
        }
        Ok(())
    }

    #[test]
    fn rollback_restores_only_the_vlan_and_invalidates_old_grants() -> rusqlite::Result<()> {
        let mut store = fixture()?;
        let peer = Identity {
            issuer_id: "ca",
            serial: &[1],
            fingerprint: &[0; 32],
        };
        let trace = EapTrace {
            nas_id: "n",
            family: 6,
            identifier: 12,
            tls_version: Some("TLS1.3"),
            tls_group: Some("X25519MLKEM768"),
            mode: "preferred",
        };
        let original = store.policy_snapshot(&peer)?.unwrap();
        store.admit(&trace, &peer, "grant")?.unwrap();
        assert!(store.grant_valid("n", "grant")?);
        assert_eq!(
            store.change_policy(&ADMIN, "a", 3, Set(4094)),
            Ok(PolicySnapshot {
                vlan: 4094,
                version: 4
            })
        );
        assert!(!store.grant_valid("n", "grant")?);
        assert_eq!(
            store.change_policy(&ADMIN, "a", 3, Set(1)),
            Err(PolicyError::Conflict)
        );
        assert_eq!(
            store.change_policy(&ADMIN, "a", 4, Rollback(3)),
            Ok(PolicySnapshot {
                vlan: 10,
                version: 5
            })
        );
        assert!(!store.grant_valid("n", "grant")?);
        assert_eq!(
            store.admit_checked(&trace, &peer, "pending", original)?,
            Err("reject_policy_changed")
        );
        store.admit(&trace, &peer, "fresh")?.unwrap();
        assert!(store.grant_valid("n", "fresh")?);
        for sql in [
            "SELECT 1 FROM certificate_revocations JOIN revocation_outbox USING(cert_id)
             WHERE cert_id='old' AND actor='original' AND revoked_at=7",
            "SELECT 1 FROM audit_logs WHERE actor='operator' AND action='policy_set'
             AND target_id='a' AND reason='version=4'",
            "SELECT 1 FROM audit_logs WHERE actor='operator' AND action='policy_rolled_back'
             AND target_id='a' AND reason='version=5,restored_from=3'",
            "SELECT 1 FROM policy_history WHERE device_id='a' AND policy_version=4 AND vlan_id=4094",
            "SELECT 1 FROM policy_history WHERE device_id='a' AND policy_version=5 AND vlan_id=10",
            "SELECT 1 FROM device_policies WHERE device_id='b' AND policy_version=1 AND vlan_id=20",
        ] {
            assert!(store.0.prepare(sql)?.exists([])?, "{sql}");
        }
        Ok(())
    }

    #[test]
    fn ignored_writes_roll_back_policy_history_and_audit() -> rusqlite::Result<()> {
        let mut store = fixture()?;
        for operation in [
            "INSERT ON policy_history",
            "UPDATE ON device_policies",
            "INSERT ON audit_logs",
        ] {
            store.0.execute_batch(&format!(
                "CREATE TEMP TRIGGER skip_write BEFORE {operation} BEGIN SELECT RAISE(IGNORE); END;"
            ))?;
            assert_eq!(
                store.change_policy(&ADMIN, "a", 3, Set(1)),
                Err(PolicyError::Storage)
            );
            assert!(store.0.prepare(
                "SELECT 1 FROM device_policies WHERE device_id='a' AND vlan_id=10 AND policy_version=3
                 AND NOT EXISTS (SELECT 1 FROM policy_history WHERE device_id='a')
                 AND NOT EXISTS (SELECT 1 FROM audit_logs WHERE target_id='a')"
            )?.exists([])?);
            store.0.execute_batch("DROP TRIGGER skip_write;")?;
        }
        assert_eq!(
            store.change_policy(&ADMIN, "a", 3, Set(1)),
            Ok(PolicySnapshot {
                vlan: 1,
                version: 4
            })
        );
        Ok(())
    }
}
