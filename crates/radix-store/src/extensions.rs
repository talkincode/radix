//! Public extension surface for downstream editions (idempotent offboarding events
//! and paginated read-only compliance evidence snapshots).
use crate::{
    ConsoleError, EnforcementSummary, OperatorAuth, OperatorCapability, Store, UserKind,
    lifecycle::audit, operator_with_capability,
};
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExternalEventKind {
    DisableDevice,
    DisableUser,
}

impl ExternalEventKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DisableDevice => "disable_device",
            Self::DisableUser => "disable_user",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ExternalEventInput<'a> {
    pub source: &'a str,
    pub event_id: &'a str,
    pub sequence: i64,
    pub kind: ExternalEventKind,
    pub target_id: &'a str,
    pub reason: &'a str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExternalEventOutcome {
    pub duplicate: bool,
    pub applied_sequence: i64,
    pub revoked_certs: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvidenceCursor {
    pub after_id: i64,
    pub limit: u16,
}

#[derive(Clone, Debug, Default)]
pub struct EvidenceFilter<'a> {
    pub device_id: Option<&'a str>,
    pub since: Option<i64>,
    pub until: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceSnapshotItem {
    pub cursor_id: i64,
    pub device_id: String,
    pub cert_id: String,
    pub owner_kind: UserKind,
    pub owner_department: Option<String>,
    pub revoked_at: i64,
    pub reason: String,
    pub outbox_queued_at: Option<i64>,
    pub observations: EnforcementSummary,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceSnapshotPage {
    pub items: Vec<EvidenceSnapshotItem>,
    pub next_after_id: Option<i64>,
}

fn valid_text(value: &str, max: usize) -> Result<&str, ConsoleError> {
    if value.is_empty()
        || value.len() > max
        || value.trim() != value
        || value.chars().any(char::is_control)
    {
        return Err(ConsoleError::Invalid);
    }
    Ok(value)
}

fn revoke_device_certs(
    tx: &Transaction<'_>,
    device_id: &str,
    actor: &str,
    reason: &str,
    now: i64,
) -> rusqlite::Result<u64> {
    tx.execute(
        "UPDATE devices SET status='disabled' WHERE id=?1 AND status='active'",
        params![device_id],
    )?;
    let mut stmt = tx.prepare(
        "SELECT c.id FROM certificates c
         WHERE c.device_id=?1
           AND NOT EXISTS (SELECT 1 FROM certificate_revocations r WHERE r.cert_id=c.id)",
    )?;
    let cert_ids: Vec<String> = stmt
        .query_map(params![device_id], |r| r.get(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    drop(stmt);
    let mut revoked = 0u64;
    for cert_id in cert_ids {
        tx.execute(
            "INSERT INTO certificate_revocations(cert_id,actor,reason,revoked_at)
             VALUES (?1,?2,?3,?4)",
            params![cert_id, actor, reason, now],
        )?;
        revoked += 1;
    }
    Ok(revoked)
}

impl Store {
    /// Apply an idempotent, monotonically ordered external disable/offboarding
    /// event inside a single IMMEDIATE transaction. Replays return `duplicate = true`.
    /// Older sequence numbers are rejected without ever re-enabling access.
    pub fn apply_external_event_as<'a>(
        &mut self,
        auth: impl Into<OperatorAuth<'a>>,
        input: &ExternalEventInput<'_>,
    ) -> Result<ExternalEventOutcome, ConsoleError> {
        let source = valid_text(input.source, 128)?;
        let event_id = valid_text(input.event_id, 128)?;
        let target_id = valid_text(input.target_id, 128)?;
        let reason = valid_text(input.reason, 256)?;
        if input.sequence <= 0 {
            return Err(ConsoleError::Invalid);
        }

        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let actor = operator_with_capability(&tx, auth.into(), OperatorCapability::RevokeDevice)?
            .ok_or(ConsoleError::Forbidden)?;

        if let Some((existing_seq, existing_revoked)) = tx
            .query_row(
                "SELECT sequence, revoked_certs FROM external_events
                 WHERE source=?1 AND event_id=?2",
                params![source, event_id],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
            )
            .optional()?
        {
            return Ok(ExternalEventOutcome {
                duplicate: true,
                applied_sequence: existing_seq,
                revoked_certs: existing_revoked as u64,
            });
        }

        let max_seq: Option<i64> = tx.query_row(
            "SELECT max(sequence) FROM external_events WHERE source=?1 AND target_id=?2",
            params![source, target_id],
            |r| r.get(0),
        )?;
        if max_seq.is_some_and(|seen| input.sequence <= seen) {
            return Err(ConsoleError::Conflict);
        }

        let now: i64 = tx.query_row("SELECT unixepoch()", [], |r| r.get(0))?;
        let revoked_certs = match input.kind {
            ExternalEventKind::DisableDevice => {
                let exists: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM devices WHERE id=?1)",
                    params![target_id],
                    |r| r.get(0),
                )?;
                if !exists {
                    return Err(ConsoleError::Conflict);
                }
                revoke_device_certs(&tx, target_id, &actor, reason, now)?
            }
            ExternalEventKind::DisableUser => {
                let exists: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM users WHERE id=?1)",
                    params![target_id],
                    |r| r.get(0),
                )?;
                if !exists {
                    return Err(ConsoleError::Conflict);
                }
                tx.execute(
                    "UPDATE users SET status='disabled' WHERE id=?1 AND status='active'",
                    params![target_id],
                )?;
                let mut stmt = tx.prepare("SELECT id FROM devices WHERE user_id=?1 ORDER BY id")?;
                let device_ids: Vec<String> = stmt
                    .query_map(params![target_id], |r| r.get(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                drop(stmt);
                let mut total = 0u64;
                for dev_id in device_ids {
                    total += revoke_device_certs(&tx, &dev_id, &actor, reason, now)?;
                }
                total
            }
        };

        tx.execute(
            "INSERT INTO external_events(source,event_id,sequence,action,target_id,actor,reason,revoked_certs,applied_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![
                source,
                event_id,
                input.sequence,
                input.kind.as_str(),
                target_id,
                actor,
                reason,
                revoked_certs as i64,
                now,
            ],
        )?;
        let audit_reason = format!(
            "source={source} seq={} revoked={revoked_certs}",
            input.sequence
        );
        audit(
            &tx,
            &actor,
            "external_event_applied",
            target_id,
            &audit_reason,
        )?;
        tx.commit()?;

        Ok(ExternalEventOutcome {
            duplicate: false,
            applied_sequence: input.sequence,
            revoked_certs,
        })
    }

    /// Paginated read-only revocation and enforcement evidence snapshot cursor
    /// for compliance reporting. Unobserved dimensions remain `None` (`unknown`).
    pub fn evidence_snapshot<'a>(
        &self,
        auth: impl Into<OperatorAuth<'a>>,
        filter: &EvidenceFilter<'_>,
        cursor: EvidenceCursor,
    ) -> Result<EvidenceSnapshotPage, ConsoleError> {
        if cursor.after_id < 0 || !(1..=500).contains(&cursor.limit) {
            return Err(ConsoleError::Invalid);
        }
        let device_id = filter.device_id.map(|d| valid_text(d, 128)).transpose()?;
        if let (Some(since), Some(until)) = (filter.since, filter.until)
            && since > until
        {
            return Err(ConsoleError::Invalid);
        }

        let tx = self.0.unchecked_transaction()?;
        operator_with_capability(&tx, auth.into(), OperatorCapability::Audit)?
            .ok_or(ConsoleError::Forbidden)?;

        let fetch = i64::from(cursor.limit) + 1;
        let mut stmt = tx.prepare(
            "SELECT r.rowid, c.device_id, r.cert_id, r.revoked_at, r.reason, o.queued_at,
                    coalesce(up.user_kind,'employee'), up.department
             FROM certificate_revocations r
             JOIN certificates c ON c.id=r.cert_id
             LEFT JOIN user_profiles up ON up.user_id=c.user_id
             LEFT JOIN revocation_outbox o ON o.cert_id=r.cert_id
             WHERE r.rowid > ?1
               AND (?2 IS NULL OR c.device_id=?2)
               AND (?3 IS NULL OR r.revoked_at>=?3)
               AND (?4 IS NULL OR r.revoked_at<=?4)
             ORDER BY r.rowid ASC
             LIMIT ?5",
        )?;
        struct EvidenceRow {
            rowid: i64,
            device_id: String,
            cert_id: String,
            revoked_at: i64,
            reason: String,
            outbox_queued_at: Option<i64>,
            owner_kind_str: String,
            owner_department: Option<String>,
        }
        let rows: Vec<EvidenceRow> = stmt
            .query_map(
                params![
                    cursor.after_id,
                    device_id,
                    filter.since,
                    filter.until,
                    fetch
                ],
                |r| {
                    Ok(EvidenceRow {
                        rowid: r.get(0)?,
                        device_id: r.get(1)?,
                        cert_id: r.get(2)?,
                        revoked_at: r.get(3)?,
                        reason: r.get(4)?,
                        outbox_queued_at: r.get(5)?,
                        owner_kind_str: r.get(6)?,
                        owner_department: r.get(7)?,
                    })
                },
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(stmt);

        let has_next = rows.len() > usize::from(cursor.limit);
        let mut items = Vec::with_capacity(rows.len().min(usize::from(cursor.limit)));
        for row in rows.into_iter().take(usize::from(cursor.limit)) {
            let owner_kind = UserKind::parse(&row.owner_kind_str).ok_or(ConsoleError::Storage)?;
            let observations = crate::enforcement_obs::latest_for_device(&tx, &row.device_id)?;
            items.push(EvidenceSnapshotItem {
                cursor_id: row.rowid,
                device_id: row.device_id,
                cert_id: row.cert_id,
                owner_kind,
                owner_department: row.owner_department,
                revoked_at: row.revoked_at,
                reason: row.reason,
                outbox_queued_at: row.outbox_queued_at,
                observations,
            });
        }
        let next_after_id = has_next
            .then(|| items.last().map(|item| item.cursor_id))
            .flatten();
        Ok(EvidenceSnapshotPage {
            items,
            next_after_id,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FleetUserRecord {
    pub id: String,
    pub username: String,
    pub active: bool,
    pub kind: UserKind,
    pub department: Option<String>,
    pub expires_at: Option<i64>,
    pub profile_version: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FleetDeviceRecord {
    pub id: String,
    pub user_id: String,
    pub active: bool,
    pub vlan_id: Option<u16>,
    pub policy_version: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FleetCertificateRecord {
    pub id: String,
    pub issuer_id: String,
    pub serial: Vec<u8>,
    pub user_id: String,
    pub device_id: String,
    pub not_before: i64,
    pub not_after: i64,
    pub fingerprint: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FleetRevocationRecord {
    pub cert_id: String,
    pub actor: String,
    pub reason: String,
    pub revoked_at: i64,
}

/// Public-key-only identity, device, certificate, and revocation snapshot for
/// autonomous branch synchronization. Contains no private keys, invitations,
/// issuance receipts, or raw contact PII.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FleetSyncSnapshot {
    pub users: Vec<FleetUserRecord>,
    pub devices: Vec<FleetDeviceRecord>,
    pub certificates: Vec<FleetCertificateRecord>,
    pub revocations: Vec<FleetRevocationRecord>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FleetSyncOutcome {
    pub users_upserted: u64,
    pub devices_upserted: u64,
    pub certs_inserted: u64,
    pub revocations_applied: u64,
    pub already_revoked: u64,
    pub revoked_protected: u64,
}

impl Store {
    /// Export a read-only public-key-only snapshot of users (without contact PII),
    /// devices, certificates/fingerprints, and revocations for branch sync.
    pub fn export_fleet_snapshot_as<'a>(
        &self,
        auth: impl Into<OperatorAuth<'a>>,
    ) -> Result<FleetSyncSnapshot, ConsoleError> {
        let tx = self.0.unchecked_transaction()?;
        operator_with_capability(&tx, auth.into(), OperatorCapability::Audit)?
            .ok_or(ConsoleError::Forbidden)?;

        let mut users = Vec::new();
        {
            let mut stmt = tx.prepare(
                "SELECT u.id, u.username, u.status='active',
                        coalesce(up.user_kind,'employee'), up.department,
                        up.expires_at, coalesce(up.profile_version,1)
                 FROM users u
                 LEFT JOIN user_profiles up ON up.user_id=u.id
                 ORDER BY u.id ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, bool>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<i64>>(5)?,
                    r.get::<_, i64>(6)?,
                ))
            })?;
            for row in rows {
                let (id, username, active, kind_s, department, expires_at, profile_version) = row?;
                let kind = UserKind::parse(&kind_s).ok_or(ConsoleError::Storage)?;
                users.push(FleetUserRecord {
                    id,
                    username,
                    active,
                    kind,
                    department,
                    expires_at,
                    profile_version,
                });
            }
        }

        let mut devices = Vec::new();
        {
            let mut stmt = tx.prepare(
                "SELECT d.id, d.user_id, d.status='active', p.vlan_id, p.policy_version
                 FROM devices d
                 LEFT JOIN device_policies p ON p.device_id=d.id
                 ORDER BY d.id ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(FleetDeviceRecord {
                    id: r.get(0)?,
                    user_id: r.get(1)?,
                    active: r.get(2)?,
                    vlan_id: r.get(3)?,
                    policy_version: r.get(4)?,
                })
            })?;
            for row in rows {
                devices.push(row?);
            }
        }

        let mut certificates = Vec::new();
        {
            let mut stmt = tx.prepare(
                "SELECT c.id, c.issuer_id, c.serial, c.user_id, c.device_id,
                        c.not_before, c.not_after, f.fingerprint
                 FROM certificates c
                 JOIN certificate_fingerprints f ON f.cert_id=c.id
                 ORDER BY c.id ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(FleetCertificateRecord {
                    id: r.get(0)?,
                    issuer_id: r.get(1)?,
                    serial: r.get(2)?,
                    user_id: r.get(3)?,
                    device_id: r.get(4)?,
                    not_before: r.get(5)?,
                    not_after: r.get(6)?,
                    fingerprint: r.get(7)?,
                })
            })?;
            for row in rows {
                certificates.push(row?);
            }
        }

        let mut revocations = Vec::new();
        {
            let mut stmt = tx.prepare(
                "SELECT cert_id, actor, reason, revoked_at
                 FROM certificate_revocations
                 ORDER BY cert_id ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(FleetRevocationRecord {
                    cert_id: r.get(0)?,
                    actor: r.get(1)?,
                    reason: r.get(2)?,
                    revoked_at: r.get(3)?,
                })
            })?;
            for row in rows {
                revocations.push(row?);
            }
        }

        Ok(FleetSyncSnapshot {
            users,
            devices,
            certificates,
            revocations,
        })
    }

    /// Atomically import a public-key-only fleet snapshot into an autonomous
    /// branch store. Enforces monotonic tombstones: already-disabled users or
    /// devices and already-revoked certificates can never be re-enabled by a
    /// stale or replayed snapshot.
    pub fn import_fleet_snapshot_as<'a>(
        &mut self,
        auth: impl Into<OperatorAuth<'a>>,
        snapshot: &FleetSyncSnapshot,
        default_vlan: Option<u16>,
    ) -> Result<FleetSyncOutcome, ConsoleError> {
        if let Some(vlan) = default_vlan
            && !(1..=4094).contains(&vlan)
        {
            return Err(ConsoleError::Invalid);
        }
        let caller = auth.into();
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let actor = operator_with_capability(&tx, caller, OperatorCapability::RevokeDevice)?
            .ok_or(ConsoleError::Forbidden)?;
        if operator_with_capability(&tx, caller, OperatorCapability::ChangePolicy)?.is_none() {
            return Err(ConsoleError::Forbidden);
        }

        let mut outcome = FleetSyncOutcome::default();

        for user in &snapshot.users {
            valid_text(&user.id, 128)?;
            valid_text(&user.username, 128)?;
            if user.profile_version <= 0 {
                return Err(ConsoleError::Invalid);
            }
            if let Some(dept) = user.department.as_deref() {
                valid_text(dept, 80)?;
            }
            if user.expires_at.is_some_and(|ts| ts <= 0) {
                return Err(ConsoleError::Invalid);
            }
            let existing: Option<(String, String)> = tx
                .query_row(
                    "SELECT username, status FROM users WHERE id=?1",
                    [&user.id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            match existing {
                Some((existing_name, existing_status)) => {
                    if existing_name != user.username {
                        return Err(ConsoleError::Conflict);
                    }
                    // Monotonic disablement: never re-enable a locally disabled user.
                    if existing_status == "disabled" && user.active {
                        outcome.revoked_protected += 1;
                    } else if existing_status == "active" && !user.active {
                        tx.execute("UPDATE users SET status='disabled' WHERE id=?1", [&user.id])?;
                        outcome.users_upserted += 1;
                    }
                }
                None => {
                    let status = if user.active { "active" } else { "disabled" };
                    tx.execute(
                        "INSERT INTO users(id,username,status) VALUES (?1,?2,?3)",
                        params![user.id, user.username, status],
                    )?;
                    outcome.users_upserted += 1;
                }
            }
            let existing_ver: Option<i64> = tx
                .query_row(
                    "SELECT profile_version FROM user_profiles WHERE user_id=?1",
                    [&user.id],
                    |r| r.get(0),
                )
                .optional()?;
            if existing_ver.is_none_or(|v| user.profile_version > v) {
                tx.execute(
                    "INSERT INTO user_profiles(user_id,user_kind,department,contact,expires_at,profile_version)
                     VALUES (?1,?2,?3,NULL,?4,?5)
                     ON CONFLICT(user_id) DO UPDATE SET
                        user_kind=excluded.user_kind,
                        department=excluded.department,
                        expires_at=excluded.expires_at,
                        profile_version=excluded.profile_version",
                    params![
                        user.id,
                        user.kind.as_str(),
                        user.department,
                        user.expires_at,
                        user.profile_version
                    ],
                )?;
            }
        }

        for device in &snapshot.devices {
            valid_text(&device.id, 128)?;
            valid_text(&device.user_id, 128)?;
            if let Some(vlan) = device.vlan_id
                && !(1..=4094).contains(&vlan)
            {
                return Err(ConsoleError::Invalid);
            }
            let existing: Option<(String, String)> = tx
                .query_row(
                    "SELECT user_id, status FROM devices WHERE id=?1",
                    [&device.id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            match existing {
                Some((existing_owner, existing_status)) => {
                    if existing_owner != device.user_id {
                        return Err(ConsoleError::Conflict);
                    }
                    // Monotonic disablement: never re-enable a locally disabled device.
                    if existing_status == "disabled" && device.active {
                        outcome.revoked_protected += 1;
                    } else if existing_status == "active" && !device.active {
                        tx.execute(
                            "UPDATE devices SET status='disabled' WHERE id=?1",
                            [&device.id],
                        )?;
                        outcome.devices_upserted += 1;
                    }
                }
                None => {
                    let status = if device.active { "active" } else { "disabled" };
                    tx.execute(
                        "INSERT INTO devices(id,user_id,status) VALUES (?1,?2,?3)",
                        params![device.id, device.user_id, status],
                    )?;
                    outcome.devices_upserted += 1;
                    if let Some(vlan) = device.vlan_id.or(default_vlan) {
                        let ver = device.policy_version.unwrap_or(1).max(1);
                        tx.execute(
                            "INSERT INTO device_policies(device_id,vlan_id,policy_version)
                             VALUES (?1,?2,?3)",
                            params![device.id, vlan, ver],
                        )?;
                        tx.execute(
                            "INSERT INTO policy_history(device_id,policy_version,vlan_id)
                             VALUES (?1,?2,?3)",
                            params![device.id, ver, vlan],
                        )?;
                    }
                }
            }
        }

        for cert in &snapshot.certificates {
            valid_text(&cert.id, 128)?;
            valid_text(&cert.issuer_id, 128)?;
            valid_text(&cert.user_id, 128)?;
            valid_text(&cert.device_id, 128)?;
            if cert.serial.is_empty()
                || cert.serial.len() > 20
                || cert.serial[0] == 0
                || cert.not_after <= cert.not_before
            {
                return Err(ConsoleError::Invalid);
            }
            let existing: Option<FleetCertificateRecord> = tx
                .query_row(
                    "SELECT c.id, c.issuer_id, c.serial, c.user_id, c.device_id,
                            c.not_before, c.not_after, f.fingerprint
                     FROM certificates c
                     JOIN certificate_fingerprints f ON f.cert_id=c.id
                     WHERE c.id=?1",
                    [&cert.id],
                    |r| {
                        Ok(FleetCertificateRecord {
                            id: r.get(0)?,
                            issuer_id: r.get(1)?,
                            serial: r.get(2)?,
                            user_id: r.get(3)?,
                            device_id: r.get(4)?,
                            not_before: r.get(5)?,
                            not_after: r.get(6)?,
                            fingerprint: r.get(7)?,
                        })
                    },
                )
                .optional()?;
            match existing {
                Some(current) => {
                    if current != *cert {
                        return Err(ConsoleError::Conflict);
                    }
                }
                None => {
                    tx.execute(
                        "INSERT INTO certificates(id,issuer_id,serial,user_id,device_id,not_before,not_after)
                         VALUES (?1,?2,?3,?4,?5,?6,?7)",
                        params![
                            cert.id,
                            cert.issuer_id,
                            cert.serial,
                            cert.user_id,
                            cert.device_id,
                            cert.not_before,
                            cert.not_after
                        ],
                    )?;
                    tx.execute(
                        "INSERT INTO certificate_fingerprints(cert_id,fingerprint)
                         VALUES (?1,?2)",
                        params![cert.id, cert.fingerprint],
                    )?;
                    outcome.certs_inserted += 1;
                }
            }
        }

        for rev in &snapshot.revocations {
            valid_text(&rev.cert_id, 128)?;
            valid_text(&rev.actor, 128)?;
            valid_text(&rev.reason, 256)?;
            if rev.revoked_at <= 0 {
                return Err(ConsoleError::Invalid);
            }
            let exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM certificate_revocations WHERE cert_id=?1)",
                [&rev.cert_id],
                |r| r.get(0),
            )?;
            if exists {
                outcome.already_revoked += 1;
            } else {
                tx.execute(
                    "INSERT INTO certificate_revocations(cert_id,actor,reason,revoked_at)
                     VALUES (?1,?2,?3,?4)",
                    params![rev.cert_id, rev.actor, rev.reason, rev.revoked_at],
                )?;
                outcome.revocations_applied += 1;
            }
        }

        let summary = format!(
            "users={},devices={},certs={},revoked={},already_revoked={},protected={}",
            outcome.users_upserted,
            outcome.devices_upserted,
            outcome.certs_inserted,
            outcome.revocations_applied,
            outcome.already_revoked,
            outcome.revoked_protected
        );
        audit(&tx, &actor, "fleet_snapshot_imported", "fleet", &summary)?;

        tx.commit()?;
        Ok(outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ConsoleRole;

    #[test]
    fn external_events_are_idempotent_ordered_authorized_and_atomic() {
        let dir = std::env::temp_dir().join(format!("radix-ext-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut store = Store::open(&dir.join("test.db")).unwrap();
        let admin = [0x11; 32];
        let viewer = [0x22; 32];
        store.bootstrap_local_operator("admin-1", &admin).unwrap();
        store
            .create_local_operator_as(
                OperatorAuth::Token(&admin),
                "viewer-1",
                ConsoleRole::Viewer,
                &viewer,
            )
            .unwrap();
        store
            .create_user_as(OperatorAuth::Token(&admin), "alice", "Alice")
            .unwrap();
        store
            .create_device_as(
                OperatorAuth::Token(&admin),
                "dev-a",
                "alice",
                10,
                None,
                None,
            )
            .unwrap();
        store
            .create_device_as(
                OperatorAuth::Token(&admin),
                "dev-b",
                "alice",
                20,
                None,
                None,
            )
            .unwrap();
        let now: i64 = store
            .0
            .query_row("SELECT unixepoch()", [], |r| r.get(0))
            .unwrap();
        store
            .0
            .execute_batch(&format!(
                "INSERT INTO certificates VALUES ('c1','ca',X'01','alice','dev-a',{},{}),
                                                  ('c2','ca',X'02','alice','dev-b',{},{});
                 INSERT INTO certificate_fingerprints VALUES ('c1',randomblob(32)),('c2',randomblob(32));",
                now - 1000,
                now + 1000,
                now - 1000,
                now + 1000,
            ))
            .unwrap();

        let evt = ExternalEventInput {
            source: "scim-idp",
            event_id: "evt-1",
            sequence: 5,
            kind: ExternalEventKind::DisableUser,
            target_id: "alice",
            reason: "offboarded",
        };
        // Viewer denied.
        assert_eq!(
            store.apply_external_event_as(OperatorAuth::Token(&viewer), &evt),
            Err(ConsoleError::Forbidden)
        );
        // Audit failure rolls back both revocations and external_events row.
        store
            .0
            .execute_batch(
                "CREATE TRIGGER fail_ext_audit BEFORE INSERT ON audit_logs
                 WHEN NEW.action='external_event_applied'
                 BEGIN SELECT RAISE(ABORT, 'audit failure'); END;",
            )
            .unwrap();
        assert!(
            store
                .apply_external_event_as(OperatorAuth::Token(&admin), &evt)
                .is_err()
        );
        assert_eq!(
            store
                .0
                .query_row("SELECT count(*) FROM certificate_revocations", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
        store.0.execute("DROP TRIGGER fail_ext_audit", []).unwrap();

        // First application revokes both devices' certs atomically.
        let out = store
            .apply_external_event_as(OperatorAuth::Token(&admin), &evt)
            .unwrap();
        assert_eq!(
            out,
            ExternalEventOutcome {
                duplicate: false,
                applied_sequence: 5,
                revoked_certs: 2,
            }
        );
        // Replay is strictly idempotent.
        let replay = store
            .apply_external_event_as(OperatorAuth::Token(&admin), &evt)
            .unwrap();
        assert!(replay.duplicate);
        assert_eq!(replay.applied_sequence, 5);
        // Older sequence rejected without mutating state.
        assert_eq!(
            store.apply_external_event_as(
                OperatorAuth::Token(&admin),
                &ExternalEventInput {
                    event_id: "evt-old",
                    sequence: 4,
                    ..evt
                }
            ),
            Err(ConsoleError::Conflict)
        );

        // Append-only triggers block mutation/deletion.
        assert!(
            store
                .0
                .execute(
                    "UPDATE external_events SET sequence=99 WHERE source='scim-idp'",
                    []
                )
                .is_err()
        );
        assert!(
            store
                .0
                .execute("DELETE FROM external_events WHERE source='scim-idp'", [])
                .is_err()
        );

        // Paginated read-only evidence snapshot works for viewer and preserves unknowns.
        let page1 = store
            .evidence_snapshot(
                OperatorAuth::Token(&viewer),
                &EvidenceFilter::default(),
                EvidenceCursor {
                    after_id: 0,
                    limit: 1,
                },
            )
            .unwrap();
        assert_eq!(page1.items.len(), 1);
        assert!(page1.next_after_id.is_some());
        assert!(page1.items[0].observations.endpoint_ipv4_probe.is_none());
        assert!(page1.items[0].observations.endpoint_ipv6_probe.is_none());

        let page2 = store
            .evidence_snapshot(
                OperatorAuth::Token(&viewer),
                &EvidenceFilter::default(),
                EvidenceCursor {
                    after_id: page1.next_after_id.unwrap(),
                    limit: 1,
                },
            )
            .unwrap();
        assert_eq!(page2.items.len(), 1);
        assert!(page2.next_after_id.is_none());

        // Disabled/unknown token denied.
        assert_eq!(
            store.evidence_snapshot(
                OperatorAuth::Token(&[0x99; 32]),
                &EvidenceFilter::default(),
                EvidenceCursor {
                    after_id: 0,
                    limit: 10,
                },
            ),
            Err(ConsoleError::Forbidden)
        );

        // Managed operator with Diagnostics only (no Audit bit) is denied evidence_snapshot,
        // while a dedicated Audit-only operator is allowed.
        use sha2::Digest;
        store
            .0
            .execute(
                "INSERT INTO local_operators(id,token_hash,role,enabled) VALUES('browser/diag-only',?1,'viewer',1)",
                params![&sha2::Sha256::digest([0x51u8; 32])[..]],
            )
            .unwrap();
        store
            .0
            .execute(
                "INSERT INTO browser_operators(operator_id,username,password_hash,user_handle,revision,must_change_password,access_level,capabilities)
                 VALUES('browser/diag-only','diag-only','$argon2id$v=19$m=1,t=1,p=1$dummy',?1,1,0,'viewer',?2)",
                params![&[0x11u8; 16][..], OperatorCapability::Diagnostics as u8],
            )
            .unwrap();
        store
            .0
            .execute(
                "INSERT INTO local_operators(id,token_hash,role,enabled) VALUES('browser/auditor',?1,'viewer',1)",
                params![&sha2::Sha256::digest([0x52u8; 32])[..]],
            )
            .unwrap();
        store
            .0
            .execute(
                "INSERT INTO browser_operators(operator_id,username,password_hash,user_handle,revision,must_change_password,access_level,capabilities)
                 VALUES('browser/auditor','auditor','$argon2id$v=19$m=1,t=1,p=1$dummy',?1,1,0,'viewer',?2)",
                params![&[0x22u8; 16][..], OperatorCapability::Audit as u8],
            )
            .unwrap();

        assert_eq!(
            store.evidence_snapshot(
                OperatorAuth::Browser {
                    id: "browser/diag-only",
                    revision: 1,
                },
                &EvidenceFilter::default(),
                EvidenceCursor {
                    after_id: 0,
                    limit: 10,
                },
            ),
            Err(ConsoleError::Forbidden)
        );
        let audit_page = store
            .evidence_snapshot(
                OperatorAuth::Browser {
                    id: "browser/auditor",
                    revision: 1,
                },
                &EvidenceFilter::default(),
                EvidenceCursor {
                    after_id: 0,
                    limit: 10,
                },
            )
            .unwrap();
        assert_eq!(audit_page.items.len(), 2);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn fleet_sync_is_keyless_idempotent_monotonic_and_atomic() {
        let dir = std::env::temp_dir().join(format!("radix-fleet-sync-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let admin = [0x11; 32];
        let viewer = [0x22; 32];
        let mut hub = Store::open(&dir.join("hub.db")).unwrap();
        let mut branch = Store::open(&dir.join("branch.db")).unwrap();
        for store in [&mut hub, &mut branch] {
            store.bootstrap_local_operator("admin-1", &admin).unwrap();
            store
                .create_local_operator_as(
                    OperatorAuth::Token(&admin),
                    "viewer-1",
                    ConsoleRole::Viewer,
                    &viewer,
                )
                .unwrap();
        }
        hub.create_user_as(OperatorAuth::Token(&admin), "alice", "Alice")
            .unwrap();
        hub.create_device_as(
            OperatorAuth::Token(&admin),
            "dev-a",
            "alice",
            20,
            None,
            None,
        )
        .unwrap();
        let now: i64 = hub
            .0
            .query_row("SELECT unixepoch()", [], |r| r.get(0))
            .unwrap();
        hub.0
            .execute_batch(
                &format!(
                    "INSERT INTO certificates VALUES ('c1','ca',X'01','alice','dev-a',{}, {});
                 INSERT INTO certificate_fingerprints VALUES ('c1', X'{:02x}');",
                    now - 600,
                    now + 3600,
                    0xabu8
                )
                .replace(
                    &format!("X'{:02x}'", 0xabu8),
                    &format!("X'{}'", "ab".repeat(32)),
                ),
            )
            .unwrap();

        // Viewer can export (Audit) but cannot import (requires RevokeDevice + ChangePolicy).
        let initial = hub
            .export_fleet_snapshot_as(OperatorAuth::Token(&viewer))
            .unwrap();
        assert_eq!(initial.users.len(), 1);
        assert_eq!(initial.certificates.len(), 1);
        assert_eq!(
            branch.import_fleet_snapshot_as(OperatorAuth::Token(&viewer), &initial, None),
            Err(ConsoleError::Forbidden)
        );

        let first = branch
            .import_fleet_snapshot_as(OperatorAuth::Token(&admin), &initial, None)
            .unwrap();
        assert_eq!(first.users_upserted, 1);
        assert_eq!(first.devices_upserted, 1);
        assert_eq!(first.certs_inserted, 1);

        // Replaying the same snapshot is idempotent.
        let replay = branch
            .import_fleet_snapshot_as(OperatorAuth::Token(&admin), &initial, None)
            .unwrap();
        assert_eq!(replay.users_upserted, 0);
        assert_eq!(replay.certs_inserted, 0);

        // Revoke on hub, export updated snapshot, import into branch.
        hub.apply_external_event_as(
            OperatorAuth::Token(&admin),
            &ExternalEventInput {
                source: "idp",
                event_id: "evt-1",
                sequence: 1,
                kind: ExternalEventKind::DisableUser,
                target_id: "alice",
                reason: "offboarded",
            },
        )
        .unwrap();
        let revoked_snap = hub
            .export_fleet_snapshot_as(OperatorAuth::Token(&admin))
            .unwrap();
        assert_eq!(revoked_snap.revocations.len(), 1);
        let applied = branch
            .import_fleet_snapshot_as(OperatorAuth::Token(&admin), &revoked_snap, None)
            .unwrap();
        assert_eq!(applied.revocations_applied, 1);

        // Stale snapshot claiming active user/device must NEVER re-enable them.
        let protected = branch
            .import_fleet_snapshot_as(OperatorAuth::Token(&admin), &initial, None)
            .unwrap();
        assert!(protected.revoked_protected >= 1);
        let alice_status: String = branch
            .0
            .query_row("SELECT status FROM users WHERE id='alice'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(alice_status, "disabled");

        // Audit failure rolls back import cleanly.
        let mut bad_snap = revoked_snap.clone();
        bad_snap.users.push(FleetUserRecord {
            id: "bob".into(),
            username: "Bob".into(),
            active: true,
            kind: UserKind::Employee,
            department: None,
            expires_at: None,
            profile_version: 1,
        });
        branch
            .0
            .execute_batch(
                "CREATE TEMP TRIGGER abort_fleet_audit BEFORE INSERT ON audit_logs
                 WHEN NEW.action='fleet_snapshot_imported'
                 BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
            )
            .unwrap();
        assert_eq!(
            branch.import_fleet_snapshot_as(OperatorAuth::Token(&admin), &bad_snap, None),
            Err(ConsoleError::Storage)
        );
        let bob_exists: bool = branch
            .0
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM users WHERE id='bob')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(!bob_exists);

        let _ = std::fs::remove_dir_all(dir);
    }
}
