//! Bounded operator views over the existing enrollment and accounting evidence.
use crate::{
    OperatorAccess, OperatorAuth, OperatorCapability, PolicyError, PolicySnapshot, Store,
    operators::resolve_operator, policy::checked_policy,
};
use rusqlite::{OptionalExtension, Params, Row, Transaction, TransactionBehavior, params};
use std::net::IpAddr;

mod readiness;
pub use readiness::{ConsoleCertificateState, ConsoleReadiness};

const MAX_ROWS: u16 = 100;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsolePage {
    pub limit: u16,
    pub offset: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Paged<T> {
    pub data: T,
    pub has_next: bool,
}

impl ConsolePage {
    pub(crate) fn first(limit: u16) -> Self {
        Self { limit, offset: 0 }
    }

    /// Validate the SQLite window and fetch one additional row to detect a
    /// next page without counting the complete result set.
    pub(crate) fn sql(self) -> Result<(u16, i64), ConsoleError> {
        check_limit(self.limit)?;
        let offset = i64::try_from(self.offset).map_err(|_| ConsoleError::Invalid)?;
        Ok((self.limit + 1, offset))
    }

    pub(crate) fn finish<T>(self, mut rows: Vec<T>) -> Paged<Vec<T>> {
        let limit = usize::from(self.limit);
        let has_next = rows.len() > limit;
        rows.truncate(limit);
        Paged {
            data: rows,
            has_next,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsoleError {
    Forbidden,
    Invalid,
    Conflict,
    Storage,
}

impl From<rusqlite::Error> for ConsoleError {
    fn from(_: rusqlite::Error) -> Self {
        Self::Storage
    }
}

impl From<PolicyError> for ConsoleError {
    fn from(value: PolicyError) -> Self {
        match value {
            PolicyError::Forbidden => Self::Forbidden,
            PolicyError::Invalid => Self::Invalid,
            PolicyError::Conflict => Self::Conflict,
            PolicyError::Storage => Self::Storage,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsoleRole {
    Viewer,
    Admin,
}

impl ConsoleRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Admin => "admin",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsoleOperator {
    pub id: String,
    pub role: ConsoleRole,
}

#[derive(Debug)]
pub struct ConsoleOverview {
    pub device_count: i64,
    pub active_devices: i64,
    /// Enabled devices and owners with missing or expiring local prerequisites.
    pub attention_count: i64,
    /// At most five devices, prioritizing blockers over renewal warnings.
    pub attention_devices: Vec<ConsoleDevice>,
    pub open_bindings: i64,
    pub nas_count: i64,
    pub queued_revocations: i64,
    pub decisions: Vec<ConsoleDecision>,
    pub audit: Vec<ConsoleAudit>,
}

/// An overview record. The grant VLAN and session are omitted without diagnostics access.
pub type ConsoleDecision = crate::ConsoleAccessEvent;

#[derive(Debug)]
pub struct ConsoleDevice {
    pub id: String,
    pub display_name: Option<String>,
    pub device_type: Option<String>,
    pub profile_version: i64,
    pub active: bool,
    pub owner_id: String,
    pub owner_username: String,
    pub owner_kind: crate::UserKind,
    pub owner_department: Option<String>,
    pub owner_expires_at: Option<i64>,
    pub owner_active: bool,
    /// Configured value, including on disabled devices.
    pub vlan: Option<u16>,
    pub policy_version: Option<i64>,
    pub credential_count: i64,
    /// Counts are disjoint. Revocation takes precedence over dates and pins.
    pub revoked_credentials: i64,
    pub expired_credentials: i64,
    pub pending_credentials: i64,
    pub unpinned_credentials: i64,
    /// Unrevoked, in-date and fingerprinted. This includes expiring certificates.
    pub usable_credentials: i64,
    pub last_expired_at: Option<i64>,
    pub next_valid_at: Option<i64>,
    /// Latest expiry among currently usable certificates.
    pub usable_until: Option<i64>,
    pub readiness: ConsoleReadiness,
    /// Unix time of the read, independent of historical authentication timestamps.
    pub checked_at: i64,
    /// Most recent disable audit metadata, only for callers with audit access.
    pub disabled_reason: Option<String>,
    pub disabled_at: Option<i64>,
    pub open_bindings: i64,
}

/// Bounded operator inventory filters. Exact identities and search are independent.
#[derive(Clone, Copy, Debug, Default)]
pub struct ConsoleSessionFilter<'a> {
    pub query: Option<&'a str>,
    pub device: Option<&'a str>,
    pub nas: Option<&'a str>,
    pub trace_id: Option<i64>,
    pub open: Option<bool>,
    pub transport: Option<&'a str>,
}

#[derive(Debug)]
pub struct ConsoleSession {
    /// Internal acceptance trace ID. Raw grant and session identifiers are omitted.
    pub trace_id: i64,
    pub device_id: String,
    /// Current inventory labels, independent of the historical session owner.
    pub display_name: Option<String>,
    pub device_type: Option<String>,
    pub nas_id: String,
    /// Family of the original acceptance's NAS connection.
    pub family: u8,
    pub transport: String,
    pub vlan: u16,
    pub policy_version: i64,
    pub issued_at: i64,
    pub closed_at: Option<i64>,
    pub revoked: bool,
    pub addresses: Vec<ConsoleAddress>,
    pub addresses_truncated: bool,
}

#[derive(Debug)]
pub struct ConsoleAddress {
    pub address: IpAddr,
    pub prefix: u8,
    pub source: String,
    pub first_seen: i64,
    pub last_seen: i64,
    pub expires_at: Option<i64>,
}

#[derive(Debug)]
pub struct ConsoleNas {
    pub id: String,
    pub enabled: bool,
    pub endpoints: Vec<ConsoleEndpoint>,
    pub endpoints_truncated: bool,
    pub observations: Vec<ConsoleObservation>,
}

#[derive(Debug)]
pub struct ConsoleEndpoint {
    pub purpose: String,
    pub transport: String,
    pub address: IpAddr,
    pub scope: u32,
    /// Zero means the registration does not constrain the port.
    pub port: u16,
    pub enabled: bool,
}

#[derive(Debug)]
pub struct ConsoleObservation {
    pub family: u8,
    pub transport: String,
    pub last_at: i64,
}

#[derive(Debug)]
pub struct ConsoleEnrollment {
    pub certificates: Vec<ConsoleCertificate>,
    pub invitations: Vec<ConsoleInvitation>,
}

#[derive(Debug)]
pub struct ConsoleCertificate {
    /// Local row reference, independent of the certificate fingerprint.
    pub id: String,
    pub device_id: String,
    pub issuer_id: String,
    pub not_before: i64,
    pub not_after: i64,
    pub revoked_at: Option<i64>,
    pub state: ConsoleCertificateState,
    /// The device or its owner is disabled, regardless of certificate validity.
    pub access_disabled: bool,
}

#[derive(Debug)]
pub struct ConsoleInvitation {
    pub device_id: String,
    pub renewal: bool,
    pub recovery: bool,
    pub self_service: bool,
    pub created_at: i64,
    pub expires_at: i64,
    pub issued_at: Option<i64>,
}

#[derive(Debug)]
pub struct ConsolePolicy {
    pub current: PolicySnapshot,
    /// Recorded, usable revisions in descending order. This can include the current revision.
    pub history: Vec<PolicySnapshot>,
}

#[derive(Debug)]
pub struct ConsoleEnforcement {
    /// Device disable commits, including for devices without credentials.
    pub devices: Vec<ConsoleAudit>,
    pub revocations: Vec<ConsoleRevocation>,
    pub summary: crate::EnforcementSummary,
}

#[derive(Debug)]
pub struct ConsoleRevocation {
    pub device_id: String,
    /// Local row reference, independent of the certificate fingerprint.
    pub certificate_id: String,
    pub actor: String,
    pub reason: String,
    pub revoked_at: i64,
    /// Presence of the row is evidence of a queued action only.
    pub queued_at: Option<i64>,
    /// Open accounting bindings under this certificate.
    pub open_bindings: i64,
}

#[derive(Debug)]
pub struct ConsoleAudit {
    pub id: i64,
    pub actor: String,
    pub action: String,
    pub target_id: String,
    pub reason: String,
    pub created_at: i64,
}

/// Optional Unix-second bounds on audit event timestamps.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConsoleAuditTimeRange {
    /// Include events at or after this timestamp.
    pub from: Option<i64>,
    /// Include events strictly before this timestamp.
    pub before: Option<i64>,
}

pub(crate) fn list<T>(
    tx: &Transaction<'_>,
    sql: &str,
    params: impl Params,
    decode: impl FnMut(&Row<'_>) -> rusqlite::Result<T>,
) -> rusqlite::Result<Vec<T>> {
    let mut stmt = tx.prepare(sql)?;
    stmt.query_map(params, decode)?.collect()
}

fn check_limit(limit: u16) -> Result<(), ConsoleError> {
    if (1..=MAX_ROWS).contains(&limit) {
        Ok(())
    } else {
        Err(ConsoleError::Invalid)
    }
}

pub(crate) fn check_text(value: Option<&str>) -> Result<(), ConsoleError> {
    if value.is_some_and(|text| text.is_empty() || text.chars().any(char::is_control)) {
        Err(ConsoleError::Invalid)
    } else {
        Ok(())
    }
}

fn ip(row: &Row<'_>, family: usize, address: usize) -> rusqlite::Result<IpAddr> {
    match row.get::<_, u8>(family)? {
        4 => Ok(IpAddr::from(row.get::<_, [u8; 4]>(address)?)),
        6 => Ok(IpAddr::from(row.get::<_, [u8; 16]>(address)?)),
        _ => Err(rusqlite::Error::InvalidQuery),
    }
}

pub(crate) fn profile_field(value: &str, limit: usize) -> Result<Option<&str>, ConsoleError> {
    let trimmed = value.trim();
    if value.chars().any(char::is_control) || trimmed.chars().count() > limit {
        return Err(ConsoleError::Invalid);
    }
    Ok((!trimmed.is_empty()).then_some(trimmed))
}

fn audit(
    tx: &Transaction<'_>,
    action: Option<&str>,
    target: Option<&str>,
    query: Option<&str>,
    range: ConsoleAuditTimeRange,
    window: ConsolePage,
    snapshot: Option<i64>,
) -> Result<Paged<Vec<ConsoleAudit>>, ConsoleError> {
    let (limit, offset) = window.sql()?;
    let rows = list(
        tx,
        "WITH projected AS (
             SELECT a.id,a.actor,a.action,
                    CASE WHEN a.action='tls_approved' THEN 'Management TLS policy'
                         WHEN a.action IN ('certificate_issued','certificate_renewed','certificate_revoked')
                             THEN coalesce(CAST(c.rowid AS TEXT),'')
                         ELSE a.target_id END AS target,
                    a.reason,a.created_at
             FROM audit_logs a
             LEFT JOIN certificates c ON c.id=a.target_id
                 AND a.action IN ('certificate_issued','certificate_renewed','certificate_revoked')
             WHERE (?1 IS NULL OR a.action=?1) AND (?2 IS NULL OR a.target_id=?2)
               AND a.id<=?6
               AND (?7 IS NULL OR a.created_at>=?7) AND (?8 IS NULL OR a.created_at<?8)
               AND a.action IN ('device_disabled','certificate_revoked','invitation_created',
                    'certificate_issued','certificate_renewed','policy_set','policy_rolled_back','tls_approved',
                    'operator_bootstrapped','operator_recovered','operator_created','operator_access_changed',
                    'operator_password_reset','operator_password_changed','operator_passkey_added',
                    'operator_passkey_removed','operator_signed_in','device_profile_updated',
                    'local_operator_bootstrapped','local_operator_created','local_operator_rotated',
                    'local_operator_status','user_created','user_enabled','user_disabled','user_profile_updated','device_created',
                    'device_reassigned','credential_replaced','retention_pruned','enforcement_observed','external_event_applied')
         )
         SELECT id,actor,action,target,reason,created_at FROM projected
         WHERE (?3 IS NULL OR instr(lower(target),lower(?3))>0)
         ORDER BY id DESC LIMIT ?4 OFFSET ?5",
        params![
            action,
            target,
            query,
            limit,
            offset,
            snapshot.unwrap_or(i64::MAX),
            range.from,
            range.before,
        ],
        |row| {
            Ok(ConsoleAudit {
                id: row.get(0)?,
                actor: row.get(1)?,
                action: row.get(2)?,
                target_id: row.get(3)?,
                reason: row.get(4)?,
                created_at: row.get(5)?,
            })
        },
    )?;
    Ok(window.finish(rows))
}

impl Store {
    pub(crate) fn console_read<'a, T>(
        &self,
        auth: impl Into<OperatorAuth<'a>>,
        query: impl FnOnce(&Transaction<'_>, OperatorAccess) -> Result<T, ConsoleError>,
    ) -> Result<T, ConsoleError> {
        let tx = self.0.unchecked_transaction()?;
        let operator = resolve_operator(&tx, auth.into())?.ok_or(ConsoleError::Forbidden)?;
        let rows = query(&tx, operator.access)?;
        tx.commit()?;
        Ok(rows)
    }

    /// Resolve the actor and current role of an enabled operator.
    pub fn console_operator<'a>(
        &self,
        auth: impl Into<OperatorAuth<'a>>,
    ) -> Result<ConsoleOperator, ConsoleError> {
        resolve_operator(&self.0, auth.into())?
            .map(|operator| ConsoleOperator {
                id: operator.id,
                role: operator.role,
            })
            .ok_or(ConsoleError::Forbidden)
    }

    /// Report stored decisions and observations from one operator-authorized snapshot.
    pub fn console_overview<'a>(
        &self,
        auth: impl Into<OperatorAuth<'a>>,
        limit: u16,
    ) -> Result<ConsoleOverview, ConsoleError> {
        self.console_read(auth, |tx, access| {
            check_limit(limit)?;
            let (device_count, active_devices, open_bindings, nas_count, queued_revocations) = tx
                .query_row(
                "SELECT (SELECT count(*) FROM devices),
                        (SELECT count(*) FROM devices d JOIN users u ON u.id=d.user_id
                           WHERE d.status='active' AND u.status='active'),
                        (SELECT count(*) FROM accounting_bindings WHERE closed_at IS NULL),
                        (SELECT count(*) FROM nas_devices),
                        (SELECT count(*) FROM revocation_outbox)",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )?;
            let decisions = crate::access::recent_decisions(tx, access, limit)?;
            let (attention, attention_count) = readiness::devices(
                tx,
                access,
                None,
                None,
                None,
                ConsolePage::first(limit.min(5)),
                true,
            )?;
            Ok(ConsoleOverview {
                attention_count,
                attention_devices: attention.data,
                device_count,
                active_devices,
                open_bindings,
                nas_count,
                queued_revocations,
                decisions,
                audit: if access.allows(OperatorCapability::Audit) {
                    audit(
                        tx,
                        None,
                        None,
                        None,
                        ConsoleAuditTimeRange::default(),
                        ConsolePage::first(limit),
                        None,
                    )?
                    .data
                } else {
                    Vec::new()
                },
            })
        })
    }

    /// Search display names, device types or identifiers, or fetch one exact ID.
    pub fn console_devices<'a>(
        &self,
        auth: impl Into<OperatorAuth<'a>>,
        query: Option<&str>,
        exact: Option<&str>,
        limit: u16,
    ) -> Result<Vec<ConsoleDevice>, ConsoleError> {
        Ok(self
            .console_devices_page(auth, query, exact, ConsolePage::first(limit))?
            .data)
    }

    pub fn console_devices_page<'a>(
        &self,
        auth: impl Into<OperatorAuth<'a>>,
        query: Option<&str>,
        exact: Option<&str>,
        window: ConsolePage,
    ) -> Result<Paged<Vec<ConsoleDevice>>, ConsoleError> {
        self.console_read(auth, |tx, access| {
            Ok(readiness::devices(tx, access, query, exact, None, window, false)?.0)
        })
    }

    /// List devices currently assigned to a specific owner ID.
    pub fn console_owner_devices_page<'a>(
        &self,
        auth: impl Into<OperatorAuth<'a>>,
        owner: &str,
        window: ConsolePage,
    ) -> Result<Paged<Vec<ConsoleDevice>>, ConsoleError> {
        self.console_read(auth, |tx, access| {
            Ok(readiness::devices(tx, access, None, None, Some(owner), window, false)?.0)
        })
    }

    /// The same set as the dashboard attention count, sorted with blockers first.
    pub fn console_devices_attention_page<'a>(
        &self,
        auth: impl Into<OperatorAuth<'a>>,
        query: Option<&str>,
        window: ConsolePage,
    ) -> Result<Paged<Vec<ConsoleDevice>>, ConsoleError> {
        self.console_read(auth, |tx, access| {
            Ok(readiness::devices(tx, access, query, None, None, window, true)?.0)
        })
    }

    /// Change presentation fields without changing device identity or access.
    pub fn update_device_profile_as(
        &mut self,
        auth: OperatorAuth<'_>,
        device: &str,
        expected_version: i64,
        name: &str,
        kind: &str,
    ) -> Result<(), ConsoleError> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let actor = crate::administrator_as(&tx, auth)?.ok_or(ConsoleError::Forbidden)?;
        check_text(Some(device))?;
        if expected_version < 0 {
            return Err(ConsoleError::Invalid);
        }
        let name = profile_field(name, 80)?;
        let kind = profile_field(kind, 40)?;
        let (current_name, current_kind, version): (Option<String>, Option<String>, i64) = tx
            .query_row(
                "SELECT p.display_name,p.device_type,coalesce(p.profile_version,0)
                 FROM devices d LEFT JOIN device_profiles p ON p.device_id=d.id WHERE d.id=?1",
                [device],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?
            .ok_or(ConsoleError::Conflict)?;
        if version != expected_version {
            return Err(ConsoleError::Conflict);
        }
        if current_name.as_deref() == name && current_kind.as_deref() == kind {
            return Ok(());
        }
        let version = version.checked_add(1).ok_or(ConsoleError::Conflict)?;
        let changed = tx.execute(
            "INSERT INTO device_profiles(device_id,display_name,device_type,profile_version)
             VALUES (?1,?2,?3,?4)
             ON CONFLICT(device_id) DO UPDATE SET display_name=excluded.display_name,
               device_type=excluded.device_type,profile_version=excluded.profile_version",
            params![device, name, kind, version],
        )?;
        let audited = tx.execute(
            "INSERT INTO audit_logs(actor,action,target_id,reason,created_at)
             VALUES (?1,'device_profile_updated',?2,?3,unixepoch())",
            params![actor, device, format!("version={version}")],
        )?;
        if changed != 1 || audited != 1 {
            return Err(ConsoleError::Storage);
        }
        tx.commit()?;
        Ok(())
    }

    /// List verified accounting bindings with their grant-owned address observations.
    pub fn console_sessions<'a>(
        &self,
        auth: impl Into<OperatorAuth<'a>>,
        filter: ConsoleSessionFilter<'_>,
        limit: u16,
    ) -> Result<Vec<ConsoleSession>, ConsoleError> {
        Ok(self
            .console_sessions_page(auth, filter, ConsolePage::first(limit))?
            .data)
    }

    pub fn console_sessions_page<'a>(
        &self,
        auth: impl Into<OperatorAuth<'a>>,
        filter: ConsoleSessionFilter<'_>,
        window: ConsolePage,
    ) -> Result<Paged<Vec<ConsoleSession>>, ConsoleError> {
        self.console_read(auth, |tx, _| {
            let (limit, offset) = window.sql()?;
            check_text(filter.device)?;
            check_text(filter.nas)?;
            check_text(filter.query)?;
            if filter.trace_id.is_some_and(|id| id <= 0)
                || filter.transport.is_some_and(|name| !matches!(name, "udp" | "radsec"))
            {
                return Err(ConsoleError::Invalid);
            }
            let sessions = list(
                tx,
                "SELECT t.id,c.device_id,b.nas_id,t.family,t.transport,g.vlan_id,
                        g.policy_version,g.issued_at,b.closed_at,r.cert_id IS NOT NULL,g.id,
                        dp.display_name,dp.device_type
                 FROM accounting_bindings b
                 JOIN auth_traces t ON t.id=b.accept_trace_id AND t.nas_id=b.nas_id AND t.decision='accept'
                 JOIN grants g ON g.id=b.grant_id AND g.nas_id=b.nas_id AND g.trace_id=CAST(t.id AS TEXT)
                 JOIN certificates c ON c.id=g.cert_id
                 LEFT JOIN device_profiles dp ON dp.device_id=c.device_id
                 LEFT JOIN certificate_revocations r ON r.cert_id=g.cert_id
                 WHERE (?1 IS NULL OR c.device_id=?1) AND (?2 IS NULL OR t.id=?2)
                       AND (?3 IS NULL OR (b.closed_at IS NULL)=?3)
                       AND (?4 IS NULL OR t.transport=?4) AND (?5 IS NULL OR b.nas_id=?5)
                       AND (?6 IS NULL OR instr(lower(c.device_id),lower(?6))>0
                                      OR instr(lower(b.nas_id),lower(?6))>0
                                      OR instr(lower(dp.display_name),lower(?6))>0
                                      OR instr(lower(dp.device_type),lower(?6))>0)
                 ORDER BY t.id DESC LIMIT ?7 OFFSET ?8",
                params![filter.device, filter.trace_id, filter.open, filter.transport,
                        filter.nas, filter.query, limit, offset],
                |row| {
                    let entry = ConsoleSession {
                        trace_id: row.get(0)?,
                        device_id: row.get(1)?,
                        nas_id: row.get(2)?,
                        family: row.get(3)?,
                        transport: row.get(4)?,
                        vlan: row.get(5)?,
                        policy_version: row.get(6)?,
                        issued_at: row.get(7)?,
                        closed_at: row.get(8)?,
                        revoked: row.get(9)?,
                        display_name: row.get(11)?,
                        device_type: row.get(12)?,
                        addresses: Vec::new(),
                        addresses_truncated: false,
                    };
                    Ok((entry, row.get::<_, String>(10)?))
                },
            )?;
            let Paged { data: mut sessions, has_next } = window.finish(sessions);
            for (entry, grant) in &mut sessions {
                entry.addresses = list(
                    tx,
                    "SELECT family,address,prefix_len,source,first_seen,last_seen,expires_at
                     FROM session_addresses WHERE grant_id=?1
                     ORDER BY expires_at IS NOT NULL,last_seen DESC,family,address,prefix_len,source,first_seen DESC
                     LIMIT ?2",
                    params![grant.as_str(), MAX_ROWS + 1],
                    |row| {
                        Ok(ConsoleAddress {
                            address: ip(row, 0, 1)?,
                            prefix: row.get(2)?,
                            source: row.get(3)?,
                            first_seen: row.get(4)?,
                            last_seen: row.get(5)?,
                            expires_at: row.get(6)?,
                        })
                    },
                )?;
                entry.addresses_truncated = entry.addresses.len() > usize::from(MAX_ROWS);
                entry.addresses.truncate(usize::from(MAX_ROWS));
            }
            Ok(Paged {
                data: sessions.into_iter().map(|(entry, _)| entry).collect(),
                has_next,
            })
        })
    }

    /// List persisted endpoint registrations and most recent stored NAS observations.
    pub fn console_nas<'a>(
        &self,
        auth: impl Into<OperatorAuth<'a>>,
        exact: Option<&str>,
        limit: u16,
    ) -> Result<Vec<ConsoleNas>, ConsoleError> {
        Ok(self
            .console_nas_page(auth, exact, ConsolePage::first(limit))?
            .data)
    }

    pub fn console_nas_page<'a>(
        &self,
        auth: impl Into<OperatorAuth<'a>>,
        exact: Option<&str>,
        window: ConsolePage,
    ) -> Result<Paged<Vec<ConsoleNas>>, ConsoleError> {
        self.console_read(auth, |tx, _| {
            let (limit, offset) = window.sql()?;
            check_text(exact)?;
            let entries = list(
                tx,
                "SELECT id,enabled FROM nas_devices WHERE ?1 IS NULL OR id=?1
                 ORDER BY id LIMIT ?2 OFFSET ?3",
                params![exact, limit, offset],
                |row| {
                    Ok(ConsoleNas {
                        id: row.get(0)?,
                        enabled: row.get(1)?,
                        endpoints: Vec::new(),
                        endpoints_truncated: false,
                        observations: Vec::new(),
                    })
                },
            )?;
            let Paged {
                data: mut entries,
                has_next,
            } = window.finish(entries);
            for entry in &mut entries {
                entry.endpoints = list(
                    tx,
                    "SELECT purpose,transport,family,address,scope,port,enabled
                     FROM nas_endpoints WHERE nas_id=?1
                     ORDER BY purpose,transport,family,address,scope,port LIMIT ?2",
                    params![entry.id, MAX_ROWS + 1],
                    |row| {
                        Ok(ConsoleEndpoint {
                            purpose: row.get(0)?,
                            transport: row.get(1)?,
                            address: ip(row, 2, 3)?,
                            scope: row.get(4)?,
                            port: row.get(5)?,
                            enabled: row.get(6)?,
                        })
                    },
                )?;
                entry.endpoints_truncated = entry.endpoints.len() > usize::from(MAX_ROWS);
                entry.endpoints.truncate(usize::from(MAX_ROWS));
                entry.observations = list(
                    tx,
                    "SELECT family,transport,max(created_at) FROM auth_traces
                     WHERE nas_id=?1 GROUP BY family,transport ORDER BY family,transport",
                    [&entry.id],
                    |row| {
                        Ok(ConsoleObservation {
                            family: row.get(0)?,
                            transport: row.get(1)?,
                            last_at: row.get(2)?,
                        })
                    },
                )?;
            }
            Ok(Paged {
                data: entries,
                has_next,
            })
        })
    }

    /// List credential metadata and invitation states for an exact device or all devices.
    /// This projection omits token hashes, CSR digests, serials, pins and certificate receipts.
    pub fn console_enrollment<'a>(
        &self,
        auth: impl Into<OperatorAuth<'a>>,
        device: Option<&str>,
        limit: u16,
    ) -> Result<ConsoleEnrollment, ConsoleError> {
        Ok(self
            .console_enrollment_page(auth, device, ConsolePage::first(limit))?
            .data)
    }

    pub fn console_enrollment_page<'a>(
        &self,
        auth: impl Into<OperatorAuth<'a>>,
        device: Option<&str>,
        window: ConsolePage,
    ) -> Result<Paged<ConsoleEnrollment>, ConsoleError> {
        self.console_read(auth, |tx, _| {
            let (limit, offset) = window.sql()?;
            check_text(device)?;
            let certificates = readiness::certificates(tx, device, limit, offset)?;
            let invitations = list(
                tx,
                "SELECT i.device_id,i.renewal,i.recovery,i.csr_hash IS NULL,i.created_at,i.expires_at,s.issued_at
                 FROM enrollment_invitations i
                 LEFT JOIN certificate_issuances s ON s.token_hash=i.token_hash
                 WHERE ?1 IS NULL OR i.device_id=?1
                 ORDER BY i.created_at DESC,i.rowid DESC LIMIT ?2 OFFSET ?3",
                params![device, limit, offset],
                |row| {
                    Ok(ConsoleInvitation {
                        device_id: row.get(0)?,
                        renewal: row.get(1)?,
                        recovery: row.get(2)?,
                        self_service: row.get(3)?,
                        created_at: row.get(4)?,
                        expires_at: row.get(5)?,
                        issued_at: row.get(6)?,
                    })
                },
            )?;
            let certificates = window.finish(certificates);
            let invitations = window.finish(invitations);
            Ok(Paged {
                has_next: certificates.has_next || invitations.has_next,
                data: ConsoleEnrollment {
                    certificates: certificates.data,
                    invitations: invitations.data,
                },
            })
        })
    }

    /// Read the current policy and usable recorded revisions in the same snapshot.
    pub fn console_policy<'a>(
        &self,
        auth: impl Into<OperatorAuth<'a>>,
        device: &str,
        limit: u16,
    ) -> Result<ConsolePolicy, ConsoleError> {
        Ok(self
            .console_policy_page(auth, device, ConsolePage::first(limit))?
            .data)
    }

    pub fn console_policy_page<'a>(
        &self,
        auth: impl Into<OperatorAuth<'a>>,
        device: &str,
        window: ConsolePage,
    ) -> Result<Paged<ConsolePolicy>, ConsoleError> {
        self.console_read(auth, |tx, _| {
            let (limit, offset) = window.sql()?;
            check_text(Some(device))?;
            let (current, _) = checked_policy(tx, device)?;
            let history = list(
                tx,
                "SELECT h.vlan_id,h.policy_version FROM policy_history h WHERE h.device_id=?1
                 AND NOT EXISTS (SELECT 1 FROM certificates c JOIN grants g ON g.cert_id=c.id
                     WHERE c.device_id=h.device_id AND g.policy_version=h.policy_version
                       AND g.vlan_id<>h.vlan_id)
                 ORDER BY h.policy_version DESC LIMIT ?2 OFFSET ?3",
                params![device, limit, offset],
                |row| {
                    Ok(PolicySnapshot {
                        vlan: row.get(0)?,
                        version: row.get(1)?,
                    })
                },
            )?;
            let history = window.finish(history);
            Ok(Paged {
                has_next: history.has_next,
                data: ConsolePolicy {
                    current,
                    history: history.data,
                },
            })
        })
    }

    /// Read committed revocation and accounting evidence. Live enforcement is unobserved here.
    pub fn console_enforcement<'a>(
        &self,
        auth: impl Into<OperatorAuth<'a>>,
        device: Option<&str>,
        limit: u16,
    ) -> Result<ConsoleEnforcement, ConsoleError> {
        Ok(self
            .console_enforcement_page(auth, device, ConsolePage::first(limit))?
            .data)
    }

    pub fn console_enforcement_page<'a>(
        &self,
        auth: impl Into<OperatorAuth<'a>>,
        device: Option<&str>,
        window: ConsolePage,
    ) -> Result<Paged<ConsoleEnforcement>, ConsoleError> {
        self.console_read(auth, |tx, access| {
            let (limit, offset) = window.sql()?;
            check_text(device)?;
            let show_audit = access.allows(OperatorCapability::Audit);
            let revocations = list(
                tx,
                "SELECT c.device_id,CAST(c.rowid AS TEXT),r.actor,r.reason,r.revoked_at,o.queued_at,
                        (SELECT count(*) FROM grants g JOIN accounting_bindings b ON b.grant_id=g.id
                         WHERE g.cert_id=c.id AND b.closed_at IS NULL)
                 FROM certificate_revocations r JOIN certificates c ON c.id=r.cert_id
                 LEFT JOIN revocation_outbox o ON o.cert_id=r.cert_id
                 WHERE ?1 IS NULL OR c.device_id=?1
                 ORDER BY r.revoked_at DESC,c.rowid DESC LIMIT ?2 OFFSET ?3",
                params![device, limit, offset],
                |row| {
                    Ok(ConsoleRevocation {
                        device_id: row.get(0)?,
                        certificate_id: row.get(1)?,
                        actor: if show_audit { row.get(2)? } else { String::new() },
                        reason: if show_audit { row.get(3)? } else { String::new() },
                        revoked_at: row.get(4)?,
                        queued_at: row.get(5)?,
                        open_bindings: row.get(6)?,
                    })
                },
            )?;
            let mut devices = audit(
                tx,
                Some("device_disabled"),
                device,
                None,
                ConsoleAuditTimeRange::default(),
                window,
                None,
            )?;
            if !show_audit {
                for entry in &mut devices.data {
                    entry.actor.clear();
                    entry.reason.clear();
                }
            }
            let summary = match device {
                Some(id) => crate::enforcement_obs::latest_for_device(tx, id)?,
                None => crate::EnforcementSummary::default(),
            };
            let revocations = window.finish(revocations);
            Ok(Paged {
                has_next: devices.has_next || revocations.has_next,
                data: ConsoleEnforcement {
                    devices: devices.data,
                    revocations: revocations.data,
                    summary,
                },
            })
        })
    }

    /// Read the operator audit trail with certificate references and TLS approval targets redacted.
    pub fn console_audit<'a>(
        &self,
        auth: impl Into<OperatorAuth<'a>>,
        action: Option<&str>,
        query: Option<&str>,
        limit: u16,
    ) -> Result<Vec<ConsoleAudit>, ConsoleError> {
        Ok(self
            .console_audit_page(auth, action, query, ConsolePage::first(limit), None)?
            .0
            .data)
    }

    /// Freeze the upper audit row boundary for subsequent filtered pages.
    pub fn console_audit_page<'a>(
        &self,
        auth: impl Into<OperatorAuth<'a>>,
        action: Option<&str>,
        query: Option<&str>,
        window: ConsolePage,
        snapshot: Option<i64>,
    ) -> Result<(Paged<Vec<ConsoleAudit>>, i64), ConsoleError> {
        self.console_audit_page_in_range(
            auth,
            action,
            query,
            ConsoleAuditTimeRange::default(),
            window,
            snapshot,
        )
    }

    /// Page matching audit events in descending row ID order under a stable snapshot.
    /// When both timestamp bounds are present, `from` must precede `before`.
    pub fn console_audit_page_in_range<'a>(
        &self,
        auth: impl Into<OperatorAuth<'a>>,
        action: Option<&str>,
        query: Option<&str>,
        range: ConsoleAuditTimeRange,
        window: ConsolePage,
        snapshot: Option<i64>,
    ) -> Result<(Paged<Vec<ConsoleAudit>>, i64), ConsoleError> {
        self.console_read(auth, |tx, access| {
            if !access.allows(OperatorCapability::Audit) {
                return Err(ConsoleError::Forbidden);
            }
            check_text(action)?;
            check_text(query)?;
            if let (Some(from), Some(before)) = (range.from, range.before)
                && from >= before
            {
                return Err(ConsoleError::Invalid);
            }
            let high_water: i64 = tx.query_row(
                "SELECT max(0,coalesce(max(id),0)) FROM audit_logs",
                [],
                |row| row.get(0),
            )?;
            let snapshot = snapshot.unwrap_or(high_water);
            if !(0..=high_water).contains(&snapshot) {
                return Err(ConsoleError::Invalid);
            }
            Ok((
                audit(tx, action, None, query, range, window, Some(snapshot))?,
                snapshot,
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RevocationReason;
    use rusqlite::Connection;
    use sha2::{Digest, Sha256};

    const ADMIN: [u8; 32] = [1; 32];
    const VIEWER: [u8; 32] = [2; 32];

    fn fixture() -> rusqlite::Result<Store> {
        let mut db = Connection::open_in_memory()?;
        db.execute_batch(crate::MIGRATION_001)?;
        crate::migrate_v1(&mut db)?;
        crate::migrate_v2(&mut db)?;
        crate::migrate_v3(&mut db)?;
        crate::migrate_v4(&mut db)?;
        crate::migrate_v5(&mut db)?;
        db.execute_batch(
            "INSERT INTO nas_devices VALUES ('edge',1),('other',1);
             INSERT INTO nas_endpoints VALUES ('edge','source','udp',4,x'c0000201',0,0,1);
             INSERT INTO nas_endpoints VALUES ('edge','source','udp',6,x'20010db8000000000000000000000001',0,0,1);
             INSERT INTO users VALUES ('user','private-name','active');
             INSERT INTO devices VALUES ('lab-a','user','active'),('lab-b','user','active'),
                                        ('lab-empty','user','active');
             INSERT INTO device_policies VALUES ('lab-a',10,1),('lab-b',20,1);
             INSERT INTO certificates VALUES
                 ('private-fingerprint-for-a','long-issuer-reference-for-lab',x'01','user','lab-a',1,100),
                 ('private-fingerprint-for-b','long-issuer-reference-for-lab',x'02','user','lab-b',1,100);",
        )?;
        crate::migrate_v6(&mut db)?;
        crate::migrate_v7(&mut db)?;
        crate::migrate_v8(&mut db)?;
        crate::migrate_v9(&mut db)?;
        crate::migrate_v10(&mut db)?;
        crate::migrate_v11(&mut db)?;
        crate::migrate_v12(&mut db)?;
        crate::migrate_v13(&mut db)?;
        crate::migrate_v14(&mut db)?;
        crate::migrate_v15(&mut db)?;
        crate::migrate_v16(&mut db)?;
        for (id, role, token) in [("operator", "admin", ADMIN), ("observer", "viewer", VIEWER)] {
            db.execute(
                "INSERT INTO local_operators VALUES (?1,?2,?3,1)",
                params![id, &Sha256::digest(token)[..], role],
            )?;
        }
        db.execute_batch(
            "INSERT INTO auth_traces(id,created_at,nas_id,family,identifier,decision,eap,framed_count,tls_version,tls_group,mode)
                 VALUES (11,50,'edge',4,3,'accept',1,0,'TLS1.3','X25519','preferred'),
                        (12,50,'other',6,3,'accept',1,0,'TLS1.3','X25519','preferred');
             INSERT INTO grants VALUES
                 ('private-grant-a','edge','private-fingerprint-for-a','11',1,10,50),
                 ('private-grant-b','other','private-fingerprint-for-b','12',1,20,50);
             INSERT INTO accounting_bindings VALUES
                 ('private-grant-a','edge','reused-session-id',11,NULL),
                 ('private-grant-b','other','reused-session-id',12,NULL);
             INSERT INTO session_addresses VALUES
                 ('private-grant-a',4,x'c0000229',32,'accounting',51,51,NULL),
                 ('private-grant-b',4,x'c0000229',32,'accounting',51,51,NULL),
                 ('private-grant-b',6,x'20010db80000000000000000000000a1',128,'accounting',51,51,52),
                 ('private-grant-b',6,x'20010db80000000000000000000000a2',128,'accounting',53,53,NULL);
             INSERT INTO enrollment_invitations(token_hash,csr_hash,device_id,user_id,actor,renewal,created_at,expires_at)
             VALUES (zeroblob(32),randomblob(32),'lab-b','user','operator',1,60,120);",
        )?;
        Ok(Store(db))
    }

    fn inspect_device(store: &Store, id: &str) -> ConsoleDevice {
        store
            .console_devices(&VIEWER, None, Some(id), 1)
            .unwrap()
            .pop()
            .unwrap()
    }

    #[test]
    fn readiness_uses_inclusive_eap_dates_and_a_seven_day_warning() {
        let store = fixture().unwrap();
        store.0.execute_batch(
            "INSERT INTO certificate_fingerprints VALUES ('private-fingerprint-for-a',zeroblob(32));
             INSERT INTO certificates VALUES ('week','ca',x'03','user','lab-empty',1,604900);
             INSERT INTO certificate_fingerprints VALUES ('week',randomblob(32));",
        ).unwrap();
        let status = |device: &str, now: i64| -> String {
            store
                .0
                .query_row(
                    &format!(
                        "WITH clock(checked_at) AS (VALUES (?2)), {}
                          SELECT state FROM records",
                        readiness::CERTIFICATES
                    ),
                    params![device, now],
                    |row| row.get(0),
                )
                .unwrap()
        };
        assert_eq!(status("lab-a", 0), "pending");
        assert_eq!(status("lab-a", 1), "expiring");
        assert_eq!(status("lab-a", 100), "expiring");
        assert_eq!(status("lab-a", 101), "expired");
        assert_eq!(status("lab-empty", 99), "valid");
        assert_eq!(status("lab-empty", 100), "expiring");
    }

    #[test]
    fn readiness_distinguishes_expired_credentials_from_disabled_devices_and_history() {
        let mut store = fixture().unwrap();
        let old = inspect_device(&store, "lab-a");
        assert_eq!(old.readiness, ConsoleReadiness::Expired);
        assert_eq!(old.last_expired_at, Some(100));
        assert_eq!(
            (
                old.expired_credentials,
                old.usable_credentials,
                old.open_bindings
            ),
            (1, 0, 1)
        );
        assert!(old.checked_at > 100);
        assert_eq!(
            inspect_device(&store, "lab-empty").readiness,
            ConsoleReadiness::NoPolicy
        );
        store
            .revoke_device(&ADMIN, "lab-b", RevocationReason::Retired)
            .unwrap();
        let retired = inspect_device(&store, "lab-b");
        assert_eq!(retired.readiness, ConsoleReadiness::Disabled);
        assert_eq!(retired.disabled_reason.as_deref(), Some("retired"));
        assert!(retired.disabled_at.is_some());
        assert!(retired.owner_active);
        assert_eq!(
            (retired.revoked_credentials, retired.expired_credentials),
            (1, 0)
        );
        let records = store.console_enrollment(&VIEWER, Some("lab-b"), 1).unwrap();
        assert!(records.certificates[0].access_disabled);
        assert_eq!(
            records.certificates[0].state,
            ConsoleCertificateState::Revoked
        );
        store.0.execute_batch(
            "INSERT INTO browser_operators VALUES
                ('observer','observer','$argon2id$synthetic-test-record',zeroblob(16),1,0,'viewer',1);
             INSERT INTO users VALUES ('former','former','disabled');
             INSERT INTO devices VALUES ('old','former','active');",
        ).unwrap();
        let restricted = OperatorAuth::Browser {
            id: "observer",
            revision: 1,
        };
        let redacted = store
            .console_devices(restricted, None, Some("lab-b"), 1)
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(redacted.readiness, ConsoleReadiness::Disabled);
        assert_eq!(
            (redacted.disabled_reason, redacted.disabled_at),
            (None, None)
        );
        assert_eq!(
            inspect_device(&store, "old").readiness,
            ConsoleReadiness::OwnerDisabled
        );
        let overview = store.console_overview(restricted, 10).unwrap();
        assert_eq!(overview.attention_count, 2);
        assert_eq!(overview.attention_devices.len(), 2);
        assert!(
            overview
                .attention_devices
                .iter()
                .all(|device| device.active && device.owner_active)
        );
        assert!(matches!(
            store.console_devices_attention_page(&[0; 32], None, ConsolePage::first(10)),
            Err(ConsoleError::Forbidden)
        ));
    }

    #[test]
    fn revoked_credentials_do_not_mask_expired_ones_on_an_enabled_device() {
        let store = fixture().unwrap();
        store
            .0
            .execute_batch(
                "INSERT INTO certificates VALUES ('extra','ca',x'22','user','lab-a',1,200);
             INSERT INTO certificate_revocations VALUES ('extra','operator','lost',150);",
            )
            .unwrap();
        let device = inspect_device(&store, "lab-a");
        assert_eq!(device.readiness, ConsoleReadiness::Expired);
        assert_eq!(device.last_expired_at, Some(100));
        assert_eq!(
            (device.revoked_credentials, device.expired_credentials),
            (1, 1)
        );
        store
            .0
            .execute_batch(
                "INSERT INTO certificate_revocations VALUES
                ('private-fingerprint-for-a','operator','lost',150);",
            )
            .unwrap();
        let blocked = inspect_device(&store, "lab-a");
        assert_eq!(blocked.readiness, ConsoleReadiness::Revoked);
        assert_eq!(blocked.revoked_credentials, blocked.credential_count);
        assert_eq!(blocked.last_expired_at, None);
    }

    #[test]
    fn attention_includes_blockers_before_expiry_and_counts_beyond_the_first_page() {
        let store = fixture().unwrap();
        store.0.execute_batch(
            "INSERT INTO device_policies VALUES ('lab-empty',30,1);
             INSERT INTO certificates VALUES
                ('soon','ca',x'11','user','lab-a',1,unixepoch()+86400),
                ('future','ca',x'12','user','lab-b',unixepoch()+86400,unixepoch()+864000),
                ('missing-pin','ca',x'13','user','lab-b',unixepoch()+3600,unixepoch()+864000),
                ('retired','ca',x'14','user','lab-b',1,unixepoch()+864000);
             INSERT INTO certificate_revocations VALUES ('retired','operator','retired',unixepoch());
             INSERT INTO certificate_fingerprints VALUES ('soon',zeroblob(32)),('future',randomblob(32));
             WITH RECURSIVE ids(idx) AS (VALUES (1) UNION ALL SELECT idx+1 FROM ids WHERE idx<102)
             INSERT INTO devices SELECT 'new-'||idx,'user','active' FROM ids;",
        ).unwrap();
        let soon = inspect_device(&store, "lab-a");
        assert_eq!(soon.readiness, ConsoleReadiness::Expiring);
        assert_eq!((soon.usable_credentials, soon.expired_credentials), (1, 1));
        assert_eq!(
            inspect_device(&store, "lab-empty").readiness,
            ConsoleReadiness::NoCertificate
        );
        let mixed = inspect_device(&store, "lab-b");
        assert_eq!(mixed.readiness, ConsoleReadiness::Unpinned);
        assert_eq!(
            (
                mixed.pending_credentials,
                mixed.unpinned_credentials,
                mixed.revoked_credentials,
                mixed.expired_credentials
            ),
            (1, 1, 1, 1)
        );
        let states: Vec<_> = store
            .console_enrollment(&VIEWER, Some("lab-b"), 10)
            .unwrap()
            .certificates
            .iter()
            .map(|c| c.state)
            .collect();
        assert_eq!(
            states,
            [
                ConsoleCertificateState::NotYetValid,
                ConsoleCertificateState::Unpinned,
                ConsoleCertificateState::Revoked,
                ConsoleCertificateState::Expired
            ]
        );
        let overview = store.console_overview(&ADMIN, 10).unwrap();
        assert_eq!(overview.attention_count, 105);
        assert_eq!(overview.attention_devices.len(), 5);
        assert_eq!(overview.attention_devices[0].id, "lab-b");
        let last = store
            .console_devices_attention_page(
                &VIEWER,
                None,
                ConsolePage {
                    limit: 1,
                    offset: 104,
                },
            )
            .unwrap();
        assert_eq!(last.data[0].id, "lab-a");
        assert!(!last.has_next);
        store.0.execute_batch(
            "INSERT INTO certificates VALUES ('new','ca',x'15','user','lab-a',1,unixepoch()+864000);
             INSERT INTO certificate_fingerprints VALUES ('new',randomblob(32));
             INSERT INTO certificate_revocations VALUES ('missing-pin','operator','retired',unixepoch());",
        ).unwrap();
        let renewed = inspect_device(&store, "lab-a");
        assert_eq!(renewed.readiness, ConsoleReadiness::Ready);
        assert_eq!(renewed.usable_credentials, 2);
        assert!(renewed.usable_until > soon.usable_until);
        assert_eq!(
            inspect_device(&store, "lab-b").readiness,
            ConsoleReadiness::NotYetValid
        );
        assert_eq!(
            store.console_overview(&ADMIN, 1).unwrap().attention_count,
            104
        );
        assert!(
            store
                .console_devices_attention_page(&VIEWER, Some("LAB-A"), ConsolePage::first(10))
                .unwrap()
                .data
                .is_empty()
        );
    }

    #[test]
    fn device_profile_changes_are_versioned_authorized_and_audited() {
        let mut store = fixture().unwrap();
        let admin = OperatorAuth::Token(&ADMIN);
        let viewer = OperatorAuth::Token(&VIEWER);
        let device = "lab-a";
        let read = |store: &Store| {
            store
                .console_devices(viewer, None, Some(device), 1)
                .unwrap()
                .pop()
                .unwrap()
        };
        assert_eq!(read(&store).profile_version, 0);
        assert_eq!(read(&store).display_name, None);
        assert_eq!(
            store.update_device_profile_as(viewer, device, 0, "办公室电脑", "Laptop"),
            Err(ConsoleError::Forbidden)
        );
        assert_eq!(
            store.update_device_profile_as(admin, device, 0, "name\n", "Laptop"),
            Err(ConsoleError::Invalid)
        );
        store
            .0
            .execute_batch(
                "CREATE TRIGGER test_profile_audit_failure BEFORE INSERT ON audit_logs
                 WHEN NEW.action='device_profile_updated'
                 BEGIN SELECT RAISE(IGNORE); END;",
            )
            .unwrap();
        assert_eq!(
            store.update_device_profile_as(admin, device, 0, "办公室电脑", "Laptop"),
            Err(ConsoleError::Storage)
        );
        assert_eq!(read(&store).profile_version, 0);
        store
            .0
            .execute_batch("DROP TRIGGER test_profile_audit_failure")
            .unwrap();
        store
            .update_device_profile_as(admin, device, 0, " 办公室电脑 ", "Laptop")
            .unwrap();
        let updated = read(&store);
        assert_eq!(updated.profile_version, 1);
        assert_eq!(updated.display_name.as_deref(), Some("办公室电脑"));
        assert_eq!(updated.device_type.as_deref(), Some("Laptop"));
        assert_eq!(updated.id, device);
        assert_eq!(updated.vlan, Some(10));
        assert_eq!(updated.open_bindings, 1);
        for query in ["办公室", "lapTOP", "LAB-A"] {
            let matches = store
                .console_devices(viewer, Some(query), None, 10)
                .unwrap();
            assert_eq!(matches.len(), 1, "{query}");
            assert_eq!(matches[0].id, device);
        }
        assert_eq!(
            store.update_device_profile_as(admin, device, 0, "Stale changes", ""),
            Err(ConsoleError::Conflict)
        );
        store
            .update_device_profile_as(admin, device, 1, "办公室电脑", "Laptop")
            .unwrap();
        assert_eq!(read(&store).profile_version, 1);
        store
            .update_device_profile_as(admin, device, 1, "", "")
            .unwrap();
        assert_eq!(read(&store).profile_version, 2);
        assert_eq!(read(&store).display_name, None);
        assert_eq!(read(&store).device_type, None);
        let audits = store
            .console_audit(viewer, Some("device_profile_updated"), None, 10)
            .unwrap();
        assert_eq!(audits.len(), 2);
        assert!(audits.iter().all(|record| record.target_id == device));
    }

    #[test]
    fn access_review_uses_time_and_switch_without_requiring_an_address() {
        let store = fixture().unwrap();
        store
            .0
            .execute_batch(
                "INSERT INTO auth_traces
                     (id,created_at,nas_id,family,identifier,decision,eap,framed_count,mode)
                 VALUES (13,51,'edge',6,1,'reject_revoked',1,0,'preferred'),
                        (14,51,'other',4,1,'reject_revoked',1,0,'preferred'),
                        (15,51,'edge',6,1,'challenge',1,0,'preferred'),
                        (16,52,'edge',6,1,'reject_expired',1,0,'preferred');
                 INSERT INTO device_profiles VALUES ('lab-a','Lab laptop','Laptop',1);
                 DELETE FROM session_addresses WHERE grant_id='private-grant-a';",
            )
            .unwrap();
        let filter = crate::ConsoleAccessFilter {
            from: 50,
            before: 52,
            nas: Some("edge"),
            denied: false,
        };
        assert_eq!(
            store.console_access_switches(&VIEWER).unwrap(),
            ["edge", "other"]
        );
        for query in ["Lab laptop", "lAPtop"] {
            let matches = store
                .console_sessions(
                    &VIEWER,
                    ConsoleSessionFilter {
                        query: Some(query),
                        ..ConsoleSessionFilter::default()
                    },
                    10,
                )
                .unwrap();
            assert_eq!(matches.len(), 1);
            assert_eq!(matches[0].device_id, "lab-a");
            assert_eq!(matches[0].display_name.as_deref(), Some("Lab laptop"));
            assert_eq!(matches[0].device_type.as_deref(), Some("Laptop"));
        }
        let (first, _) = store
            .console_access_records(&VIEWER, filter, ConsolePage::first(1))
            .unwrap();
        assert!(first.has_next);
        let denied = &first.data[0];
        assert_eq!((denied.trace_id, denied.family), (13, 6));
        assert_eq!(denied.decision, "reject_revoked");
        assert_eq!(denied.device_id, None);
        assert_eq!(denied.session, None);
        assert_eq!(
            store.console_access_event(&VIEWER, 13).unwrap().as_ref(),
            Some(denied)
        );
        assert_eq!(store.console_access_event(&VIEWER, 15).unwrap(), None);

        let (last, _) = store
            .console_access_records(
                &VIEWER,
                filter,
                ConsolePage {
                    offset: 1,
                    limit: 1,
                },
            )
            .unwrap();
        assert!(!last.has_next);
        let accepted = &last.data[0];
        assert_eq!(accepted.trace_id, 11);
        assert_eq!(accepted.device_name.as_deref(), Some("Lab laptop"));
        assert_eq!(accepted.device_type.as_deref(), Some("Laptop"));
        assert_eq!(accepted.granted_vlan, Some(10));
        assert_eq!(accepted.session.as_ref().unwrap().closed_at, None);

        let denied_only = crate::ConsoleAccessFilter {
            denied: true,
            ..filter
        };
        let (filtered, summary) = store
            .console_access_records(&VIEWER, denied_only, ConsolePage::first(10))
            .unwrap();
        assert_eq!(filtered.data.as_slice(), std::slice::from_ref(denied));
        assert_eq!(
            summary,
            crate::ConsoleAccessSummary {
                accepted: 1,
                rejected: 1,
                last_at: Some(51),
            }
        );
        assert_eq!(
            store
                .console_access_summary(
                    &VIEWER,
                    crate::ConsoleAccessFilter {
                        nas: None,
                        ..filter
                    }
                )
                .unwrap()
                .rejected,
            2
        );
        assert_eq!(
            store
                .console_access_summary(&VIEWER, crate::ConsoleAccessFilter { from: 52, ..filter }),
            Err(ConsoleError::Invalid)
        );
        assert_eq!(
            store.console_access_records(&[0; 32], filter, ConsolePage::first(1)),
            Err(ConsoleError::Forbidden)
        );
        assert_eq!(
            store.console_access_event(&[0; 32], 13),
            Err(ConsoleError::Forbidden)
        );
        assert_eq!(
            store.console_device_access(&[0; 32], "lab-a"),
            Err(ConsoleError::Forbidden)
        );

        let device = store.console_device_access(&VIEWER, "lab-a").unwrap();
        assert_eq!(device.latest.as_ref(), Some(accepted));
        assert_eq!(device.latest_session.as_ref(), Some(accepted));
        store
            .0
            .execute_batch(
                "INSERT INTO auth_traces
                     (id,created_at,nas_id,family,identifier,decision,eap,framed_count,
                      tls_version,tls_group,mode)
                 VALUES (17,53,'edge',4,3,'accept',1,0,'TLS1.3','X25519','preferred');
                 INSERT INTO grants VALUES
                     ('private-grant-new','edge','private-fingerprint-for-a','17',2,30,53);
                 UPDATE accounting_bindings SET closed_at=54 WHERE accept_trace_id=11;",
            )
            .unwrap();
        let device = store.console_device_access(&VIEWER, "lab-a").unwrap();
        let latest = device.latest.unwrap();
        assert_eq!((latest.trace_id, latest.granted_vlan), (17, Some(30)));
        assert_eq!(latest.session, None);
        let latest_session = device.latest_session.unwrap();
        assert_eq!(
            (latest_session.trace_id, latest_session.granted_vlan),
            (11, Some(10))
        );
        assert_eq!(latest_session.session.unwrap().closed_at, Some(54));
        assert_eq!(
            store.console_device_access(&VIEWER, "lab-empty").unwrap(),
            crate::ConsoleDeviceAccess::default()
        );
    }

    #[test]
    fn console_pages_bound_rows_and_keep_filtered_audit_stable_after_insert() {
        let store = fixture().unwrap();
        let first = ConsolePage {
            limit: 1,
            offset: 0,
        };
        let second = ConsolePage {
            limit: 1,
            offset: 1,
        };
        let devices = store
            .console_devices_page(&VIEWER, Some("LAB-"), None, first)
            .unwrap();
        assert!(devices.has_next);
        assert_eq!(devices.data[0].id, "lab-a");
        let devices = store
            .console_devices_page(&VIEWER, Some("LAB-"), None, second)
            .unwrap();
        assert!(devices.has_next);
        assert_eq!(devices.data[0].id, "lab-b");
        assert_eq!(
            store
                .console_sessions_page(&VIEWER, ConsoleSessionFilter::default(), second)
                .unwrap()
                .data[0]
                .trace_id,
            11
        );
        assert_eq!(
            store.console_nas_page(&VIEWER, None, second).unwrap().data[0].id,
            "other"
        );
        let credentials = store
            .console_enrollment_page(&VIEWER, None, second)
            .unwrap();
        assert!(!credentials.has_next);
        assert_eq!(credentials.data.certificates[0].device_id, "lab-a");
        assert!(credentials.data.invitations.is_empty());
        assert!(matches!(
            store.console_devices_page(
                &VIEWER,
                None,
                None,
                ConsolePage {
                    limit: 1,
                    offset: u64::MAX
                }
            ),
            Err(ConsoleError::Invalid)
        ));

        let insert = |action, target| {
            store
                .0
                .execute(
                    "INSERT INTO audit_logs(actor,action,target_id,reason,created_at)
                 VALUES ('operator',?1,?2,'policy change',1)",
                    params![action, target],
                )
                .unwrap();
        };
        insert("policy_set", "fixture-older");
        insert("operator_created", "fixture-irrelevant");
        insert("policy_set", "fixture-newer");
        let (page, snapshot) = store
            .console_audit_page(&VIEWER, Some("policy_set"), Some("fixture"), first, None)
            .unwrap();
        assert!(page.has_next);
        assert_eq!(page.data[0].target_id, "fixture-newer");
        insert("policy_set", "fixture-latest");
        let (page, anchor) = store
            .console_audit_page(
                &VIEWER,
                Some("policy_set"),
                Some("fixture"),
                second,
                Some(snapshot),
            )
            .unwrap();
        assert_eq!(anchor, snapshot);
        assert!(!page.has_next);
        assert_eq!(page.data[0].target_id, "fixture-older");
        let (page, latest) = store
            .console_audit_page(&VIEWER, Some("policy_set"), Some("fixture"), first, None)
            .unwrap();
        assert!(latest > snapshot);
        assert_eq!(page.data[0].target_id, "fixture-latest");
    }

    #[test]
    fn console_audit_time_range_filters_before_paging_under_the_same_snapshot() {
        let store = fixture().unwrap();
        let insert = |action, target, created_at| {
            store
                .0
                .execute(
                    "INSERT INTO audit_logs(actor,action,target_id,reason,created_at)
                     VALUES ('operator',?1,?2,'policy change',?3)",
                    params![action, target, created_at],
                )
                .unwrap();
        };
        insert("policy_set", "fixture-too-early", 19);
        insert("policy_set", "fixture-inside", 22);
        insert("policy_set", "fixture-at-start", 20);
        insert("policy_set", "fixture-at-end", 23);
        insert("operator_created", "fixture-other-action", 21);
        insert("policy_set", "unmatched-target", 21);

        let range = ConsoleAuditTimeRange {
            from: Some(20),
            before: Some(23),
        };
        let page = |range, offset, snapshot| {
            store.console_audit_page_in_range(
                &VIEWER,
                Some("policy_set"),
                Some("FIXTURE"),
                range,
                ConsolePage { limit: 1, offset },
                snapshot,
            )
        };
        let (first, snapshot) = page(range, 0, None).unwrap();
        assert!(first.has_next);
        assert_eq!(first.data[0].target_id, "fixture-at-start");
        insert("policy_set", "fixture-new-arrival", 21);
        let (second, anchor) = page(range, 1, Some(snapshot)).unwrap();
        assert_eq!(anchor, snapshot);
        assert!(!second.has_next);
        assert_eq!(second.data[0].target_id, "fixture-inside");

        for (range, expected) in [
            (
                ConsoleAuditTimeRange {
                    from: None,
                    before: Some(20),
                },
                "fixture-too-early",
            ),
            (
                ConsoleAuditTimeRange {
                    from: Some(23),
                    before: None,
                },
                "fixture-at-end",
            ),
        ] {
            let (result, _) = page(range, 0, None).unwrap();
            assert!(!result.has_next);
            assert_eq!(result.data[0].target_id, expected);
        }
        for before in [19, 20] {
            assert!(matches!(
                page(
                    ConsoleAuditTimeRange {
                        from: Some(20),
                        before: Some(before),
                    },
                    0,
                    None
                ),
                Err(ConsoleError::Invalid)
            ));
        }
    }

    #[test]
    fn console_reads_authorized_consistent_and_redacted_views() {
        let mut store = fixture().unwrap();
        assert_eq!(
            store.console_operator(&VIEWER).unwrap().role,
            ConsoleRole::Viewer
        );
        assert_eq!(
            store.console_operator(&ADMIN).unwrap().role,
            ConsoleRole::Admin
        );
        let before = store.0.total_changes();
        let overview = store.console_overview(&VIEWER, 1).unwrap();
        assert_eq!(
            (
                overview.device_count,
                overview.active_devices,
                overview.open_bindings
            ),
            (3, 3, 2)
        );
        assert_eq!(overview.decisions[0].device_id.as_deref(), Some("lab-b"));
        assert_eq!(
            store.console_devices(&VIEWER, Some("-B"), None, 1).unwrap()[0].id,
            "lab-b",
        );
        assert!(
            store
                .console_devices(&VIEWER, None, Some("LAB-B"), 1)
                .unwrap()
                .is_empty()
        );
        let a = &store
            .console_sessions(
                &VIEWER,
                ConsoleSessionFilter {
                    device: Some("lab-a"),
                    nas: Some("edge"),
                    query: Some("DGE"),
                    open: Some(true),
                    transport: Some("udp"),
                    ..ConsoleSessionFilter::default()
                },
                1,
            )
            .unwrap()[0];
        let b = &store
            .console_sessions(
                &VIEWER,
                ConsoleSessionFilter {
                    trace_id: Some(12),
                    ..ConsoleSessionFilter::default()
                },
                1,
            )
            .unwrap()[0];
        assert_eq!(
            (a.trace_id, a.device_id.as_str(), a.nas_id.as_str()),
            (11, "lab-a", "edge")
        );
        assert_eq!(
            (b.device_id.as_str(), b.nas_id.as_str(), b.family),
            ("lab-b", "other", 6)
        );
        assert!(
            b.addresses
                .iter()
                .any(|address| address.address == a.addresses[0].address)
        );
        assert_eq!(
            b.addresses
                .iter()
                .filter(|address| address.address.is_ipv6())
                .count(),
            2
        );
        assert_eq!(b.addresses[2].expires_at, Some(52));
        let nas = &store.console_nas(&VIEWER, Some("edge"), 1).unwrap()[0];
        assert_eq!(nas.endpoints.len(), 2);
        assert_eq!(
            (nas.observations[0].family, nas.observations[0].last_at),
            (4, 50)
        );
        let credentials = store.console_enrollment(&VIEWER, Some("lab-b"), 1).unwrap();
        assert_eq!(credentials.certificates.len(), 1);
        assert_eq!(credentials.invitations.len(), 1);
        assert!(credentials.invitations[0].issued_at.is_none());
        assert!(!format!("{credentials:?}").contains("private-fingerprint-for-b"));
        assert_eq!(
            store.console_policy(&VIEWER, "lab-b", 1).unwrap().history[0].vlan,
            20
        );
        assert_eq!(store.0.total_changes(), before);

        for device in ["lab-a", "lab-empty"] {
            store
                .revoke_device(&ADMIN, device, RevocationReason::Retired)
                .unwrap();
        }
        let enforcement = store
            .console_enforcement(&VIEWER, Some("lab-a"), 1)
            .unwrap();
        assert_eq!(enforcement.devices[0].target_id, "lab-a");
        assert_eq!(enforcement.revocations[0].open_bindings, 1);
        assert!(enforcement.revocations[0].queued_at.is_some());
        let empty = store
            .console_enforcement(&VIEWER, Some("lab-empty"), 1)
            .unwrap();
        assert_eq!(empty.devices[0].target_id, "lab-empty");
        assert!(empty.revocations.is_empty());
        let audit = store
            .console_audit(&VIEWER, Some("certificate_revoked"), None, 1)
            .unwrap();
        assert_eq!(
            audit[0].target_id,
            enforcement.revocations[0].certificate_id
        );
        let disable = store
            .console_audit(&VIEWER, Some("device_disabled"), Some("LAB-A"), 1)
            .unwrap();
        assert_eq!(disable[0].target_id, "lab-a");
        assert!(
            store
                .console_audit(
                    &VIEWER,
                    Some("certificate_revoked"),
                    Some("private-fingerprint-for-a"),
                    1
                )
                .unwrap()
                .is_empty()
        );
        assert!(matches!(
            store.console_policy(&VIEWER, "lab-a", 1),
            Err(ConsoleError::Conflict)
        ));

        store
            .0
            .execute(
                "UPDATE local_operators SET enabled=0 WHERE id='observer'",
                [],
            )
            .unwrap();
        assert!(matches!(
            store.console_operator(&VIEWER),
            Err(ConsoleError::Forbidden)
        ));
        assert!(matches!(
            store.console_sessions(
                &VIEWER,
                ConsoleSessionFilter {
                    device: Some("lab-a"),
                    ..ConsoleSessionFilter::default()
                },
                1,
            ),
            Err(ConsoleError::Forbidden)
        ));
        assert!(matches!(
            store.console_devices(&ADMIN, None, None, 101),
            Err(ConsoleError::Invalid)
        ));
    }
}
