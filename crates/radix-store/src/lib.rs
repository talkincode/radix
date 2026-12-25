//! Local SQLite writer. Call from one serialized application worker.
use rusqlite::{Connection, OpenFlags, Result, Transaction, TransactionBehavior, params};
use std::{net::IpAddr, path::Path, time::Duration};

mod policy;
pub use policy::{MAX_NAS_POLICY_HISTORY_OFFSET, NasPolicyHistoryPage};
pub use policy::{NasPolicyEntry, NasPolicyHistoryEntry, NasPolicyHistoryState, NasPolicyList};
pub use policy::{PolicyAction, PolicyError};
mod tls_approval;
pub use tls_approval::{TlsApproval, TlsApprovalError};
mod diagnostics;
pub use diagnostics::{AuditError, AuditEvent, AuditFilter, MAX_AUDIT_SEARCH_OFFSET};
mod access;
pub use access::{
    ConsoleAccessEvent, ConsoleAccessFilter, ConsoleAccessSession, ConsoleAccessSummary,
    ConsoleDeviceAccess,
};
mod console;
pub use console::{
    ConsoleAddress, ConsoleAudit, ConsoleAuditTimeRange, ConsoleCertificate,
    ConsoleCertificateState, ConsoleDecision, ConsoleDevice, ConsoleEndpoint, ConsoleEnforcement,
    ConsoleEnrollment, ConsoleError, ConsoleInvitation, ConsoleNas, ConsoleObservation,
    ConsoleOperator, ConsoleOverview, ConsolePage, ConsolePolicy, ConsoleReadiness,
    ConsoleRevocation, ConsoleRole, ConsoleSession, ConsoleSessionFilter, Paged,
};
mod operators;
pub use operators::{
    OperatorAccount, OperatorAuth, OperatorLogin, OperatorPasskey, PasskeyUpdate,
    normalize_operator_username,
};
mod operator_access;
pub use operator_access::{OperatorAccess, OperatorCapability, OperatorLevel};
mod accounting;
pub use accounting::Accounting;
mod enforcement;
pub use enforcement::SessionClaim;
mod enforcement_obs;
pub use enforcement_obs::{
    EnforcementSummary, ObservationInput, ObservationKind, ObservationOutcome, ObservationRecord,
};
mod extensions;
pub use extensions::{
    EvidenceCursor, EvidenceFilter, EvidenceSnapshotItem, EvidenceSnapshotPage, ExternalEventInput,
    ExternalEventKind, ExternalEventOutcome, FleetCertificateRecord, FleetDeviceRecord,
    FleetRevocationRecord, FleetSyncOutcome, FleetSyncSnapshot, FleetUserRecord,
};
mod revocation;
pub use revocation::{Revocation, RevocationReason, RevokeError};
mod eap;
pub use eap::{EapTrace, Identity, PolicySnapshot};
mod enrollment;
pub use enrollment::{EnrollmentError, IssuedCertificate, SelfEnrollmentInfo};
mod lifecycle;
pub use lifecycle::{ConsoleUser, UserKind, UserProfileInput};
mod maintenance;
pub use maintenance::{
    RecoveryCheckpoint, RecoveryError, RetentionPolicy, RetentionReport, TraceSequence,
};

pub const MIGRATION_001: &str = include_str!("../migrations/001_initial.sql");
const MIGRATION_002: &str = include_str!("../migrations/002_network.sql");
const MIGRATION_003: &str = include_str!("../migrations/003_eap.sql");
const MIGRATION_004: &str = include_str!("../migrations/004_accounting.sql");
const MIGRATION_005: &str = include_str!("../migrations/005_local_operators.sql");
const MIGRATION_006: &str = include_str!("../migrations/006_enrollment.sql");
const MIGRATION_007: &str = include_str!("../migrations/007_policy_history.sql");
const MIGRATION_008: &str = include_str!("../migrations/008_tls_approvals.sql");
const MIGRATION_009: &str = include_str!("../migrations/009_browser_operators.sql");
const MIGRATION_010: &str = include_str!("../migrations/010_operator_access.sql");
const MIGRATION_011: &str = include_str!("../migrations/011_device_profiles.sql");
const MIGRATION_012: &str = include_str!("../migrations/012_recovery_reenrollment.sql");
const MIGRATION_013: &str = include_str!("../migrations/013_enforcement_observations.sql");
const MIGRATION_014: &str = include_str!("../migrations/014_external_events.sql");
const MIGRATION_015: &str = include_str!("../migrations/015_reassignment_and_self_enroll.sql");
const MIGRATION_016: &str = include_str!("../migrations/016_user_profiles.sql");
const MIGRATION_017: &str = include_str!("../migrations/017_nas_policies.sql");
const SCHEMA_VERSION: i64 = 17;

pub struct Store(Connection);

/// Observed NAS transport for this request, independent of any EAP exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport<'a> {
    Udp,
    RadSec {
        version: &'a str,
        group: &'a str,
        mode: &'a str,
    },
}

impl<'a> Transport<'a> {
    fn columns(
        self,
    ) -> (
        &'static str,
        Option<&'a str>,
        Option<&'a str>,
        Option<&'a str>,
    ) {
        match self {
            Self::Udp => ("udp", None, None, None),
            Self::RadSec {
                version,
                group,
                mode,
            } => ("radsec", Some(version), Some(group), Some(mode)),
        }
    }
}

pub struct Nas {
    pub id: String,
    pub enabled: bool,
    pub endpoints: Vec<IpAddr>,
}

pub struct Trace<'a> {
    pub nas_id: &'a str,
    pub family: u8,
    pub identifier: u8,
    pub eap: bool,
    pub status: Option<u32>,
    pub session_token: Option<[u8; 32]>,
    pub framed_count: usize,
}

impl Trace<'_> {
    pub fn decision(&self) -> &'static str {
        if self.status.is_some() {
            "accounting_recorded"
        } else {
            "reject_unsupported"
        }
    }
}

/// M0 supports unambiguous unicast sources only. Scoped link-local endpoints
/// need interface-aware configuration, not an implicit scope of zero.
pub fn valid_source(ip: IpAddr) -> bool {
    !ip.is_unspecified()
        && !ip.is_multicast()
        && match ip {
            IpAddr::V4(a) => !a.is_broadcast(),
            IpAddr::V6(a) => !a.is_unicast_link_local() && a.to_ipv4_mapped().is_none(),
        }
}

fn insert_source(db: &Connection, id: &str, ip: IpAddr, enabled: bool) -> Result<()> {
    if !valid_source(ip) {
        return Err(rusqlite::Error::InvalidQuery);
    }
    let (family, bytes) = match ip {
        IpAddr::V4(a) => (4, a.octets().to_vec()),
        IpAddr::V6(a) => (6, a.octets().to_vec()),
    };
    db.execute(
        "INSERT INTO nas_endpoints(nas_id,purpose,transport,family,address,port,enabled)
                VALUES (?1,'source','udp',?2,?3,0,?4)",
        params![id, family, bytes, enabled],
    )?;
    Ok(())
}

fn migrate_v1(db: &mut Connection) -> Result<()> {
    // Disable FK rewriting only on this unpublished connection. On any error
    // the transaction rolls back and open() discards the connection.
    db.execute_batch("PRAGMA foreign_keys=OFF; PRAGMA legacy_alter_table=ON;")?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(MIGRATION_002)?;
    {
        let mut query = tx.prepare("SELECT id,address,enabled FROM legacy_nas")?;
        let mut rows = query.query([])?;
        let mut seen = std::collections::HashSet::new();
        while let Some(row) = rows.next()? {
            let ip = row
                .get::<_, String>(1)?
                .parse()
                .map_err(|_| rusqlite::Error::InvalidQuery)?;
            if !seen.insert(ip) {
                return Err(rusqlite::Error::InvalidQuery);
            }
            insert_source(&tx, &row.get::<_, String>(0)?, ip, row.get(2)?)?;
        }
    }
    tx.execute_batch("DROP TABLE legacy_nas;")?;
    if tx.prepare("PRAGMA foreign_key_check")?.exists([])? {
        return Err(rusqlite::Error::InvalidQuery);
    }
    tx.execute_batch("PRAGMA user_version=2;")?;
    tx.commit()?;
    db.execute_batch("PRAGMA legacy_alter_table=OFF; PRAGMA foreign_keys=ON;")
}

fn migrate_v2(db: &mut Connection) -> Result<()> {
    migrate_schema(db, MIGRATION_003)
}

fn migrate_v3(db: &mut Connection) -> Result<()> {
    migrate_schema(db, MIGRATION_004)
}

fn migrate_v4(db: &mut Connection) -> Result<()> {
    migrate_schema(db, MIGRATION_005)
}

fn migrate_v5(db: &mut Connection) -> Result<()> {
    migrate_schema(db, MIGRATION_006)
}

fn migrate_v6(db: &mut Connection) -> Result<()> {
    migrate_schema(db, MIGRATION_007)
}

fn migrate_v7(db: &mut Connection) -> Result<()> {
    migrate_schema(db, MIGRATION_008)
}

fn migrate_v8(db: &mut Connection) -> Result<()> {
    migrate_schema(db, MIGRATION_009)
}

fn migrate_v9(db: &mut Connection) -> Result<()> {
    migrate_schema(db, MIGRATION_010)
}

fn migrate_v10(db: &mut Connection) -> Result<()> {
    migrate_schema(db, MIGRATION_011)
}

fn migrate_v11(db: &mut Connection) -> Result<()> {
    migrate_schema(db, MIGRATION_012)
}

fn migrate_v12(db: &mut Connection) -> Result<()> {
    migrate_schema(db, MIGRATION_013)
}

fn migrate_v13(db: &mut Connection) -> Result<()> {
    migrate_schema(db, MIGRATION_014)
}

fn migrate_v14(db: &mut Connection) -> Result<()> {
    // Rebuild certificates/enrollment_invitations with independent device/user FKs
    // on this unpublished connection. On error the transaction rolls back and open()
    // discards the connection.
    db.execute_batch("PRAGMA foreign_keys=OFF; PRAGMA legacy_alter_table=ON;")?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(MIGRATION_015)?;
    if tx.prepare("PRAGMA foreign_key_check")?.exists([])? {
        return Err(rusqlite::Error::InvalidQuery);
    }
    tx.prepare("SELECT 1 FROM eap_enrollments LIMIT 0")?;
    tx.commit()?;
    db.execute_batch("PRAGMA legacy_alter_table=OFF; PRAGMA foreign_keys=ON;")
}

fn migrate_v15(db: &mut Connection) -> Result<()> {
    migrate_schema(db, MIGRATION_016)
}

fn migrate_v16(db: &mut Connection) -> Result<()> {
    migrate_schema(db, MIGRATION_017)
}

// Check permissions before resolving a device, under the same lock as the write.
fn administrator(tx: &Transaction<'_>, token: &[u8; 32]) -> Result<Option<String>> {
    administrator_as(tx, OperatorAuth::Token(token))
}

fn administrator_as(tx: &Transaction<'_>, auth: OperatorAuth<'_>) -> Result<Option<String>> {
    Ok(operators::resolve_operator(tx, auth)?
        .filter(|operator| operator.access.level() == OperatorLevel::Admin)
        .map(|operator| operator.id))
}

fn operator_with_capability(
    tx: &Transaction<'_>,
    auth: OperatorAuth<'_>,
    capability: OperatorCapability,
) -> Result<Option<String>> {
    Ok(operators::resolve_operator(tx, auth)?
        .filter(|operator| operator.access.allows(capability))
        .map(|operator| operator.id))
}

fn migrate_schema(db: &mut Connection, sql: &str) -> Result<()> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(sql)?;
    if tx.prepare("PRAGMA foreign_key_check")?.exists([])? {
        return Err(rusqlite::Error::InvalidQuery);
    }
    tx.commit()
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        Self::initialize(Connection::open(path)?, true)
    }

    /// Open an existing, current database without provisioning or upgrading it.
    /// Local administration never rewrites the running service's NAS snapshot.
    pub fn open_existing(path: &Path) -> Result<Self> {
        Self::initialize(
            Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?,
            false,
        )
    }

    /// Start the TLS-managed service on an existing database. A supported older
    /// database can receive the additive migrations only after validating the
    /// approved digest under the same write lock as the schema change.
    /// The service must still recheck the current approval before publishing.
    pub fn open_for_tls_service(path: &Path, expected_digest: &[u8; 32]) -> Result<Self> {
        let mut db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        db.busy_timeout(Duration::from_millis(500))?;
        db.execute_batch(
            "PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL; PRAGMA recursive_triggers=ON;",
        )?;
        let schema: i64 = db.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if (8..SCHEMA_VERSION).contains(&schema) {
            let journal: String = db.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
            if journal != "wal" {
                return Err(rusqlite::Error::InvalidQuery);
            }
            // Allow table rebuild in MIGRATION_015 while keeping full FK validation before commit.
            db.execute_batch("PRAGMA foreign_keys=OFF; PRAGMA legacy_alter_table=ON;")?;
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let current_schema: i64 = tx.query_row("PRAGMA user_version", [], |row| row.get(0))?;
            if tls_approval::checked(&tx)?
                .is_none_or(|approval| &approval.digest != expected_digest)
            {
                return Err(rusqlite::Error::InvalidQuery);
            }
            if !(8..=SCHEMA_VERSION).contains(&current_schema) {
                return Err(rusqlite::Error::InvalidQuery);
            }
            if current_schema == 8 {
                tx.execute_batch(MIGRATION_009)?;
            }
            if current_schema <= 9 {
                tx.execute_batch(MIGRATION_010)?;
            }
            if current_schema <= 10 {
                tx.execute_batch(MIGRATION_011)?;
            }
            if current_schema <= 11 {
                tx.execute_batch(MIGRATION_012)?;
            }
            if current_schema <= 12 {
                tx.execute_batch(MIGRATION_013)?;
            }
            if current_schema <= 13 {
                tx.execute_batch(MIGRATION_014)?;
            }
            if current_schema <= 14 {
                tx.execute_batch(MIGRATION_015)?;
            }
            if current_schema <= 15 {
                tx.execute_batch(MIGRATION_016)?;
            }
            if current_schema <= 16 {
                tx.execute_batch(MIGRATION_017)?;
            }
            if tx.prepare("PRAGMA foreign_key_check")?.exists([])? {
                return Err(rusqlite::Error::InvalidQuery);
            }
            tx.prepare("SELECT 1 FROM eap_enrollments LIMIT 0")?;
            tx.commit()?;
            db.execute_batch("PRAGMA legacy_alter_table=OFF; PRAGMA foreign_keys=ON;")?;
        }
        Self::initialize(db, false)
    }

    /// Audit tools must never create or migrate the database.
    pub fn open_readonly(path: &Path) -> Result<Self> {
        Self::initialize(
            Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?,
            false,
        )
    }

    fn initialize(mut db: Connection, upgrade: bool) -> Result<Self> {
        db.busy_timeout(Duration::from_millis(500))?;
        // REPLACE must not bypass the immutable enrollment and revocation triggers.
        db.execute_batch(
            "PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL; PRAGMA recursive_triggers=ON;",
        )?;
        let version: i64 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if !upgrade && version != SCHEMA_VERSION {
            return Err(rusqlite::Error::InvalidQuery);
        }
        match version {
            0 => db.execute_batch(MIGRATION_001)?,
            1..=SCHEMA_VERSION => {}
            _ => return Err(rusqlite::Error::InvalidQuery),
        }
        if version < 2 {
            migrate_v1(&mut db)?;
        }
        if version < 3 {
            migrate_v2(&mut db)?;
        }
        if version < 4 {
            migrate_v3(&mut db)?;
        }
        if version < 5 {
            migrate_v4(&mut db)?;
        }
        if version < 6 {
            migrate_v5(&mut db)?;
        }
        if version < 7 {
            migrate_v6(&mut db)?;
        }
        if version < 8 {
            migrate_v7(&mut db)?;
        }
        if version < 9 {
            migrate_v8(&mut db)?;
        }
        if version < 10 {
            migrate_v9(&mut db)?;
        }
        if version < 11 {
            migrate_v10(&mut db)?;
        }
        if version < 12 {
            migrate_v11(&mut db)?;
        }
        if version < 13 {
            migrate_v12(&mut db)?;
        }
        if version < 14 {
            migrate_v13(&mut db)?;
        }
        if version < 15 {
            migrate_v14(&mut db)?;
        }
        if version < 16 {
            migrate_v15(&mut db)?;
        }
        if version < 17 {
            migrate_v16(&mut db)?;
        }
        let pragma = if upgrade {
            "PRAGMA journal_mode=WAL"
        } else {
            "PRAGMA journal_mode"
        };
        let journal: String = db.query_row(pragma, [], |r| r.get(0))?;
        if journal != "wal" || db.query_row("PRAGMA foreign_keys", [], |r| r.get::<_, u8>(0))? != 1
        {
            return Err(rusqlite::Error::InvalidQuery);
        }
        db.prepare(
            "SELECT id,mode,tls_version,tls_group,transport,transport_tls_version,
                    transport_tls_group,transport_mode FROM auth_traces LIMIT 0",
        )?;
        db.prepare("SELECT * FROM eap_enrollments LIMIT 0")?;
        db.prepare("SELECT * FROM accounting_bindings LIMIT 0")?;
        db.prepare("SELECT id,token_hash,role,enabled FROM local_operators LIMIT 0")?;
        db.prepare("SELECT token_hash,csr_hash,device_id,user_id,actor,renewal,recovery,created_at,expires_at FROM enrollment_invitations LIMIT 0")?;
        db.prepare("SELECT token_hash,csr_hash,cert_id,prior_cert_id,der,issued_at FROM certificate_issuances LIMIT 0")?;
        db.prepare("SELECT device_id,policy_version,vlan_id FROM policy_history LIMIT 0")?;
        db.prepare("SELECT version,digest,actor,approved_at,audit_id FROM tls_approvals LIMIT 0")?;
        db.prepare("SELECT operator_id,username,password_hash,user_handle,revision,must_change_password FROM browser_operators LIMIT 0")?;
        db.prepare(
            "SELECT id,operator_id,label,material,created_at FROM operator_passkeys LIMIT 0",
        )?;
        db.prepare("SELECT device_id,display_name,device_type,profile_version FROM device_profiles LIMIT 0")?;
        db.prepare("SELECT user_id,user_kind,department,contact,expires_at,profile_version FROM user_profiles LIMIT 0")?;
        db.prepare(
            "SELECT id,cert_id,device_id,nas_id,grant_id,kind,outcome,transport,source,detail,actor,observed_at,recorded_at FROM enforcement_observations LIMIT 0",
        )?;
        db.prepare(
            "SELECT source,event_id,sequence,action,target_id,actor,reason,revoked_certs,applied_at FROM external_events LIMIT 0",
        )?;
        db.prepare(
            "SELECT nas_id,device_id,vlan_id,policy_version FROM nas_device_policies LIMIT 0",
        )?;
        db.prepare(
            "SELECT nas_id,device_id,policy_version,vlan_id FROM nas_policy_history LIMIT 0",
        )?;
        Ok(Self(db))
    }

    /// Startup TOML owns UDP source registration. Retain history and control
    /// targets. Omitted NAS registrations lose source access on restart.
    /// Once TLS approval is enabled, use [Self::configure_with_tls] instead.
    pub fn configure(&mut self, entries: &[Nas]) -> Result<()> {
        self.configure_with_tls(entries, None)
    }

    /// Publish the NAS snapshot only if the reviewed TLS version and digest
    /// still match. No approval is valid only before the first approved policy.
    pub fn configure_with_tls(
        &mut self,
        entries: &[Nas],
        expected: Option<TlsApproval>,
    ) -> Result<()> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if tls_approval::checked(&tx)? != expected {
            return Err(rusqlite::Error::InvalidQuery);
        }
        tx.execute_batch(
            "UPDATE nas_devices SET enabled=0;
            UPDATE nas_endpoints SET enabled=0 WHERE purpose='source' AND transport='udp';",
        )?;
        for nas in entries {
            tx.execute(
                "INSERT INTO nas_devices VALUES (?1,?2)
                ON CONFLICT(id) DO UPDATE SET enabled=excluded.enabled",
                params![nas.id, nas.enabled],
            )?;
            tx.execute("DELETE FROM nas_endpoints WHERE nas_id=?1 AND purpose='source' AND transport='udp'",[&nas.id])?;
            for &ip in &nas.endpoints {
                insert_source(&tx, &nas.id, ip, nas.enabled)?;
            }
        }
        tx.commit()
    }

    pub fn record(&self, t: &Trace<'_>) -> Result<i64> {
        self.record_over(t, Transport::Udp)
    }

    pub fn record_over(&self, t: &Trace<'_>, transport: Transport<'_>) -> Result<i64> {
        let (kind, version, group, mode) = transport.columns();
        let count = self.0.execute(
            "INSERT INTO auth_traces(nas_id,family,identifier,decision,eap,acct_status,
                session_token,framed_count,transport,transport_tls_version,transport_tls_group,transport_mode)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
            params![t.nas_id,t.family,t.identifier,t.decision(),t.eap,t.status,t.session_token,
                t.framed_count,kind,version,group,mode],
        )?;
        if count != 1 {
            return Err(rusqlite::Error::InvalidQuery);
        }
        Ok(self.0.last_insert_rowid())
    }
}

#[cfg(test)]
mod tests;
