//! Local SQLite writer. Call from one serialized application worker.
use rusqlite::{Connection, Result, TransactionBehavior, params};
use std::{net::IpAddr, path::Path, time::Duration};

mod eap;
pub use eap::{EapTrace, Identity};

pub const MIGRATION_001: &str = include_str!("../migrations/001_initial.sql");
const MIGRATION_002: &str = include_str!("../migrations/002_network.sql");
const MIGRATION_003: &str = include_str!("../migrations/003_eap.sql");

pub struct Store(Connection);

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
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(MIGRATION_003)?;
    if tx.prepare("PRAGMA foreign_key_check")?.exists([])? {
        return Err(rusqlite::Error::InvalidQuery);
    }
    tx.commit()
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let mut db = Connection::open(path)?;
        db.busy_timeout(Duration::from_millis(500))?;
        // REPLACE must not bypass the immutable enrollment and revocation triggers.
        db.execute_batch(
            "PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL; PRAGMA recursive_triggers=ON;",
        )?;
        let version: i64 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        match version {
            0 => db.execute_batch(MIGRATION_001)?,
            1..=3 => {}
            _ => return Err(rusqlite::Error::InvalidQuery),
        }
        if version < 2 {
            migrate_v1(&mut db)?;
        }
        if version < 3 {
            migrate_v2(&mut db)?;
        }
        let journal: String = db.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
        if journal != "wal" || db.query_row("PRAGMA foreign_keys", [], |r| r.get::<_, u8>(0))? != 1
        {
            return Err(rusqlite::Error::InvalidQuery);
        }
        db.prepare("SELECT id,mode,tls_version,tls_group FROM auth_traces LIMIT 0")?;
        db.prepare("SELECT * FROM eap_enrollments LIMIT 0")?;
        Ok(Self(db))
    }

    /// Startup TOML owns UDP source registration. Retain history and control
    /// targets. Omitted NAS registrations lose source access on restart.
    pub fn configure(&mut self, entries: &[Nas]) -> Result<()> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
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
        self.0.execute("INSERT INTO auth_traces(nas_id,family,identifier,decision,eap,acct_status,session_token,framed_count)
            VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",params![t.nas_id,t.family,t.identifier,t.decision(),t.eap,t.status,t.session_token,t.framed_count])?;
        Ok(self.0.last_insert_rowid())
    }
}

#[cfg(test)]
mod tests;
