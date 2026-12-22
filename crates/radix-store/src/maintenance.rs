//! Storage retention pruning, online SQLite backups and freshness checkpoints.
use crate::{ConsoleError, SCHEMA_VERSION, Store, administrator_as, lifecycle::audit};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, backup::Backup,
    params,
};
use sha2::{Digest, Sha256};
use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

const MAX_RETENTION_AGE_SECS: u64 = 315_360_000;
const DEFAULT_BATCH_LIMIT: u32 = 10_000;
const MAX_BATCH_LIMIT: u32 = 100_000;
static STAGE_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetentionPolicy {
    pub trace_max_age_secs: Option<u64>,
    pub session_address_max_age_secs: Option<u64>,
    pub expired_invitation_max_age_secs: Option<u64>,
    pub batch_limit: u32,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            trace_max_age_secs: None,
            session_address_max_age_secs: None,
            expired_invitation_max_age_secs: None,
            batch_limit: DEFAULT_BATCH_LIMIT,
        }
    }
}

impl RetentionPolicy {
    fn validate(self) -> Result<(), ConsoleError> {
        let ages = [
            self.trace_max_age_secs,
            self.session_address_max_age_secs,
            self.expired_invitation_max_age_secs,
        ];
        if ages.iter().all(Option::is_none)
            || !(1..=MAX_BATCH_LIMIT).contains(&self.batch_limit)
            || ages
                .into_iter()
                .flatten()
                .any(|age| !(1..=MAX_RETENTION_AGE_SECS).contains(&age))
        {
            return Err(ConsoleError::Invalid);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetentionReport {
    pub dry_run: bool,
    pub traces_pruned: u64,
    pub session_addresses_pruned: u64,
    pub invitations_pruned: u64,
    pub audit_id: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceSequence {
    pub present: bool,
    pub count: u64,
    pub storage_type: Option<String>,
    pub seq: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryCheckpoint {
    pub schema_version: u32,
    pub schema_digest: [u8; 32],
    pub auth_trace_sequence: TraceSequence,
    pub revocation_count: u64,
    pub revocations_digest: [u8; 32],
    pub pending_outbox_count: u64,
    pub outbox_digest: [u8; 32],
    pub tls_approval_version: u64,
    pub tls_approvals_digest: [u8; 32],
    pub operator_security_digest: [u8; 32],
    pub policy_history_count: u64,
    pub policies_digest: [u8; 32],
    pub certificates_count: u64,
    pub certificates_digest: [u8; 32],
    pub invitations_count: u64,
    pub invitations_digest: [u8; 32],
    pub nas_registry_digest: [u8; 32],
    pub sessions_digest: [u8; 32],
    pub audit_count: u64,
    pub audit_max_id: Option<i64>,
    pub audit_digest: [u8; 32],
    pub trace_count: u64,
    pub trace_max_id: Option<i64>,
    pub observations_count: u64,
    pub observations_digest: [u8; 32],
    pub external_events_count: u64,
    pub external_events_digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryError {
    Forbidden,
    InvalidInput,
    InvalidBackup,
    CheckpointMismatch,
    TargetExists,
    Storage,
}

struct DigestWriter(Sha256);

impl DigestWriter {
    fn new() -> Self {
        Self(Sha256::new())
    }

    fn feed_u64(&mut self, value: u64) {
        self.0.update(value.to_le_bytes());
    }

    fn feed_i64(&mut self, value: i64) {
        self.0.update(value.to_le_bytes());
    }

    fn feed_opt_i64(&mut self, value: Option<i64>) {
        match value {
            Some(v) => {
                self.0.update([1]);
                self.feed_i64(v);
            }
            None => self.0.update([0]),
        }
    }

    fn feed_bytes(&mut self, value: &[u8]) {
        self.feed_u64(value.len() as u64);
        self.0.update(value);
    }

    fn feed_str(&mut self, value: &str) {
        self.feed_bytes(value.as_bytes());
    }

    fn feed_opt_str(&mut self, value: Option<&str>) {
        match value {
            Some(v) => {
                self.0.update([1]);
                self.feed_str(v);
            }
            None => self.0.update([0]),
        }
    }

    fn feed_opt_bytes(&mut self, value: Option<&[u8]>) {
        match value {
            Some(v) => {
                self.0.update([1]);
                self.feed_bytes(v);
            }
            None => self.0.update([0]),
        }
    }

    fn finish(self) -> [u8; 32] {
        self.0.finalize().into()
    }
}

struct StageDir(PathBuf);

impl StageDir {
    fn create_in(parent: &Path) -> Result<Self, RecoveryError> {
        let pid = std::process::id();
        for _ in 0..32 {
            let seq = STAGE_COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = parent.join(format!(".radix-stage-{pid}-{seq}"));
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&candidate) {
                Ok(()) => return Ok(Self(candidate)),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(_) => return Err(RecoveryError::Storage),
            }
        }
        Err(RecoveryError::Storage)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for StageDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn create_private_empty(path: &Path) -> Result<(), RecoveryError> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    match opts.open(path) {
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Err(RecoveryError::TargetExists),
        Err(_) => Err(RecoveryError::Storage),
    }
}

fn has_sqlite_sidecars(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return true;
    };
    ["-wal", "-shm", "-journal"]
        .iter()
        .any(|suffix| fs::symlink_metadata(path.with_file_name(format!("{name}{suffix}"))).is_ok())
}

fn check_integrity_and_schema(conn: &Connection) -> Result<u32, RecoveryError> {
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(|_| RecoveryError::InvalidBackup)?;
    if version != SCHEMA_VERSION {
        return Err(RecoveryError::InvalidBackup);
    }
    let integrity: Vec<String> = conn
        .prepare("PRAGMA integrity_check")
        .and_then(|mut stmt| {
            stmt.query_map([], |row| row.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>()
        })
        .map_err(|_| RecoveryError::InvalidBackup)?;
    if integrity.as_slice() != ["ok"] {
        return Err(RecoveryError::InvalidBackup);
    }
    let has_fk_error = conn
        .prepare("PRAGMA foreign_key_check")
        .and_then(|mut stmt| stmt.exists([]))
        .map_err(|_| RecoveryError::InvalidBackup)?;
    if has_fk_error {
        return Err(RecoveryError::InvalidBackup);
    }
    Ok(version as u32)
}

fn hash_schema(conn: &Connection) -> rusqlite::Result<[u8; 32]> {
    let mut writer = DigestWriter::new();
    let mut stmt = conn.prepare(
        "SELECT type,name,tbl_name,sql FROM sqlite_schema
         WHERE name NOT GLOB 'sqlite_*' ORDER BY type,name",
    )?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        writer.feed_str(&row.get::<_, String>(0)?);
        writer.feed_str(&row.get::<_, String>(1)?);
        writer.feed_str(&row.get::<_, String>(2)?);
        writer.feed_opt_str(row.get::<_, Option<String>>(3)?.as_deref());
    }
    Ok(writer.finish())
}

fn read_trace_sequence(conn: &Connection) -> rusqlite::Result<TraceSequence> {
    let has_seq: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='sqlite_sequence')",
        [],
        |r| r.get(0),
    )?;
    if !has_seq {
        return Ok(TraceSequence {
            present: false,
            count: 0,
            storage_type: None,
            seq: None,
        });
    }
    let mut stmt = conn.prepare(
        "SELECT typeof(seq), CASE WHEN typeof(seq)='integer' THEN seq ELSE NULL END
         FROM sqlite_sequence WHERE name='auth_traces' ORDER BY rowid",
    )?;
    let mut rows = stmt.query([])?;
    let mut count = 0u64;
    let mut storage_type = None;
    let mut seq = None;
    while let Some(row) = rows.next()? {
        if count == 0 {
            storage_type = Some(row.get(0)?);
            seq = row.get(1)?;
        }
        count += 1;
    }
    Ok(TraceSequence {
        present: count > 0,
        count,
        storage_type,
        seq,
    })
}

fn compute_checkpoint(conn: &Connection) -> Result<RecoveryCheckpoint, RecoveryError> {
    let schema_version = check_integrity_and_schema(conn)?;
    let schema_digest = hash_schema(conn).map_err(|_| RecoveryError::InvalidBackup)?;
    let auth_trace_sequence =
        read_trace_sequence(conn).map_err(|_| RecoveryError::InvalidBackup)?;

    let (revocation_count, revocations_digest) = {
        let mut w = DigestWriter::new();
        let mut count = 0u64;
        let mut stmt = conn
            .prepare(
                "SELECT cert_id,actor,reason,revoked_at
                 FROM certificate_revocations ORDER BY cert_id",
            )
            .map_err(|_| RecoveryError::InvalidBackup)?;
        let mut rows = stmt.query([]).map_err(|_| RecoveryError::InvalidBackup)?;
        while let Some(r) = rows.next().map_err(|_| RecoveryError::InvalidBackup)? {
            w.feed_str(
                &r.get::<_, String>(0)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(1)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(2)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(3)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            count += 1;
        }
        (count, w.finish())
    };

    let (pending_outbox_count, outbox_digest) = {
        let mut w = DigestWriter::new();
        let mut count = 0u64;
        let mut stmt = conn
            .prepare("SELECT cert_id,queued_at FROM revocation_outbox ORDER BY cert_id")
            .map_err(|_| RecoveryError::InvalidBackup)?;
        let mut rows = stmt.query([]).map_err(|_| RecoveryError::InvalidBackup)?;
        while let Some(r) = rows.next().map_err(|_| RecoveryError::InvalidBackup)? {
            w.feed_str(
                &r.get::<_, String>(0)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(1)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            count += 1;
        }
        (count, w.finish())
    };

    let (tls_approval_version, tls_approvals_digest) = {
        let mut w = DigestWriter::new();
        let mut max_ver = 0u64;
        let mut stmt = conn
            .prepare(
                "SELECT version,digest,actor,approved_at,audit_id
                 FROM tls_approvals ORDER BY version",
            )
            .map_err(|_| RecoveryError::InvalidBackup)?;
        let mut rows = stmt.query([]).map_err(|_| RecoveryError::InvalidBackup)?;
        while let Some(r) = rows.next().map_err(|_| RecoveryError::InvalidBackup)? {
            let ver = r
                .get::<_, i64>(0)
                .map_err(|_| RecoveryError::InvalidBackup)?;
            max_ver = max_ver.max(ver as u64);
            w.feed_i64(ver);
            w.feed_bytes(
                &r.get::<_, Vec<u8>>(1)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(2)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(3)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(4)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
        }
        (max_ver, w.finish())
    };

    // Hash operator identity, role, capabilities, token/password digests (without
    // emitting raw secret hashes or passkey material) so tampering or stale roles fail.
    let operator_security_digest = {
        let mut w = DigestWriter::new();
        let mut stmt = conn
            .prepare("SELECT id,token_hash,role,enabled FROM local_operators ORDER BY id")
            .map_err(|_| RecoveryError::InvalidBackup)?;
        let mut rows = stmt.query([]).map_err(|_| RecoveryError::InvalidBackup)?;
        while let Some(r) = rows.next().map_err(|_| RecoveryError::InvalidBackup)? {
            w.feed_str(
                &r.get::<_, String>(0)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_bytes(
                &r.get::<_, Vec<u8>>(1)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(2)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(3)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
        }
        let mut stmt = conn
            .prepare(
                "SELECT operator_id,username,access_level,capabilities,revision,must_change_password,password_hash
                 FROM browser_operators ORDER BY operator_id",
            )
            .map_err(|_| RecoveryError::InvalidBackup)?;
        let mut rows = stmt.query([]).map_err(|_| RecoveryError::InvalidBackup)?;
        while let Some(r) = rows.next().map_err(|_| RecoveryError::InvalidBackup)? {
            w.feed_str(
                &r.get::<_, String>(0)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(1)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(2)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(3)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(4)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(5)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(6)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
        }
        let mut stmt = conn
            .prepare(
                "SELECT id,operator_id,label,created_at FROM operator_passkeys
                 ORDER BY operator_id,created_at,id",
            )
            .map_err(|_| RecoveryError::InvalidBackup)?;
        let mut rows = stmt.query([]).map_err(|_| RecoveryError::InvalidBackup)?;
        while let Some(r) = rows.next().map_err(|_| RecoveryError::InvalidBackup)? {
            w.feed_bytes(
                &r.get::<_, Vec<u8>>(0)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(1)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(2)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(3)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
        }
        w.finish()
    };

    let (policy_history_count, policies_digest) = {
        let mut w = DigestWriter::new();
        let mut history_count = 0u64;
        let mut stmt = conn
            .prepare("SELECT id,username,status FROM users ORDER BY id")
            .map_err(|_| RecoveryError::InvalidBackup)?;
        let mut rows = stmt.query([]).map_err(|_| RecoveryError::InvalidBackup)?;
        while let Some(r) = rows.next().map_err(|_| RecoveryError::InvalidBackup)? {
            w.feed_str(
                &r.get::<_, String>(0)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(1)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(2)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
        }
        let mut stmt = conn
            .prepare("SELECT id,user_id,status FROM devices ORDER BY id")
            .map_err(|_| RecoveryError::InvalidBackup)?;
        let mut rows = stmt.query([]).map_err(|_| RecoveryError::InvalidBackup)?;
        while let Some(r) = rows.next().map_err(|_| RecoveryError::InvalidBackup)? {
            w.feed_str(
                &r.get::<_, String>(0)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(1)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(2)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
        }
        let mut stmt = conn
            .prepare(
                "SELECT device_id,vlan_id,policy_version FROM device_policies ORDER BY device_id",
            )
            .map_err(|_| RecoveryError::InvalidBackup)?;
        let mut rows = stmt.query([]).map_err(|_| RecoveryError::InvalidBackup)?;
        while let Some(r) = rows.next().map_err(|_| RecoveryError::InvalidBackup)? {
            w.feed_str(
                &r.get::<_, String>(0)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(1)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(2)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
        }
        let mut stmt = conn
            .prepare(
                "SELECT device_id,policy_version,vlan_id
                 FROM policy_history ORDER BY device_id,policy_version",
            )
            .map_err(|_| RecoveryError::InvalidBackup)?;
        let mut rows = stmt.query([]).map_err(|_| RecoveryError::InvalidBackup)?;
        while let Some(r) = rows.next().map_err(|_| RecoveryError::InvalidBackup)? {
            w.feed_str(
                &r.get::<_, String>(0)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(1)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(2)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            history_count += 1;
        }
        let mut stmt = conn
            .prepare(
                "SELECT device_id,display_name,device_type,profile_version
                 FROM device_profiles ORDER BY device_id",
            )
            .map_err(|_| RecoveryError::InvalidBackup)?;
        let mut rows = stmt.query([]).map_err(|_| RecoveryError::InvalidBackup)?;
        while let Some(r) = rows.next().map_err(|_| RecoveryError::InvalidBackup)? {
            w.feed_str(
                &r.get::<_, String>(0)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_opt_str(
                r.get::<_, Option<String>>(1)
                    .map_err(|_| RecoveryError::InvalidBackup)?
                    .as_deref(),
            );
            w.feed_opt_str(
                r.get::<_, Option<String>>(2)
                    .map_err(|_| RecoveryError::InvalidBackup)?
                    .as_deref(),
            );
            w.feed_i64(
                r.get::<_, i64>(3)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
        }
        let mut stmt = conn
            .prepare(
                "SELECT user_id,user_kind,department,contact,expires_at,profile_version
                 FROM user_profiles ORDER BY user_id",
            )
            .map_err(|_| RecoveryError::InvalidBackup)?;
        let mut rows = stmt.query([]).map_err(|_| RecoveryError::InvalidBackup)?;
        while let Some(r) = rows.next().map_err(|_| RecoveryError::InvalidBackup)? {
            w.feed_str(
                &r.get::<_, String>(0)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(1)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_opt_str(
                r.get::<_, Option<String>>(2)
                    .map_err(|_| RecoveryError::InvalidBackup)?
                    .as_deref(),
            );
            w.feed_opt_str(
                r.get::<_, Option<String>>(3)
                    .map_err(|_| RecoveryError::InvalidBackup)?
                    .as_deref(),
            );
            w.feed_i64(
                r.get::<_, Option<i64>>(4)
                    .map_err(|_| RecoveryError::InvalidBackup)?
                    .unwrap_or(-1),
            );
            w.feed_i64(
                r.get::<_, i64>(5)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
        }
        (history_count, w.finish())
    };

    let (certificates_count, certificates_digest) = {
        let mut w = DigestWriter::new();
        let mut count = 0u64;
        let mut stmt = conn
            .prepare(
                "SELECT c.id,c.issuer_id,c.serial,c.user_id,c.device_id,c.not_before,c.not_after,f.fingerprint
                 FROM certificates c LEFT JOIN certificate_fingerprints f ON f.cert_id=c.id
                 ORDER BY c.id",
            )
            .map_err(|_| RecoveryError::InvalidBackup)?;
        let mut rows = stmt.query([]).map_err(|_| RecoveryError::InvalidBackup)?;
        while let Some(r) = rows.next().map_err(|_| RecoveryError::InvalidBackup)? {
            w.feed_str(
                &r.get::<_, String>(0)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(1)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_bytes(
                &r.get::<_, Vec<u8>>(2)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(3)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(4)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(5)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(6)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            let fp = r
                .get::<_, Option<Vec<u8>>>(7)
                .map_err(|_| RecoveryError::InvalidBackup)?;
            match fp {
                Some(bytes) => {
                    w.feed_u64(1);
                    w.feed_bytes(&bytes);
                }
                None => w.feed_u64(0),
            }
            count += 1;
        }
        (count, w.finish())
    };

    let (invitations_count, invitations_digest) = {
        let mut w = DigestWriter::new();
        let mut count = 0u64;
        let mut stmt = conn
            .prepare(
                "SELECT token_hash,csr_hash,device_id,user_id,actor,renewal,recovery,created_at,expires_at
                 FROM enrollment_invitations ORDER BY token_hash",
            )
            .map_err(|_| RecoveryError::InvalidBackup)?;
        let mut rows = stmt.query([]).map_err(|_| RecoveryError::InvalidBackup)?;
        while let Some(r) = rows.next().map_err(|_| RecoveryError::InvalidBackup)? {
            w.feed_bytes(
                &r.get::<_, Vec<u8>>(0)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_opt_bytes(
                r.get::<_, Option<Vec<u8>>>(1)
                    .map_err(|_| RecoveryError::InvalidBackup)?
                    .as_deref(),
            );
            w.feed_str(
                &r.get::<_, String>(2)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(3)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(4)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(5)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(6)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(7)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(8)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            count += 1;
        }
        let mut stmt = conn
            .prepare(
                "SELECT token_hash,csr_hash,cert_id,prior_cert_id,der,issued_at
                 FROM certificate_issuances ORDER BY token_hash",
            )
            .map_err(|_| RecoveryError::InvalidBackup)?;
        let mut rows = stmt.query([]).map_err(|_| RecoveryError::InvalidBackup)?;
        while let Some(r) = rows.next().map_err(|_| RecoveryError::InvalidBackup)? {
            w.feed_bytes(
                &r.get::<_, Vec<u8>>(0)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_opt_bytes(
                r.get::<_, Option<Vec<u8>>>(1)
                    .map_err(|_| RecoveryError::InvalidBackup)?
                    .as_deref(),
            );
            w.feed_str(
                &r.get::<_, String>(2)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_opt_str(
                r.get::<_, Option<String>>(3)
                    .map_err(|_| RecoveryError::InvalidBackup)?
                    .as_deref(),
            );
            w.feed_bytes(
                &r.get::<_, Vec<u8>>(4)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(5)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
        }
        (count, w.finish())
    };

    let nas_registry_digest = {
        let mut w = DigestWriter::new();
        let mut stmt = conn
            .prepare("SELECT id,enabled FROM nas_devices ORDER BY id")
            .map_err(|_| RecoveryError::InvalidBackup)?;
        let mut rows = stmt.query([]).map_err(|_| RecoveryError::InvalidBackup)?;
        while let Some(r) = rows.next().map_err(|_| RecoveryError::InvalidBackup)? {
            w.feed_str(
                &r.get::<_, String>(0)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(1)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
        }
        let mut stmt = conn
            .prepare(
                "SELECT nas_id,purpose,transport,family,address,scope,port,enabled
                 FROM nas_endpoints
                 ORDER BY nas_id,purpose,transport,family,address,scope,port",
            )
            .map_err(|_| RecoveryError::InvalidBackup)?;
        let mut rows = stmt.query([]).map_err(|_| RecoveryError::InvalidBackup)?;
        while let Some(r) = rows.next().map_err(|_| RecoveryError::InvalidBackup)? {
            w.feed_str(
                &r.get::<_, String>(0)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(1)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(2)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(3)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_bytes(
                &r.get::<_, Vec<u8>>(4)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(5)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(6)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(7)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
        }
        w.finish()
    };

    let sessions_digest = {
        let mut w = DigestWriter::new();
        let mut stmt = conn
            .prepare(
                "SELECT id,nas_id,cert_id,trace_id,policy_version,vlan_id,issued_at
                 FROM grants ORDER BY id",
            )
            .map_err(|_| RecoveryError::InvalidBackup)?;
        let mut rows = stmt.query([]).map_err(|_| RecoveryError::InvalidBackup)?;
        while let Some(r) = rows.next().map_err(|_| RecoveryError::InvalidBackup)? {
            w.feed_str(
                &r.get::<_, String>(0)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(1)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(2)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(3)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(4)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(5)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(6)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
        }
        let mut stmt = conn
            .prepare(
                "SELECT nas_id,acct_session_id,grant_id,started_at
                 FROM online_sessions ORDER BY nas_id,acct_session_id",
            )
            .map_err(|_| RecoveryError::InvalidBackup)?;
        let mut rows = stmt.query([]).map_err(|_| RecoveryError::InvalidBackup)?;
        while let Some(r) = rows.next().map_err(|_| RecoveryError::InvalidBackup)? {
            w.feed_str(
                &r.get::<_, String>(0)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(1)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(2)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(3)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
        }
        let mut stmt = conn
            .prepare(
                "SELECT grant_id,nas_id,acct_session_id,accept_trace_id,closed_at
                 FROM accounting_bindings ORDER BY grant_id",
            )
            .map_err(|_| RecoveryError::InvalidBackup)?;
        let mut rows = stmt.query([]).map_err(|_| RecoveryError::InvalidBackup)?;
        while let Some(r) = rows.next().map_err(|_| RecoveryError::InvalidBackup)? {
            w.feed_str(
                &r.get::<_, String>(0)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(1)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(2)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(3)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_opt_i64(
                r.get::<_, Option<i64>>(4)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
        }
        let mut stmt = conn
            .prepare(
                "SELECT grant_id,family,address,prefix_len,source,first_seen,last_seen,expires_at
                 FROM session_addresses
                 ORDER BY grant_id,family,address,prefix_len,source,first_seen",
            )
            .map_err(|_| RecoveryError::InvalidBackup)?;
        let mut rows = stmt.query([]).map_err(|_| RecoveryError::InvalidBackup)?;
        while let Some(r) = rows.next().map_err(|_| RecoveryError::InvalidBackup)? {
            w.feed_str(
                &r.get::<_, String>(0)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(1)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_bytes(
                &r.get::<_, Vec<u8>>(2)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(3)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(4)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(5)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(6)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_opt_i64(
                r.get::<_, Option<i64>>(7)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
        }
        w.finish()
    };

    let (audit_count, audit_max_id, audit_digest) = {
        let mut w = DigestWriter::new();
        let mut count = 0u64;
        let mut max_id = None;
        let mut stmt = conn
            .prepare(
                "SELECT id,actor,action,target_id,reason,created_at
                 FROM audit_logs ORDER BY id",
            )
            .map_err(|_| RecoveryError::InvalidBackup)?;
        let mut rows = stmt.query([]).map_err(|_| RecoveryError::InvalidBackup)?;
        while let Some(r) = rows.next().map_err(|_| RecoveryError::InvalidBackup)? {
            let id = r
                .get::<_, i64>(0)
                .map_err(|_| RecoveryError::InvalidBackup)?;
            max_id = Some(max_id.map_or(id, |m: i64| m.max(id)));
            w.feed_i64(id);
            w.feed_str(
                &r.get::<_, String>(1)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(2)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(3)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(4)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(5)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            count += 1;
        }
        (count, max_id, w.finish())
    };

    let (trace_count, trace_max_id) = conn
        .query_row("SELECT count(*), max(id) FROM auth_traces", [], |r| {
            Ok((r.get::<_, i64>(0)? as u64, r.get::<_, Option<i64>>(1)?))
        })
        .map_err(|_| RecoveryError::InvalidBackup)?;

    let (observations_count, observations_digest) = {
        let mut w = DigestWriter::new();
        let mut count = 0u64;
        let mut stmt = conn
            .prepare(
                "SELECT id,cert_id,device_id,nas_id,grant_id,kind,outcome,transport,source,detail,actor,observed_at,recorded_at
                 FROM enforcement_observations ORDER BY id",
            )
            .map_err(|_| RecoveryError::InvalidBackup)?;
        let mut rows = stmt.query([]).map_err(|_| RecoveryError::InvalidBackup)?;
        while let Some(r) = rows.next().map_err(|_| RecoveryError::InvalidBackup)? {
            w.feed_i64(
                r.get::<_, i64>(0)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(1)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(2)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_opt_str(
                r.get::<_, Option<String>>(3)
                    .map_err(|_| RecoveryError::InvalidBackup)?
                    .as_deref(),
            );
            w.feed_opt_str(
                r.get::<_, Option<String>>(4)
                    .map_err(|_| RecoveryError::InvalidBackup)?
                    .as_deref(),
            );
            w.feed_str(
                &r.get::<_, String>(5)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(6)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_opt_str(
                r.get::<_, Option<String>>(7)
                    .map_err(|_| RecoveryError::InvalidBackup)?
                    .as_deref(),
            );
            w.feed_str(
                &r.get::<_, String>(8)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_opt_str(
                r.get::<_, Option<String>>(9)
                    .map_err(|_| RecoveryError::InvalidBackup)?
                    .as_deref(),
            );
            w.feed_str(
                &r.get::<_, String>(10)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(11)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(12)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            count += 1;
        }
        (count, w.finish())
    };

    let (external_events_count, external_events_digest) = {
        let mut w = DigestWriter::new();
        let mut count = 0u64;
        let mut stmt = conn
            .prepare(
                "SELECT source,event_id,sequence,action,target_id,actor,reason,revoked_certs,applied_at
                 FROM external_events ORDER BY source,event_id",
            )
            .map_err(|_| RecoveryError::InvalidBackup)?;
        let mut rows = stmt.query([]).map_err(|_| RecoveryError::InvalidBackup)?;
        while let Some(r) = rows.next().map_err(|_| RecoveryError::InvalidBackup)? {
            w.feed_str(
                &r.get::<_, String>(0)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(1)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(2)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(3)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(4)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(5)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_str(
                &r.get::<_, String>(6)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(7)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            w.feed_i64(
                r.get::<_, i64>(8)
                    .map_err(|_| RecoveryError::InvalidBackup)?,
            );
            count += 1;
        }
        (count, w.finish())
    };

    Ok(RecoveryCheckpoint {
        schema_version,
        schema_digest,
        auth_trace_sequence,
        revocation_count,
        revocations_digest,
        pending_outbox_count,
        outbox_digest,
        tls_approval_version,
        tls_approvals_digest,
        operator_security_digest,
        policy_history_count,
        policies_digest,
        certificates_count,
        certificates_digest,
        invitations_count,
        invitations_digest,
        nas_registry_digest,
        sessions_digest,
        audit_count,
        audit_max_id,
        audit_digest,
        trace_count,
        trace_max_id,
        observations_count,
        observations_digest,
        external_events_count,
        external_events_digest,
    })
}

fn require_admin_tx(tx: &Transaction<'_>, token: &[u8; 32]) -> Result<String, ConsoleError> {
    administrator_as(tx, crate::OperatorAuth::Token(token))?.ok_or(ConsoleError::Forbidden)
}

fn require_admin_conn(conn: &Connection, token: &[u8; 32]) -> Result<bool, RecoveryError> {
    let digest = Sha256::digest(token);
    let role: Option<String> = conn
        .query_row(
            "SELECT role FROM local_operators WHERE token_hash=?1 AND enabled=1",
            params![&digest[..]],
            |r| r.get(0),
        )
        .optional()
        .map_err(|_| RecoveryError::InvalidBackup)?;
    Ok(role.as_deref() == Some("admin"))
}

fn copy_sqlite_verified(
    src: &Connection,
    destination: &Path,
    expected: Option<&RecoveryCheckpoint>,
) -> Result<RecoveryCheckpoint, RecoveryError> {
    let Some(parent) = destination.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Err(RecoveryError::InvalidInput);
    };
    if fs::symlink_metadata(destination).is_ok() || has_sqlite_sidecars(destination) {
        return Err(RecoveryError::TargetExists);
    }
    let stage_dir = StageDir::create_in(parent)?;
    let staged = stage_dir.path().join("snapshot.db");
    create_private_empty(&staged)?;

    let checkpoint = {
        let mut target = Connection::open_with_flags(&staged, OpenFlags::SQLITE_OPEN_READ_WRITE)
            .map_err(|_| RecoveryError::Storage)?;
        target
            .busy_timeout(Duration::from_millis(500))
            .map_err(|_| RecoveryError::Storage)?;
        {
            let backup = Backup::new(src, &mut target).map_err(|_| RecoveryError::Storage)?;
            backup
                .run_to_completion(256, Duration::ZERO, None)
                .map_err(|_| RecoveryError::Storage)?;
        }
        let copied = compute_checkpoint(&target)?;
        if let Some(wanted) = expected
            && &copied != wanted
        {
            return Err(RecoveryError::CheckpointMismatch);
        }
        copied
    };

    if has_sqlite_sidecars(&staged) || has_sqlite_sidecars(destination) {
        return Err(RecoveryError::TargetExists);
    }
    match fs::hard_link(&staged, destination) {
        Ok(()) => Ok(checkpoint),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Err(RecoveryError::TargetExists),
        Err(_) => Err(RecoveryError::Storage),
    }
}

impl Store {
    /// Bounded cleanup of expired traces, closed session addresses, and expired
    /// unredeemed invitations while keeping all security and accounting evidence.
    pub fn prune_retention_as(
        &mut self,
        operator_token: &[u8; 32],
        policy: RetentionPolicy,
        dry_run: bool,
    ) -> Result<RetentionReport, ConsoleError> {
        self.prune_retention_at(operator_token, policy, dry_run, None)
    }

    pub(crate) fn prune_retention_at(
        &mut self,
        operator_token: &[u8; 32],
        policy: RetentionPolicy,
        dry_run: bool,
        now_override: Option<i64>,
    ) -> Result<RetentionReport, ConsoleError> {
        policy.validate()?;
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let actor = require_admin_tx(&tx, operator_token)?;
        let now = match now_override {
            Some(ts) => ts,
            None => tx.query_row("SELECT unixepoch()", [], |r| r.get(0))?,
        };
        let limit = i64::from(policy.batch_limit);

        let traces_pruned = match policy.trace_max_age_secs {
            Some(age) => {
                let cutoff = now.saturating_sub(age as i64);
                let filter = "created_at < ?1
                    AND NOT EXISTS (SELECT 1 FROM accounting_bindings ab WHERE ab.accept_trace_id = auth_traces.id)
                    AND NOT EXISTS (SELECT 1 FROM grants g WHERE g.trace_id = CAST(auth_traces.id AS TEXT))";
                if dry_run {
                    tx.query_row(
                        &format!("SELECT count(*) FROM (SELECT id FROM auth_traces WHERE {filter} ORDER BY id ASC LIMIT ?2)"),
                        params![cutoff, limit],
                        |r| r.get::<_, i64>(0),
                    )? as u64
                } else {
                    tx.execute(
                        &format!("DELETE FROM auth_traces WHERE id IN (SELECT id FROM auth_traces WHERE {filter} ORDER BY id ASC LIMIT ?2)"),
                        params![cutoff, limit],
                    )? as u64
                }
            }
            None => 0,
        };

        let session_addresses_pruned = match policy.session_address_max_age_secs {
            Some(age) => {
                let cutoff = now.saturating_sub(age as i64);
                let filter = "expires_at IS NOT NULL AND expires_at < ?1
                    AND NOT EXISTS (SELECT 1 FROM online_sessions os WHERE os.grant_id = session_addresses.grant_id)
                    AND NOT EXISTS (SELECT 1 FROM accounting_bindings ab WHERE ab.grant_id = session_addresses.grant_id AND ab.closed_at IS NULL)";
                if dry_run {
                    tx.query_row(
                        &format!("SELECT count(*) FROM (SELECT rowid FROM session_addresses WHERE {filter} ORDER BY expires_at ASC, rowid ASC LIMIT ?2)"),
                        params![cutoff, limit],
                        |r| r.get::<_, i64>(0),
                    )? as u64
                } else {
                    tx.execute(
                        &format!("DELETE FROM session_addresses WHERE rowid IN (SELECT rowid FROM session_addresses WHERE {filter} ORDER BY expires_at ASC, rowid ASC LIMIT ?2)"),
                        params![cutoff, limit],
                    )? as u64
                }
            }
            None => 0,
        };

        let invitations_pruned = match policy.expired_invitation_max_age_secs {
            Some(age) => {
                let cutoff = now.saturating_sub(age as i64);
                let filter = "expires_at < ?1
                    AND NOT EXISTS (SELECT 1 FROM certificate_issuances ci WHERE ci.token_hash = enrollment_invitations.token_hash)";
                if dry_run {
                    tx.query_row(
                        &format!("SELECT count(*) FROM (SELECT rowid FROM enrollment_invitations WHERE {filter} ORDER BY expires_at ASC, created_at ASC LIMIT ?2)"),
                        params![cutoff, limit],
                        |r| r.get::<_, i64>(0),
                    )? as u64
                } else {
                    tx.execute(
                        &format!("DELETE FROM enrollment_invitations WHERE rowid IN (SELECT rowid FROM enrollment_invitations WHERE {filter} ORDER BY expires_at ASC, created_at ASC LIMIT ?2)"),
                        params![cutoff, limit],
                    )? as u64
                }
            }
            None => 0,
        };

        if dry_run {
            return Ok(RetentionReport {
                dry_run: true,
                traces_pruned,
                session_addresses_pruned,
                invitations_pruned,
                audit_id: None,
            });
        }

        let summary = format!(
            "traces={traces_pruned} addresses={session_addresses_pruned} invitations={invitations_pruned}"
        );
        audit(&tx, &actor, "retention_pruned", "database", &summary)?;
        let audit_id = tx.last_insert_rowid();
        tx.commit()?;
        Ok(RetentionReport {
            dry_run: false,
            traces_pruned,
            session_addresses_pruned,
            invitations_pruned,
            audit_id: Some(audit_id),
        })
    }

    /// Compute the deterministic recovery checkpoint for a verified store after
    /// checking that the caller presents an active local administrator token.
    pub fn checkpoint_as(
        &self,
        operator_token: &[u8; 32],
    ) -> Result<RecoveryCheckpoint, RecoveryError> {
        let tx = self
            .0
            .unchecked_transaction()
            .map_err(|_| RecoveryError::Storage)?;
        let authorized = require_admin_conn(&tx, operator_token)?;
        if !authorized {
            return Err(RecoveryError::Forbidden);
        }
        compute_checkpoint(&tx)
    }

    /// Perform an online WAL-safe backup into a new private file (`0o600`),
    /// returning the checkpoint verified from the copied snapshot.
    pub fn online_backup_as(
        &self,
        operator_token: &[u8; 32],
        destination: &Path,
    ) -> Result<RecoveryCheckpoint, RecoveryError> {
        if !require_admin_conn(&self.0, operator_token)? {
            return Err(RecoveryError::Forbidden);
        }
        copy_sqlite_verified(&self.0, destination, None)
    }

    /// Verify an offline backup against an externally persisted checkpoint
    /// without mutating existing files, optionally staging a restored copy.
    pub fn verify_and_restore_backup(
        backup_path: &Path,
        expected: &RecoveryCheckpoint,
        operator_token: &[u8; 32],
        restore_to: Option<&Path>,
    ) -> Result<(), RecoveryError> {
        if fs::symlink_metadata(backup_path).is_err() || has_sqlite_sidecars(backup_path) {
            return Err(RecoveryError::InvalidBackup);
        }
        let abs = fs::canonicalize(backup_path).map_err(|_| RecoveryError::InvalidBackup)?;
        let encoded = abs
            .to_str()
            .ok_or(RecoveryError::InvalidBackup)?
            .replace('%', "%25")
            .replace('?', "%3F")
            .replace('#', "%23");
        let uri = format!("file:{encoded}?immutable=1");
        let conn = Connection::open_with_flags(
            uri,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|_| RecoveryError::InvalidBackup)?;
        let actual = compute_checkpoint(&conn)?;
        if &actual != expected {
            return Err(RecoveryError::CheckpointMismatch);
        }
        if !require_admin_conn(&conn, operator_token)? {
            return Err(RecoveryError::Forbidden);
        }
        if let Some(destination) = restore_to {
            copy_sqlite_verified(&conn, destination, Some(expected))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ConsoleRole;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("radix-maint-{name}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn retention_prunes_only_unreferenced_expired_records_and_rolls_back_on_audit_failure() {
        let dir = unique_dir("retention");
        let mut store = Store::open(&dir.join("test.db")).unwrap();
        let admin = [0x11u8; 32];
        let viewer = [0x22u8; 32];
        store.bootstrap_local_operator("admin-1", &admin).unwrap();
        store
            .create_local_operator_as(
                crate::OperatorAuth::Token(&admin),
                "viewer-1",
                ConsoleRole::Viewer,
                &viewer,
            )
            .unwrap();
        store
            .0
            .execute("INSERT INTO nas_devices VALUES ('lab',1)", [])
            .unwrap();
        store
            .create_user_as(crate::OperatorAuth::Token(&admin), "alice", "Alice")
            .unwrap();
        store
            .create_device_as(
                crate::OperatorAuth::Token(&admin),
                "dev-a",
                "alice",
                10,
                None,
                None,
            )
            .unwrap();

        let now = 2_000_000_000i64;
        // Seed old & recent traces, bound grant + open/closed session addresses,
        // and redeemed/unredeemed/fresh invitations. Grant must precede revocation.
        store
            .0
            .execute_batch(&format!(
                "INSERT INTO certificates VALUES ('cert-a','ca-1',X'01','alice','dev-a',{0},{1});
                 INSERT INTO certificate_fingerprints VALUES ('cert-a', randomblob(32));
                 INSERT INTO enrollment_invitations(token_hash,csr_hash,device_id,user_id,actor,renewal,recovery,created_at,expires_at)
                   VALUES (X'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                           X'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
                           'dev-a','alice','admin-1',0,0,{3},{4}),
                          (X'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',
                           X'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd',
                           'dev-a','alice','admin-1',0,0,{5},{6}),
                          (X'eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee',
                           X'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
                           'dev-a','alice','admin-1',0,0,{7},{8});
                 INSERT INTO certificate_issuances VALUES (
                   X'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',
                   X'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd',
                   'cert-a',NULL,X'3000',{5});
                 INSERT INTO auth_traces(id,created_at,nas_id,family,identifier,decision,eap,framed_count)
                   VALUES (1,{3},'lab',4,1,'reject_unsupported',0,0),
                          (2,{3},'lab',6,2,'reject_unsupported',0,0),
                          (3,{7},'lab',4,3,'reject_unsupported',0,0);
                 INSERT INTO auth_traces(id,created_at,nas_id,family,identifier,decision,eap,tls_version,tls_group,mode,framed_count)
                   VALUES (4,{3},'lab',6,4,'accept',1,'TLS1.3','X25519','preferred',0);
                 UPDATE sqlite_sequence SET seq=10 WHERE name='auth_traces';
                 INSERT INTO grants VALUES ('g-old-bound','lab','cert-a','4',1,10,{3});
                 INSERT INTO accounting_bindings VALUES ('g-old-bound','lab','sess-1',4,{4});
                 INSERT INTO session_addresses VALUES
                   ('g-old-bound',6,X'20010db8000000000000000000000001',128,'acct',100,200,{4}),
                   ('g-old-bound',6,X'20010db8000000000000000000000002',128,'acct',100,200,NULL);
                 INSERT INTO certificate_revocations VALUES ('cert-a','admin-1','lost',{2});
                ",
                now - 5000,
                now + 5000,
                now - 4000,
                now - 3000, // created_at old
                now - 2000, // expired old
                now - 3000, // redeemed old
                now - 2000,
                now - 10,   // fresh
                now + 500,
            ))
            .unwrap();

        let policy = RetentionPolicy {
            trace_max_age_secs: Some(600),
            session_address_max_age_secs: Some(600),
            expired_invitation_max_age_secs: Some(600),
            batch_limit: 100,
        };

        // Viewer cannot prune.
        assert_eq!(
            store.prune_retention_at(&viewer, policy, false, Some(now)),
            Err(ConsoleError::Forbidden)
        );
        // Invalid age 0 rejected.
        assert_eq!(
            store.prune_retention_at(
                &admin,
                RetentionPolicy {
                    trace_max_age_secs: Some(0),
                    ..Default::default()
                },
                false,
                Some(now),
            ),
            Err(ConsoleError::Invalid)
        );

        // Dry run matches counts without mutating.
        let dry = store
            .prune_retention_at(&admin, policy, true, Some(now))
            .unwrap();
        assert_eq!(dry.traces_pruned, 2);
        assert_eq!(dry.session_addresses_pruned, 1);
        assert_eq!(dry.invitations_pruned, 1);
        assert_eq!(dry.audit_id, None);

        // Audit failure rolls back all pruning atomically.
        store
            .0
            .execute_batch(
                "CREATE TRIGGER fail_retention_audit BEFORE INSERT ON audit_logs
                 WHEN NEW.action='retention_pruned'
                 BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END;",
            )
            .unwrap();
        assert!(
            store
                .prune_retention_at(&admin, policy, false, Some(now))
                .is_err()
        );
        let trace_count: i64 = store
            .0
            .query_row("SELECT count(*) FROM auth_traces", [], |r| r.get(0))
            .unwrap();
        assert_eq!(trace_count, 4);
        store
            .0
            .execute("DROP TRIGGER fail_retention_audit", [])
            .unwrap();

        // Real prune succeeds and leaves bound traces, open addresses, redeemed
        // invitations, revocations, outbox, and sqlite_sequence intact.
        let report = store
            .prune_retention_at(&admin, policy, false, Some(now))
            .unwrap();
        assert_eq!(report.traces_pruned, 2);
        assert_eq!(report.session_addresses_pruned, 1);
        assert_eq!(report.invitations_pruned, 1);
        assert!(report.audit_id.is_some());

        let remaining_traces: Vec<i64> = store
            .0
            .prepare("SELECT id FROM auth_traces ORDER BY id")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(remaining_traces, vec![3, 4]);
        let seq: i64 = store
            .0
            .query_row(
                "SELECT seq FROM sqlite_sequence WHERE name='auth_traces'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(seq, 10);
        let remaining_addresses: i64 = store
            .0
            .query_row("SELECT count(*) FROM session_addresses", [], |r| r.get(0))
            .unwrap();
        assert_eq!(remaining_addresses, 1);
        let remaining_invitations: i64 = store
            .0
            .query_row("SELECT count(*) FROM enrollment_invitations", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(remaining_invitations, 2);
        let revocation_count: i64 = store
            .0
            .query_row("SELECT count(*) FROM revocation_outbox", [], |r| r.get(0))
            .unwrap();
        assert_eq!(revocation_count, 1);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn online_backup_and_checkpoint_reject_drift_roles_and_existing_targets() {
        let dir = unique_dir("backup");
        let live_path = dir.join("live.db");
        let mut store = Store::open(&live_path).unwrap();
        let admin = [0x33u8; 32];
        let viewer = [0x44u8; 32];
        store.bootstrap_local_operator("admin-1", &admin).unwrap();
        store
            .create_local_operator_as(
                crate::OperatorAuth::Token(&admin),
                "viewer-1",
                ConsoleRole::Viewer,
                &viewer,
            )
            .unwrap();

        let backup_before = dir.join("before.db");
        assert_eq!(
            store.online_backup_as(&viewer, &backup_before),
            Err(RecoveryError::Forbidden)
        );
        assert!(!backup_before.exists());

        let cp_before = store.online_backup_as(&admin, &backup_before).unwrap();
        assert!(!has_sqlite_sidecars(&backup_before));
        // Existing backup file cannot be overwritten.
        assert_eq!(
            store.online_backup_as(&admin, &backup_before),
            Err(RecoveryError::TargetExists)
        );

        // Mutate state: provision user. Stale backup must be rejected by new checkpoint.
        store
            .create_user_as(crate::OperatorAuth::Token(&admin), "bob", "Bob")
            .unwrap();
        let cp_after = store.checkpoint_as(&admin).unwrap();
        assert_ne!(cp_before, cp_after);
        assert_eq!(
            Store::verify_and_restore_backup(&backup_before, &cp_after, &admin, None),
            Err(RecoveryError::CheckpointMismatch)
        );

        let backup_after = dir.join("after.db");
        let cp_after_backup = store.online_backup_as(&admin, &backup_after).unwrap();
        assert_eq!(cp_after_backup, cp_after);

        let restored = dir.join("restored.db");
        assert_eq!(
            Store::verify_and_restore_backup(&backup_after, &cp_after, &viewer, Some(&restored)),
            Err(RecoveryError::Forbidden)
        );
        assert!(!restored.exists());
        Store::verify_and_restore_backup(&backup_after, &cp_after, &admin, Some(&restored))
            .unwrap();
        assert!(restored.exists());
        assert_eq!(
            Store::verify_and_restore_backup(&backup_after, &cp_after, &admin, Some(&restored)),
            Err(RecoveryError::TargetExists)
        );

        let _ = fs::remove_dir_all(dir);
    }
}
