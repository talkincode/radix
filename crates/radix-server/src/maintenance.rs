//! Host-only CLI commands for storage retention pruning, backups and recovery checks.
use crate::{
    admin::operator_token,
    config::hex32,
    local_admin::{finish_result, get, parse_pair_args},
};
use radix_store::{
    ConsoleError, ObservationInput, ObservationKind, ObservationOutcome, OperatorAuth,
    RecoveryCheckpoint, RecoveryError, RetentionPolicy, Store, TraceSequence,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    ffi::OsString,
    fmt::Write as _,
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

pub const PRUNE_RETENTION: &str = "prune-retention --database PATH [--trace-max-age-secs N] [--address-max-age-secs N] [--invitation-max-age-secs N] [--limit N] [--dry-run]";
pub const CHECKPOINT: &str = "checkpoint --database PATH --output FILE";
pub const BACKUP: &str = "backup --database PATH --output FILE [--checkpoint FILE]";
pub const RESTORE_CHECK: &str = "restore-check --backup PATH --checkpoint FILE [--restore-to PATH]";
pub const RECORD_OBSERVATION: &str = "record-observation --database PATH --device ID --cert CERT_ID --kind disconnect_reply|nas_session_removal|endpoint_ipv4_probe|endpoint_ipv6_probe --outcome OUTCOME --source SOURCE [--transport udp|radsec] [--nas NAS_ID] [--grant GRANT_ID] [--detail TEXT] [--observed-at UNIX_SECS]";

const CHECKPOINT_FORMAT_VERSION: u32 = 1;

#[derive(Serialize, Deserialize)]
struct TraceSequenceDoc {
    present: bool,
    count: u64,
    storage_type: Option<String>,
    seq: Option<i64>,
}

#[derive(Serialize, Deserialize)]
struct CheckpointDocument {
    format_version: u32,
    schema_version: u32,
    schema_digest: String,
    auth_trace_sequence: TraceSequenceDoc,
    revocation_count: u64,
    revocations_digest: String,
    pending_outbox_count: u64,
    outbox_digest: String,
    tls_approval_version: u64,
    tls_approvals_digest: String,
    operator_security_digest: String,
    policy_history_count: u64,
    policies_digest: String,
    certificates_count: u64,
    certificates_digest: String,
    invitations_count: u64,
    invitations_digest: String,
    nas_registry_digest: String,
    sessions_digest: String,
    audit_count: u64,
    audit_max_id: Option<i64>,
    audit_digest: String,
    trace_count: u64,
    trace_max_id: Option<i64>,
    observations_count: u64,
    observations_digest: String,
    external_events_count: u64,
    external_events_digest: String,
    backup_sha256: Option<String>,
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn decode_hex32(text: &str) -> Option<[u8; 32]> {
    hex32(text.as_bytes())
}

impl CheckpointDocument {
    fn from_checkpoint(cp: &RecoveryCheckpoint, backup_sha256: Option<String>) -> Self {
        Self {
            format_version: CHECKPOINT_FORMAT_VERSION,
            schema_version: cp.schema_version,
            schema_digest: encode_hex(&cp.schema_digest),
            auth_trace_sequence: TraceSequenceDoc {
                present: cp.auth_trace_sequence.present,
                count: cp.auth_trace_sequence.count,
                storage_type: cp.auth_trace_sequence.storage_type.clone(),
                seq: cp.auth_trace_sequence.seq,
            },
            revocation_count: cp.revocation_count,
            revocations_digest: encode_hex(&cp.revocations_digest),
            pending_outbox_count: cp.pending_outbox_count,
            outbox_digest: encode_hex(&cp.outbox_digest),
            tls_approval_version: cp.tls_approval_version,
            tls_approvals_digest: encode_hex(&cp.tls_approvals_digest),
            operator_security_digest: encode_hex(&cp.operator_security_digest),
            policy_history_count: cp.policy_history_count,
            policies_digest: encode_hex(&cp.policies_digest),
            certificates_count: cp.certificates_count,
            certificates_digest: encode_hex(&cp.certificates_digest),
            invitations_count: cp.invitations_count,
            invitations_digest: encode_hex(&cp.invitations_digest),
            nas_registry_digest: encode_hex(&cp.nas_registry_digest),
            sessions_digest: encode_hex(&cp.sessions_digest),
            audit_count: cp.audit_count,
            audit_max_id: cp.audit_max_id,
            audit_digest: encode_hex(&cp.audit_digest),
            trace_count: cp.trace_count,
            trace_max_id: cp.trace_max_id,
            observations_count: cp.observations_count,
            observations_digest: encode_hex(&cp.observations_digest),
            external_events_count: cp.external_events_count,
            external_events_digest: encode_hex(&cp.external_events_digest),
            backup_sha256,
        }
    }

    fn into_checkpoint(self) -> Result<(RecoveryCheckpoint, Option<[u8; 32]>), &'static str> {
        if self.format_version != CHECKPOINT_FORMAT_VERSION {
            return Err("unsupported checkpoint format");
        }
        let backup_sha256 = match self.backup_sha256 {
            Some(ref text) => {
                Some(decode_hex32(text).ok_or("invalid backup digest in checkpoint")?)
            }
            None => None,
        };
        let err = "invalid checkpoint digest";
        Ok((
            RecoveryCheckpoint {
                schema_version: self.schema_version,
                schema_digest: decode_hex32(&self.schema_digest).ok_or(err)?,
                auth_trace_sequence: TraceSequence {
                    present: self.auth_trace_sequence.present,
                    count: self.auth_trace_sequence.count,
                    storage_type: self.auth_trace_sequence.storage_type,
                    seq: self.auth_trace_sequence.seq,
                },
                revocation_count: self.revocation_count,
                revocations_digest: decode_hex32(&self.revocations_digest).ok_or(err)?,
                pending_outbox_count: self.pending_outbox_count,
                outbox_digest: decode_hex32(&self.outbox_digest).ok_or(err)?,
                tls_approval_version: self.tls_approval_version,
                tls_approvals_digest: decode_hex32(&self.tls_approvals_digest).ok_or(err)?,
                operator_security_digest: decode_hex32(&self.operator_security_digest)
                    .ok_or(err)?,
                policy_history_count: self.policy_history_count,
                policies_digest: decode_hex32(&self.policies_digest).ok_or(err)?,
                certificates_count: self.certificates_count,
                certificates_digest: decode_hex32(&self.certificates_digest).ok_or(err)?,
                invitations_count: self.invitations_count,
                invitations_digest: decode_hex32(&self.invitations_digest).ok_or(err)?,
                nas_registry_digest: decode_hex32(&self.nas_registry_digest).ok_or(err)?,
                sessions_digest: decode_hex32(&self.sessions_digest).ok_or(err)?,
                audit_count: self.audit_count,
                audit_max_id: self.audit_max_id,
                audit_digest: decode_hex32(&self.audit_digest).ok_or(err)?,
                trace_count: self.trace_count,
                trace_max_id: self.trace_max_id,
                observations_count: self.observations_count,
                observations_digest: decode_hex32(&self.observations_digest).ok_or(err)?,
                external_events_count: self.external_events_count,
                external_events_digest: decode_hex32(&self.external_events_digest).ok_or(err)?,
            },
            backup_sha256,
        ))
    }
}

fn sha256_file(path: &Path) -> Result<[u8; 32], &'static str> {
    let mut file = fs::File::open(path).map_err(|_| "cannot read backup file")?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let read = file.read(&mut buf).map_err(|_| "cannot read backup file")?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(hasher.finalize().into())
}

fn write_private_json(path: &Path, doc: &CheckpointDocument) -> Result<(), &'static str> {
    if fs::symlink_metadata(path).is_ok() {
        return Err("checkpoint target already exists");
    }
    let bytes = serde_json::to_vec_pretty(doc).map_err(|_| "cannot serialize checkpoint")?;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = match opts.open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            return Err("checkpoint target already exists");
        }
        Err(_) => return Err("cannot create checkpoint file"),
    };
    if file.write_all(&bytes).is_err() || file.write_all(b"\n").is_err() || file.sync_all().is_err()
    {
        drop(file);
        let _ = fs::remove_file(path);
        return Err("cannot write checkpoint file");
    }
    Ok(())
}

fn map_recovery_error(err: RecoveryError) -> &'static str {
    match err {
        RecoveryError::Forbidden => "permission denied",
        RecoveryError::InvalidInput => "invalid path or arguments",
        RecoveryError::InvalidBackup => "invalid or corrupted backup database",
        RecoveryError::CheckpointMismatch => "backup does not match expected checkpoint",
        RecoveryError::TargetExists => "destination already exists or has WAL sidecars",
        RecoveryError::Storage => "database operation failed",
    }
}

pub fn run(command: &str, args: &[OsString]) -> ExitCode {
    match command {
        "prune-retention" => run_prune(args),
        "checkpoint" => run_checkpoint(args),
        "backup" => run_backup(args),
        "restore-check" => run_restore_check(args),
        "record-observation" => run_record_observation(args),
        _ => ExitCode::from(2),
    }
}

fn parse_u64_arg(pairs: &[(&str, &OsString)], flag: &str) -> Result<Option<u64>, ()> {
    match get(pairs, flag) {
        Some(value) => value
            .to_str()
            .and_then(|s| s.parse::<u64>().ok())
            .map(Some)
            .ok_or(()),
        None => Ok(None),
    }
}

fn run_prune(args: &[OsString]) -> ExitCode {
    let mut dry_run = false;
    let mut filtered = Vec::with_capacity(args.len());
    for arg in args {
        if arg == "--dry-run" {
            if dry_run {
                eprintln!("Usage: {PRUNE_RETENTION}");
                return ExitCode::from(2);
            }
            dry_run = true;
        } else {
            filtered.push(arg.clone());
        }
    }
    let Ok(pairs) = parse_pair_args(
        &filtered,
        &[
            "--database",
            "--trace-max-age-secs",
            "--address-max-age-secs",
            "--invitation-max-age-secs",
            "--limit",
        ],
    ) else {
        eprintln!("Usage: {PRUNE_RETENTION}");
        return ExitCode::from(2);
    };
    let Some(path) = get(&pairs, "--database").filter(|p| !p.is_empty()) else {
        eprintln!("Usage: {PRUNE_RETENTION}");
        return ExitCode::from(2);
    };
    let Ok(trace_max_age_secs) = parse_u64_arg(&pairs, "--trace-max-age-secs") else {
        eprintln!("Usage: {PRUNE_RETENTION}");
        return ExitCode::from(2);
    };
    let Ok(session_address_max_age_secs) = parse_u64_arg(&pairs, "--address-max-age-secs") else {
        eprintln!("Usage: {PRUNE_RETENTION}");
        return ExitCode::from(2);
    };
    let Ok(expired_invitation_max_age_secs) = parse_u64_arg(&pairs, "--invitation-max-age-secs")
    else {
        eprintln!("Usage: {PRUNE_RETENTION}");
        return ExitCode::from(2);
    };
    let batch_limit = match get(&pairs, "--limit") {
        Some(value) => {
            let Some(limit) = value.to_str().and_then(|s| s.parse::<u32>().ok()) else {
                eprintln!("Usage: {PRUNE_RETENTION}");
                return ExitCode::from(2);
            };
            limit
        }
        None => RetentionPolicy::default().batch_limit,
    };
    let policy = RetentionPolicy {
        trace_max_age_secs,
        session_address_max_age_secs,
        expired_invitation_max_age_secs,
        batch_limit,
    };

    let result = (|| -> Result<(), &'static str> {
        let admin = operator_token()?;
        let mut store =
            Store::open_existing(Path::new(path)).map_err(|_| "current database unavailable")?;
        let report =
            store
                .prune_retention_as(&admin, policy, dry_run)
                .map_err(|err| match err {
                    ConsoleError::Forbidden => "permission denied",
                    ConsoleError::Invalid => "invalid retention policy parameters",
                    ConsoleError::Conflict | ConsoleError::Storage => "cannot prune retention",
                })?;
        println!(
            "{}",
            json!({
                "dry_run": report.dry_run,
                "traces_pruned": report.traces_pruned,
                "session_addresses_pruned": report.session_addresses_pruned,
                "invitations_pruned": report.invitations_pruned,
                "audit_id": report.audit_id,
            })
        );
        Ok(())
    })();
    finish_result("retention pruning", result)
}

fn run_checkpoint(args: &[OsString]) -> ExitCode {
    let Ok(pairs) = parse_pair_args(args, &["--database", "--output"]) else {
        eprintln!("Usage: {CHECKPOINT}");
        return ExitCode::from(2);
    };
    let (Some(db_path), Some(out_path)) = (
        get(&pairs, "--database").filter(|p| !p.is_empty()),
        get(&pairs, "--output").filter(|p| !p.is_empty()),
    ) else {
        eprintln!("Usage: {CHECKPOINT}");
        return ExitCode::from(2);
    };
    let result = (|| -> Result<(), &'static str> {
        let out = Path::new(out_path);
        if fs::symlink_metadata(out).is_ok() {
            return Err("checkpoint target already exists");
        }
        let admin = operator_token()?;
        let store =
            Store::open_readonly(Path::new(db_path)).map_err(|_| "current database unavailable")?;
        let cp = store.checkpoint_as(&admin).map_err(map_recovery_error)?;
        let doc = CheckpointDocument::from_checkpoint(&cp, None);
        write_private_json(out, &doc)?;
        println!(
            "{}",
            json!({
                "schema_version": cp.schema_version,
                "revocation_count": cp.revocation_count,
                "pending_outbox_count": cp.pending_outbox_count,
                "tls_approval_version": cp.tls_approval_version,
                "audit_max_id": cp.audit_max_id,
                "trace_max_id": cp.trace_max_id,
            })
        );
        Ok(())
    })();
    finish_result("checkpoint export", result)
}

fn default_checkpoint_path(output: &Path) -> PathBuf {
    let name = output
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| format!("{n}.checkpoint.json"))
        .unwrap_or_else(|| "checkpoint.json".to_owned());
    output.with_file_name(name)
}

fn run_backup(args: &[OsString]) -> ExitCode {
    let Ok(pairs) = parse_pair_args(args, &["--database", "--output", "--checkpoint"]) else {
        eprintln!("Usage: {BACKUP}");
        return ExitCode::from(2);
    };
    let (Some(db_path), Some(out_path)) = (
        get(&pairs, "--database").filter(|p| !p.is_empty()),
        get(&pairs, "--output").filter(|p| !p.is_empty()),
    ) else {
        eprintln!("Usage: {BACKUP}");
        return ExitCode::from(2);
    };
    let output = Path::new(out_path);
    let checkpoint_path = match get(&pairs, "--checkpoint") {
        Some(path) if path.is_empty() => {
            eprintln!("Usage: {BACKUP}");
            return ExitCode::from(2);
        }
        Some(path) => PathBuf::from(path),
        None => default_checkpoint_path(output),
    };

    let result = (|| -> Result<(), &'static str> {
        if fs::symlink_metadata(&checkpoint_path).is_ok() {
            return Err("checkpoint target already exists");
        }
        let admin = operator_token()?;
        let store =
            Store::open_readonly(Path::new(db_path)).map_err(|_| "current database unavailable")?;
        let cp = store
            .online_backup_as(&admin, output)
            .map_err(map_recovery_error)?;
        let digest = match sha256_file(output) {
            Ok(bytes) => encode_hex(&bytes),
            Err(err) => {
                let _ = fs::remove_file(output);
                return Err(err);
            }
        };
        let doc = CheckpointDocument::from_checkpoint(&cp, Some(digest.clone()));
        if let Err(err) = write_private_json(&checkpoint_path, &doc) {
            let _ = fs::remove_file(output);
            return Err(err);
        }
        println!(
            "{}",
            json!({
                "schema_version": cp.schema_version,
                "backup_sha256": digest,
                "revocation_count": cp.revocation_count,
                "pending_outbox_count": cp.pending_outbox_count,
                "audit_max_id": cp.audit_max_id,
                "trace_max_id": cp.trace_max_id,
            })
        );
        Ok(())
    })();
    finish_result("backup", result)
}

fn run_restore_check(args: &[OsString]) -> ExitCode {
    let Ok(pairs) = parse_pair_args(args, &["--backup", "--checkpoint", "--restore-to"]) else {
        eprintln!("Usage: {RESTORE_CHECK}");
        return ExitCode::from(2);
    };
    let (Some(backup_path), Some(checkpoint_path)) = (
        get(&pairs, "--backup").filter(|p| !p.is_empty()),
        get(&pairs, "--checkpoint").filter(|p| !p.is_empty()),
    ) else {
        eprintln!("Usage: {RESTORE_CHECK}");
        return ExitCode::from(2);
    };
    let restore_to = match get(&pairs, "--restore-to") {
        Some(path) if path.is_empty() => {
            eprintln!("Usage: {RESTORE_CHECK}");
            return ExitCode::from(2);
        }
        Some(path) => Some(Path::new(path)),
        None => None,
    };

    let result = (|| -> Result<(), &'static str> {
        let admin = operator_token()?;
        let raw = fs::read_to_string(Path::new(checkpoint_path))
            .map_err(|_| "cannot read checkpoint file")?;
        let doc: CheckpointDocument =
            serde_json::from_str(&raw).map_err(|_| "invalid checkpoint JSON")?;
        let (expected, expected_file_sha256) = doc.into_checkpoint()?;
        let backup = Path::new(backup_path);
        if let Some(expected_digest) = expected_file_sha256 {
            let actual_digest = sha256_file(backup)?;
            if actual_digest != expected_digest {
                return Err("backup file digest does not match checkpoint");
            }
        }
        Store::verify_and_restore_backup(backup, &expected, &admin, restore_to)
            .map_err(map_recovery_error)?;
        println!(
            "{}",
            json!({
                "verified": true,
                "schema_version": expected.schema_version,
                "revocation_count": expected.revocation_count,
                "restored": restore_to.is_some(),
            })
        );
        Ok(())
    })();
    finish_result("restore verification", result)
}

fn run_record_observation(args: &[OsString]) -> ExitCode {
    let usage = || {
        eprintln!("Usage: {RECORD_OBSERVATION}");
        ExitCode::from(2)
    };
    let Ok(pairs) = parse_pair_args(
        args,
        &[
            "--database",
            "--device",
            "--cert",
            "--kind",
            "--outcome",
            "--source",
            "--transport",
            "--nas",
            "--grant",
            "--detail",
            "--observed-at",
        ],
    ) else {
        return usage();
    };
    let (
        Some(db_path),
        Some(device_id),
        Some(cert_id),
        Some(kind_raw),
        Some(outcome_raw),
        Some(source),
    ) = (
        get(&pairs, "--database").filter(|p| !p.is_empty()),
        get(&pairs, "--device").and_then(|v| v.to_str()),
        get(&pairs, "--cert").and_then(|v| v.to_str()),
        get(&pairs, "--kind").and_then(|v| v.to_str()),
        get(&pairs, "--outcome").and_then(|v| v.to_str()),
        get(&pairs, "--source").and_then(|v| v.to_str()),
    )
    else {
        return usage();
    };
    let (Some(kind), Some(outcome)) = (
        ObservationKind::parse(kind_raw),
        ObservationOutcome::parse(outcome_raw),
    ) else {
        return usage();
    };
    let transport = match get(&pairs, "--transport") {
        Some(v) => match v.to_str() {
            Some(t @ ("udp" | "radsec")) => Some(t),
            _ => return usage(),
        },
        None => None,
    };
    let nas_id = match get(&pairs, "--nas") {
        Some(v) => match v.to_str() {
            Some(s) => Some(s),
            None => return usage(),
        },
        None => None,
    };
    let grant_id = match get(&pairs, "--grant") {
        Some(v) => match v.to_str() {
            Some(s) => Some(s),
            None => return usage(),
        },
        None => None,
    };
    let detail = match get(&pairs, "--detail") {
        Some(v) => match v.to_str() {
            Some(s) => Some(s),
            None => return usage(),
        },
        None => None,
    };
    let observed_at = match get(&pairs, "--observed-at") {
        Some(v) => match v.to_str().and_then(|s| s.parse::<i64>().ok()) {
            Some(ts) => Some(ts),
            None => return usage(),
        },
        None => None,
    };

    let input = ObservationInput {
        cert_id,
        device_id,
        nas_id,
        grant_id,
        kind,
        outcome,
        transport,
        source,
        detail,
        observed_at,
    };
    let result = (|| -> Result<(), &'static str> {
        let token = operator_token()?;
        let mut store =
            Store::open_existing(Path::new(db_path)).map_err(|_| "current database unavailable")?;
        let record = store
            .record_enforcement_observation_as(OperatorAuth::Token(&token), &input)
            .map_err(|err| match err {
                ConsoleError::Forbidden => "permission denied",
                ConsoleError::Invalid => "invalid observation parameters",
                ConsoleError::Conflict => "target not revoked, mismatched or stale timestamp",
                ConsoleError::Storage => "cannot record observation",
            })?;
        println!(
            "{}",
            json!({
                "id": record.id,
                "device_id": record.device_id,
                "cert_id": record.cert_id,
                "kind": record.kind.as_str(),
                "outcome": record.outcome.as_str(),
                "transport": record.transport,
                "source": record.source,
                "observed_at": record.observed_at,
                "recorded_at": record.recorded_at,
            })
        );
        Ok(())
    })();
    finish_result("record observation", result)
}
