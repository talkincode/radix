//! Standalone keyless fleet snapshot export and import for branch stores.
use crate::{
    admin::operator_token,
    config::hex32,
    local_admin::{finish_result, get, parse_pair_args},
};
use radix_store::{
    ConsoleError, FleetCertificateRecord, FleetDeviceRecord, FleetRevocationRecord,
    FleetSyncSnapshot, FleetUserRecord, Store, UserKind,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    ffi::OsString,
    fmt::Write as _,
    fs,
    io::{self, Read, Write},
    path::Path,
    process::ExitCode,
};

pub const EXPORT: &str = "fleet-sync-export --database PATH --out FILE";
pub const IMPORT: &str = "fleet-sync-import --database PATH --snapshot FILE [--default-vlan N]";
const FORMAT: &str = "radix-fleet-sync-v1";
const SNAPSHOT_LIMIT: u64 = 64 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct UserDoc {
    id: String,
    username: String,
    active: bool,
    kind: String,
    department: Option<String>,
    expires_at: Option<i64>,
    profile_version: i64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceDoc {
    id: String,
    user_id: String,
    active: bool,
    vlan_id: Option<u16>,
    policy_version: Option<i64>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CertificateDoc {
    id: String,
    issuer_id: String,
    serial: String,
    user_id: String,
    device_id: String,
    not_before: i64,
    not_after: i64,
    fingerprint: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RevocationDoc {
    cert_id: String,
    actor: String,
    reason: String,
    revoked_at: i64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotDoc {
    format: String,
    users: Vec<UserDoc>,
    devices: Vec<DeviceDoc>,
    certificates: Vec<CertificateDoc>,
    revocations: Vec<RevocationDoc>,
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if text.is_empty()
        || !text.len().is_multiple_of(2)
        || !text.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}

impl SnapshotDoc {
    fn from_snapshot(snapshot: &FleetSyncSnapshot) -> Self {
        Self {
            format: FORMAT.to_owned(),
            users: snapshot
                .users
                .iter()
                .map(|user| UserDoc {
                    id: user.id.clone(),
                    username: user.username.clone(),
                    active: user.active,
                    kind: user.kind.as_str().to_owned(),
                    department: user.department.clone(),
                    expires_at: user.expires_at,
                    profile_version: user.profile_version,
                })
                .collect(),
            devices: snapshot
                .devices
                .iter()
                .map(|device| DeviceDoc {
                    id: device.id.clone(),
                    user_id: device.user_id.clone(),
                    active: device.active,
                    vlan_id: device.vlan_id,
                    policy_version: device.policy_version,
                })
                .collect(),
            certificates: snapshot
                .certificates
                .iter()
                .map(|cert| CertificateDoc {
                    id: cert.id.clone(),
                    issuer_id: cert.issuer_id.clone(),
                    serial: encode_hex(&cert.serial),
                    user_id: cert.user_id.clone(),
                    device_id: cert.device_id.clone(),
                    not_before: cert.not_before,
                    not_after: cert.not_after,
                    fingerprint: encode_hex(&cert.fingerprint),
                })
                .collect(),
            revocations: snapshot
                .revocations
                .iter()
                .map(|rev| RevocationDoc {
                    cert_id: rev.cert_id.clone(),
                    actor: rev.actor.clone(),
                    reason: rev.reason.clone(),
                    revoked_at: rev.revoked_at,
                })
                .collect(),
        }
    }

    fn into_snapshot(self) -> Result<FleetSyncSnapshot, &'static str> {
        const INVALID: &str = "invalid fleet snapshot";
        if self.format != FORMAT {
            return Err("unsupported fleet snapshot format");
        }
        let users = self
            .users
            .into_iter()
            .map(|user| {
                Ok(FleetUserRecord {
                    id: user.id,
                    username: user.username,
                    active: user.active,
                    kind: UserKind::parse(&user.kind).ok_or(INVALID)?,
                    department: user.department,
                    expires_at: user.expires_at,
                    profile_version: user.profile_version,
                })
            })
            .collect::<Result<Vec<_>, &'static str>>()?;
        let devices = self
            .devices
            .into_iter()
            .map(|device| FleetDeviceRecord {
                id: device.id,
                user_id: device.user_id,
                active: device.active,
                vlan_id: device.vlan_id,
                policy_version: device.policy_version,
            })
            .collect();
        let certificates = self
            .certificates
            .into_iter()
            .map(|cert| {
                Ok(FleetCertificateRecord {
                    id: cert.id,
                    issuer_id: cert.issuer_id,
                    serial: decode_hex(&cert.serial).ok_or(INVALID)?,
                    user_id: cert.user_id,
                    device_id: cert.device_id,
                    not_before: cert.not_before,
                    not_after: cert.not_after,
                    fingerprint: hex32(cert.fingerprint.as_bytes()).ok_or(INVALID)?,
                })
            })
            .collect::<Result<Vec<_>, &'static str>>()?;
        let revocations = self
            .revocations
            .into_iter()
            .map(|rev| FleetRevocationRecord {
                cert_id: rev.cert_id,
                actor: rev.actor,
                reason: rev.reason,
                revoked_at: rev.revoked_at,
            })
            .collect();
        Ok(FleetSyncSnapshot {
            users,
            devices,
            certificates,
            revocations,
        })
    }
}

fn map_error(err: ConsoleError) -> &'static str {
    match err {
        ConsoleError::Forbidden => "permission denied",
        ConsoleError::Invalid => "invalid fleet snapshot or arguments",
        ConsoleError::Conflict => "fleet snapshot conflicts with local records",
        ConsoleError::Storage => "database operation failed",
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), &'static str> {
    if fs::symlink_metadata(path).is_ok() {
        return Err("snapshot target already exists");
    }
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
            return Err("snapshot target already exists");
        }
        Err(_) => return Err("cannot create snapshot file"),
    };
    if file.write_all(bytes).is_err() || file.write_all(b"\n").is_err() || file.sync_all().is_err()
    {
        drop(file);
        let _ = fs::remove_file(path);
        return Err("cannot write snapshot file");
    }
    Ok(())
}

fn read_snapshot(path: &Path) -> Result<FleetSyncSnapshot, &'static str> {
    let file = fs::File::open(path).map_err(|_| "cannot read snapshot file")?;
    let meta = file.metadata().map_err(|_| "cannot read snapshot file")?;
    if !meta.is_file() || meta.len() > SNAPSHOT_LIMIT {
        return Err("invalid fleet snapshot");
    }
    let mut bytes = Vec::new();
    file.take(SNAPSHOT_LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read snapshot file")?;
    if bytes.len() as u64 > SNAPSHOT_LIMIT {
        return Err("invalid fleet snapshot");
    }
    let doc: SnapshotDoc = serde_json::from_slice(&bytes).map_err(|_| "invalid fleet snapshot")?;
    doc.into_snapshot()
}

fn run_export(args: &[OsString]) -> ExitCode {
    let Ok(pairs) = parse_pair_args(args, &["--database", "--out"]) else {
        eprintln!("Usage: {EXPORT}");
        return ExitCode::from(2);
    };
    let (Some(database), Some(out)) = (
        get(&pairs, "--database").filter(|p| !p.is_empty()),
        get(&pairs, "--out").filter(|p| !p.is_empty()),
    ) else {
        eprintln!("Usage: {EXPORT}");
        return ExitCode::from(2);
    };
    let result = (|| -> Result<(), &'static str> {
        let token = operator_token()?;
        let store = Store::open_readonly(Path::new(database))
            .map_err(|_| "current database unavailable")?;
        let snapshot = store.export_fleet_snapshot_as(&*token).map_err(map_error)?;
        let doc = SnapshotDoc::from_snapshot(&snapshot);
        let bytes = serde_json::to_vec_pretty(&doc).map_err(|_| "cannot serialize snapshot")?;
        write_private(Path::new(out), &bytes)?;
        println!(
            "{}",
            json!({
                "exported": true,
                "users": doc.users.len(),
                "devices": doc.devices.len(),
                "certificates": doc.certificates.len(),
                "revocations": doc.revocations.len(),
            })
        );
        Ok(())
    })();
    finish_result("fleet sync export", result)
}

fn run_import(args: &[OsString]) -> ExitCode {
    let Ok(pairs) = parse_pair_args(args, &["--database", "--snapshot", "--default-vlan"]) else {
        eprintln!("Usage: {IMPORT}");
        return ExitCode::from(2);
    };
    let (Some(database), Some(snapshot)) = (
        get(&pairs, "--database").filter(|p| !p.is_empty()),
        get(&pairs, "--snapshot").filter(|p| !p.is_empty()),
    ) else {
        eprintln!("Usage: {IMPORT}");
        return ExitCode::from(2);
    };
    let default_vlan = match get(&pairs, "--default-vlan") {
        Some(value) => match value.to_str().and_then(|s| s.parse::<u16>().ok()) {
            Some(vlan @ 1..=4094) => Some(vlan),
            _ => {
                eprintln!("Usage: {IMPORT}");
                return ExitCode::from(2);
            }
        },
        None => None,
    };
    let result = (|| -> Result<(), &'static str> {
        let token = operator_token()?;
        let snapshot = read_snapshot(Path::new(snapshot))?;
        let mut store = Store::open_existing(Path::new(database))
            .map_err(|_| "current database unavailable")?;
        let outcome = store
            .import_fleet_snapshot_as(&*token, &snapshot, default_vlan)
            .map_err(map_error)?;
        println!(
            "{}",
            json!({
                "imported": true,
                "users_upserted": outcome.users_upserted,
                "devices_upserted": outcome.devices_upserted,
                "certs_inserted": outcome.certs_inserted,
                "revocations_applied": outcome.revocations_applied,
                "already_revoked": outcome.already_revoked,
                "revoked_protected": outcome.revoked_protected,
            })
        );
        Ok(())
    })();
    finish_result("fleet sync import", result)
}

pub fn run(command: &str, args: &[OsString]) -> ExitCode {
    match command {
        "fleet-sync-export" => run_export(args),
        "fleet-sync-import" => run_import(args),
        _ => ExitCode::from(2),
    }
}
