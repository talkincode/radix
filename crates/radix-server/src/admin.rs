//! Local administration and diagnostics. No listeners are started.
#[path = "admin_tls.rs"]
pub(crate) mod tls;
use crate::config::hex32;
use radix_store::{
    AuditError, AuditFilter, EnrollmentError, MAX_AUDIT_SEARCH_OFFSET, RevocationReason,
    RevokeError, Store,
};
use serde_json::json;
use std::{
    ffi::OsString,
    io::{self, IsTerminal, Read, Write},
    path::Path,
    process::ExitCode,
};
use zeroize::Zeroizing;

pub const MCP: &str = "mcp-stdio --database PATH --token-file PATH";
pub const AUDIT: &str =
    "audit-search --database PATH --address IP_OR_PREFIX --limit N [--nas ID] [--offset N]";
pub const INVITE: &str = "invite-device --database PATH --device ID --csr-sha256 HEX --ttl-secs SECONDS [--allow-expired]";
pub const REVOKE: &str =
    "revoke-device --database PATH --device ID --reason lost|compromised|retired";

fn read_token(input: impl Read) -> Option<Zeroizing<[u8; 32]>> {
    // Accept one hex token, with optional LF or CRLF. Bound memory even
    // when the redirected input contains more than one line.
    let mut raw = Zeroizing::new(Vec::with_capacity(67));
    input.take(67).read_to_end(&mut raw).ok()?;
    let bytes = raw
        .strip_suffix(b"\r\n")
        .or_else(|| raw.strip_suffix(b"\n"))
        .unwrap_or(&raw);
    hex32(bytes).map(Zeroizing::new)
}

enum Operation {
    Revoke(RevocationReason),
    Invite {
        csr_hash: [u8; 32],
        ttl: u32,
        allow_expired: bool,
    },
}

pub(crate) fn operator_token() -> Result<Zeroizing<[u8; 32]>, &'static str> {
    let stdin = io::stdin();
    if stdin.is_terminal() {
        return Err("provide the operator token through redirected standard input");
    }
    read_token(stdin.lock()).ok_or("invalid operator token format")
}

pub(crate) fn write_hex_token(out: &mut impl Write, token: &[u8; 32]) -> Result<(), &'static str> {
    let mut line = Zeroizing::new(Vec::with_capacity(65));
    for byte in token.iter() {
        write!(&mut *line, "{byte:02x}").expect("writing to memory");
    }
    line.push(b'\n');
    out.write_all(&line)
        .and_then(|_| out.flush())
        .map_err(|_| "committed but token output failed")
}

#[cfg(unix)]
fn viewer_token(path: &Path) -> Option<Zeroizing<[u8; 32]>> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    // Validate the actual descriptor and avoid waiting on a named pipe.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || !matches!(meta.permissions().mode() & 0o7777, 0o400 | 0o600) {
        return None;
    }
    read_token(file)
}

#[cfg(not(unix))]
fn viewer_token(_: &Path) -> Option<Zeroizing<[u8; 32]>> {
    None
}

pub fn mcp(args: &[OsString]) -> ExitCode {
    let usage = || {
        eprintln!("Usage: {MCP}");
        ExitCode::from(2)
    };
    let [database, path, token_file, credential] = args else {
        return usage();
    };
    if database != "--database"
        || path.is_empty()
        || token_file != "--token-file"
        || credential.is_empty()
    {
        return usage();
    }
    let Some(token) = viewer_token(Path::new(credential)) else {
        eprintln!("MCP requires a private viewer token file on Unix");
        return ExitCode::FAILURE;
    };
    // Do not hold a SQLite snapshot or writer lock between calls.
    let search = |call| {
        let store = Store::open_readonly(Path::new(path)).ok()?;
        match call {
            crate::operations::ToolCall::AuditSearch(filter, limit, nas_id, offset) => {
                let events = store
                    .viewer_audit_search_for_nas_page(
                        &token,
                        filter,
                        nas_id.as_deref(),
                        limit,
                        offset,
                    )
                    .ok()?;
                Some(crate::management::project(events, false))
            }
            crate::operations::ToolCall::NasPolicyInspect(device, nas, limit, history_offset) => {
                nas_policy_inspection(
                    &store,
                    &token,
                    &device,
                    nas.as_deref(),
                    limit,
                    history_offset,
                )
            }
        }
    };
    match crate::operations::serve(io::stdin().lock(), io::stdout().lock(), search) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => {
            eprintln!("MCP stream failed");
            ExitCode::FAILURE
        }
    }
}

/// Read-only per-NAS override inspection for MCP. Unknown devices and devices
/// without overrides return empty lists rather than revealing device state.
fn nas_policy_inspection(
    store: &Store,
    token: &[u8; 32],
    device: &str,
    nas: Option<&str>,
    limit: u16,
    history_offset: u32,
) -> Option<serde_json::Value> {
    // Match audit_search: MCP accepts only enabled viewer credentials.
    if !store.mcp_viewer_authorized(token).unwrap_or(false) {
        return None;
    }
    let auth = radix_store::OperatorAuth::Token(token);
    let list = store
        .search_nas_policies_for_device_as(auth, device, nas, limit)
        .ok()?;
    let history = store
        .nas_policy_history_page_for_device_as(auth, device, nas, limit, history_offset)
        .ok()?;
    // Do not echo the device ID: MCP output stays redacted like audit_search.
    Some(json!({
        "nas_filter": nas,
        "nas": list
            .entries
            .iter()
            .map(|entry| json!({
                "nas_id": entry.nas_id,
                "nas_enabled": entry.nas_enabled,
                "override": entry.override_policy.map(|p| json!({
                    "vlan": p.vlan,
                    "policy_version": p.version,
                })),
            }))
            .collect::<Vec<_>>(),
        "truncated": list.truncated,
        "history_offset": history.offset,
        "history_truncated": history.truncated,
        "history": history
            .entries
            .iter()
            .map(|entry| json!({
                "nas_id": entry.nas_id,
                "policy_version": entry.version,
                "vlan": entry.vlan,
                "state": entry.state.as_str(),
            }))
            .collect::<Vec<_>>(),
    }))
}

pub fn audit(args: &[OsString]) -> ExitCode {
    let usage = || {
        eprintln!("Usage: {AUDIT}");
        ExitCode::from(2)
    };
    let Ok(pairs) = crate::local_admin::parse_pair_args(
        args,
        &["--database", "--address", "--limit", "--nas", "--offset"],
    ) else {
        return usage();
    };
    let (Some(path), Some(input), Some(n)) = (
        crate::local_admin::get(&pairs, "--database").filter(|p| !p.is_empty()),
        crate::local_admin::get(&pairs, "--address"),
        crate::local_admin::get(&pairs, "--limit"),
    ) else {
        return usage();
    };
    let nas_id = match crate::local_admin::get(&pairs, "--nas") {
        Some(value) => match value.to_str() {
            Some(nas) => Some(nas),
            None => return usage(),
        },
        None => None,
    };
    let offset = match crate::local_admin::get(&pairs, "--offset") {
        Some(value) => match value
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
            .filter(|o| *o <= MAX_AUDIT_SEARCH_OFFSET)
        {
            Some(offset) => offset,
            None => return usage(),
        },
        None => 0,
    };
    let Some(filter) = input.to_str().and_then(|s| s.parse::<AuditFilter>().ok()) else {
        return usage();
    };
    let Some(limit @ 1..=100) = n.to_str().and_then(|s| s.parse::<u16>().ok()) else {
        return usage();
    };
    let result = operator_token().and_then(|token| {
        crate::management::search_with_nas_page(
            Path::new(path),
            &token,
            filter,
            nas_id,
            limit,
            offset,
        )
        .map_err(|err| match err {
            AuditError::Forbidden => "permission denied",
            AuditError::Invalid => "invalid search",
            AuditError::Storage => "current database unavailable",
        })
    });
    match result {
        Ok(value) => {
            if writeln!(io::stdout().lock(), "{value}").is_ok() {
                return ExitCode::SUCCESS;
            }
            eprintln!("audit search output failed");
        }
        Err(reason) => eprintln!("audit search failed: {reason}"),
    }
    ExitCode::FAILURE
}

fn execute(database: &Path, device: &str, operation: Operation) -> Result<(), &'static str> {
    let token = operator_token()?;
    if matches!(operation, Operation::Invite { .. }) && io::stdout().is_terminal() {
        return Err("redirect the invitation to a private file");
    }
    let mut store = Store::open_existing(database).map_err(|_| "current database unavailable")?;
    let reason = match operation {
        Operation::Invite {
            csr_hash,
            ttl,
            allow_expired,
        } => {
            let mut out = io::stdout().lock();
            let mut invite = Zeroizing::new([0u8; 32]);
            getrandom::fill(&mut *invite).map_err(|_| "entropy unavailable")?;
            let result = if allow_expired {
                store.invite_recovery_as(
                    radix_store::OperatorAuth::Token(&token),
                    device,
                    &csr_hash,
                    &invite,
                    ttl,
                )
            } else {
                store.invite(&token, device, &csr_hash, &invite, ttl)
            };
            result.map_err(|error| match error {
                EnrollmentError::Forbidden => "permission denied",
                EnrollmentError::Storage => "cannot commit invitation",
            })?;
            return write_hex_token(&mut out, &invite);
        }
        Operation::Revoke(reason) => reason,
    };
    let result = store
        .revoke_device(&token, device, reason)
        .map_err(|e| match e {
            RevokeError::Forbidden => "permission denied",
            RevokeError::NotFound => "device not found",
            RevokeError::Storage => "cannot commit revocation",
        })?;
    println!(
        "{}",
        json!({
            "changed": result.changed,
            "revoked_certificates": result.revoked_certificates,
            "enforcement": "unknown"
        })
    );
    Ok(())
}

pub fn run(invite: bool, args: &[OsString]) -> ExitCode {
    let usage = || {
        eprintln!("Usage: {}", if invite { INVITE } else { REVOKE });
        ExitCode::from(2)
    };
    let [database, path, device, id, rest @ ..] = args else {
        return usage();
    };
    if database != "--database" || device != "--device" || path.is_empty() {
        return usage();
    }
    let Some(id) = id
        .to_str()
        .filter(|id| !id.is_empty() && !id.chars().any(char::is_control))
    else {
        return usage();
    };
    let action = match rest {
        [reason, value] if !invite && reason == "--reason" => {
            Operation::Revoke(match value.to_str() {
                Some("lost") => RevocationReason::Lost,
                Some("compromised") => RevocationReason::Compromised,
                Some("retired") => RevocationReason::Retired,
                _ => return usage(),
            })
        }
        [digest, value, seconds, ttl, extra @ ..]
            if invite && digest == "--csr-sha256" && seconds == "--ttl-secs" =>
        {
            let allow_expired = match extra {
                [] => false,
                [flag] if flag == "--allow-expired" => true,
                _ => return usage(),
            };
            let Some(csr_hash) = hex32(value.as_encoded_bytes()) else {
                return usage();
            };
            let Some(ttl @ 1..=3600) = ttl.to_str().and_then(|s| s.parse::<u32>().ok()) else {
                return usage();
            };
            Operation::Invite {
                csr_hash,
                ttl,
                allow_expired,
            }
        }
        _ => return usage(),
    };
    match execute(Path::new(path), id, action) {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            let name = if invite { "invitation" } else { "revocation" };
            eprintln!("{name} failed: {reason}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_framing_is_exact() {
        for ending in ["", "\n", "\r\n"] {
            let input = format!("{}{ending}", "Af".repeat(32));
            assert_eq!(*read_token(input.as_bytes()).unwrap(), [0xaf; 32]);
        }
        for input in [
            "ab".repeat(31),
            "zz".repeat(32),
            "00".repeat(33),
            format!("{}\n\n", "00".repeat(32)),
            format!("{}\nX", "00".repeat(32)),
        ] {
            assert!(read_token(input.as_bytes()).is_none());
        }
    }
}
