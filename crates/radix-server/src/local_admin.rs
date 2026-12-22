//! Host-only CLI commands for local operators, owners and devices.
use crate::admin::{operator_token, write_hex_token};
use radix_store::{ConsoleError, ConsoleRole, OperatorAuth, Store};
use serde_json::json;
use std::{
    ffi::OsString,
    io::{self, IsTerminal},
    path::Path,
    process::ExitCode,
};
use zeroize::Zeroizing;

pub const BOOTSTRAP_LOCAL: &str = "local-operator-bootstrap --database PATH --id ID";
pub const CREATE_LOCAL: &str = "local-operator-create --database PATH --id ID --role admin|viewer";
pub const ROTATE_LOCAL: &str = "local-operator-rotate --database PATH --id ID";
pub const STATUS_LOCAL: &str =
    "local-operator-status --database PATH --id ID --status enabled|disabled";
pub const PROVISION_USER: &str = "provision-user --database PATH --id ID --username NAME [--kind employee|guest|contractor|service] [--department TEXT] [--contact TEXT] [--expires-at UNIX_SECS]";
pub const USER_STATUS: &str = "user-status --database PATH --id ID --status active|disabled";
pub const PROVISION_DEVICE: &str = "provision-device --database PATH --id ID --user USER_ID --vlan VLAN [--name NAME] [--type TYPE]";

fn require_non_control(value: &OsString) -> Option<&str> {
    value
        .to_str()
        .filter(|text| !text.is_empty() && !text.chars().any(char::is_control))
}

fn map_error(error: ConsoleError) -> &'static str {
    match error {
        ConsoleError::Forbidden => "permission denied",
        ConsoleError::Invalid => "invalid identifier or parameter",
        ConsoleError::Conflict => "target conflict or unavailable",
        ConsoleError::Storage => "cannot commit change",
    }
}

fn random_token() -> Result<Zeroizing<[u8; 32]>, &'static str> {
    let mut token = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *token).map_err(|_| "entropy unavailable")?;
    Ok(token)
}

pub(crate) fn parse_pair_args<'a>(
    args: &'a [OsString],
    allowed: &[&str],
) -> std::result::Result<Vec<(&'a str, &'a OsString)>, ()> {
    let (pairs, trailing) = args.as_chunks::<2>();
    if !trailing.is_empty() {
        return Err(());
    }
    let mut out = Vec::with_capacity(pairs.len());
    for [flag, value] in pairs {
        let Some(key) = flag.to_str().filter(|flag| allowed.contains(flag)) else {
            return Err(());
        };
        if out.iter().any(|(seen, _)| *seen == key) {
            return Err(());
        }
        out.push((key, value));
    }
    Ok(out)
}

pub(crate) fn get<'a>(pairs: &[(&str, &'a OsString)], key: &str) -> Option<&'a OsString> {
    pairs.iter().find(|(k, _)| *k == key).map(|(_, v)| *v)
}

pub fn run(command: &str, args: &[OsString]) -> ExitCode {
    match command {
        "local-operator-bootstrap" => run_bootstrap(args),
        "local-operator-create" => run_create_local(args),
        "local-operator-rotate" => run_rotate_local(args),
        "local-operator-status" => run_status_local(args),
        "provision-user" => run_provision_user(args),
        "user-status" => run_user_status(args),
        "provision-device" => run_provision_device(args),
        _ => ExitCode::from(2),
    }
}

fn run_bootstrap(args: &[OsString]) -> ExitCode {
    let Ok(pairs) = parse_pair_args(args, &["--database", "--id"]) else {
        eprintln!("Usage: {BOOTSTRAP_LOCAL}");
        return ExitCode::from(2);
    };
    let (Some(path), Some(id)) = (
        get(&pairs, "--database").filter(|p| !p.is_empty()),
        get(&pairs, "--id").and_then(require_non_control),
    ) else {
        eprintln!("Usage: {BOOTSTRAP_LOCAL}");
        return ExitCode::from(2);
    };
    let result = (|| -> Result<(), &'static str> {
        if io::stdout().is_terminal() {
            return Err("redirect the token to a private file");
        }
        let mut out = io::stdout().lock();
        let token = random_token()?;
        let mut store =
            Store::open_existing(Path::new(path)).map_err(|_| "current database unavailable")?;
        store
            .bootstrap_local_operator(id, &token)
            .map_err(map_error)?;
        write_hex_token(&mut out, &token)
    })();
    finish_result("local operator bootstrap", result)
}

fn run_create_local(args: &[OsString]) -> ExitCode {
    let Ok(pairs) = parse_pair_args(args, &["--database", "--id", "--role"]) else {
        eprintln!("Usage: {CREATE_LOCAL}");
        return ExitCode::from(2);
    };
    let (Some(path), Some(id), Some(role)) = (
        get(&pairs, "--database").filter(|p| !p.is_empty()),
        get(&pairs, "--id").and_then(require_non_control),
        get(&pairs, "--role").and_then(|v| match v.to_str() {
            Some("admin") => Some(ConsoleRole::Admin),
            Some("viewer") => Some(ConsoleRole::Viewer),
            _ => None,
        }),
    ) else {
        eprintln!("Usage: {CREATE_LOCAL}");
        return ExitCode::from(2);
    };
    let result = (|| -> Result<(), &'static str> {
        let admin = operator_token()?;
        if io::stdout().is_terminal() {
            return Err("redirect the token to a private file");
        }
        let mut out = io::stdout().lock();
        let token = random_token()?;
        let mut store =
            Store::open_existing(Path::new(path)).map_err(|_| "current database unavailable")?;
        store
            .create_local_operator_as(OperatorAuth::Token(&admin), id, role, &token)
            .map_err(map_error)?;
        write_hex_token(&mut out, &token)
    })();
    finish_result("local operator creation", result)
}

fn run_rotate_local(args: &[OsString]) -> ExitCode {
    let Ok(pairs) = parse_pair_args(args, &["--database", "--id"]) else {
        eprintln!("Usage: {ROTATE_LOCAL}");
        return ExitCode::from(2);
    };
    let (Some(path), Some(id)) = (
        get(&pairs, "--database").filter(|p| !p.is_empty()),
        get(&pairs, "--id").and_then(require_non_control),
    ) else {
        eprintln!("Usage: {ROTATE_LOCAL}");
        return ExitCode::from(2);
    };
    let result = (|| -> Result<(), &'static str> {
        let admin = operator_token()?;
        if io::stdout().is_terminal() {
            return Err("redirect the token to a private file");
        }
        let mut out = io::stdout().lock();
        let token = random_token()?;
        let mut store =
            Store::open_existing(Path::new(path)).map_err(|_| "current database unavailable")?;
        store
            .rotate_local_operator_as(OperatorAuth::Token(&admin), id, &token)
            .map_err(map_error)?;
        write_hex_token(&mut out, &token)
    })();
    finish_result("local operator rotation", result)
}

fn run_status_local(args: &[OsString]) -> ExitCode {
    let Ok(pairs) = parse_pair_args(args, &["--database", "--id", "--status"]) else {
        eprintln!("Usage: {STATUS_LOCAL}");
        return ExitCode::from(2);
    };
    let (Some(path), Some(id), Some(enabled)) = (
        get(&pairs, "--database").filter(|p| !p.is_empty()),
        get(&pairs, "--id").and_then(require_non_control),
        get(&pairs, "--status").and_then(|v| match v.to_str() {
            Some("enabled") => Some(true),
            Some("disabled") => Some(false),
            _ => None,
        }),
    ) else {
        eprintln!("Usage: {STATUS_LOCAL}");
        return ExitCode::from(2);
    };
    let result = (|| -> Result<(), &'static str> {
        let admin = operator_token()?;
        let mut store =
            Store::open_existing(Path::new(path)).map_err(|_| "current database unavailable")?;
        store
            .set_local_operator_enabled_as(OperatorAuth::Token(&admin), id, enabled)
            .map_err(map_error)?;
        println!("{}", json!({ "id": id, "enabled": enabled }));
        Ok(())
    })();
    finish_result("local operator update", result)
}

fn run_provision_user(args: &[OsString]) -> ExitCode {
    let Ok(pairs) = parse_pair_args(
        args,
        &[
            "--database",
            "--id",
            "--username",
            "--kind",
            "--department",
            "--contact",
            "--expires-at",
        ],
    ) else {
        eprintln!("Usage: {PROVISION_USER}");
        return ExitCode::from(2);
    };
    let (Some(path), Some(id), Some(username)) = (
        get(&pairs, "--database").filter(|p| !p.is_empty()),
        get(&pairs, "--id").and_then(require_non_control),
        get(&pairs, "--username").and_then(require_non_control),
    ) else {
        eprintln!("Usage: {PROVISION_USER}");
        return ExitCode::from(2);
    };
    let kind = match get(&pairs, "--kind").map(|v| v.to_str()) {
        None => radix_store::UserKind::Employee,
        Some(Some(raw)) => match radix_store::UserKind::parse(raw) {
            Some(parsed) => parsed,
            None => {
                eprintln!("Usage: {PROVISION_USER}");
                return ExitCode::from(2);
            }
        },
        Some(None) => {
            eprintln!("Usage: {PROVISION_USER}");
            return ExitCode::from(2);
        }
    };
    let department = match get(&pairs, "--department") {
        None => None,
        Some(raw) => match require_non_control(raw) {
            Some(text) => Some(text),
            None => {
                eprintln!("Usage: {PROVISION_USER}");
                return ExitCode::from(2);
            }
        },
    };
    let contact = match get(&pairs, "--contact") {
        None => None,
        Some(raw) => match require_non_control(raw) {
            Some(text) => Some(text),
            None => {
                eprintln!("Usage: {PROVISION_USER}");
                return ExitCode::from(2);
            }
        },
    };
    let expires_at = match get(&pairs, "--expires-at") {
        None => None,
        Some(raw) => match raw.to_str().and_then(|s| s.parse::<i64>().ok()) {
            Some(ts) if ts > 0 => Some(ts),
            _ => {
                eprintln!("Usage: {PROVISION_USER}");
                return ExitCode::from(2);
            }
        },
    };
    let result = (|| -> Result<(), &'static str> {
        let admin = operator_token()?;
        let mut store =
            Store::open_existing(Path::new(path)).map_err(|_| "current database unavailable")?;
        store
            .create_user_with_profile_as(
                OperatorAuth::Token(&admin),
                id,
                username,
                &radix_store::UserProfileInput {
                    kind,
                    department,
                    contact,
                    expires_at,
                },
            )
            .map_err(map_error)?;
        // Never echo raw contact PII to CLI stdout.
        println!(
            "{}",
            json!({
                "id": id,
                "username": username,
                "status": "active",
                "kind": kind.as_str(),
                "department": department,
                "expires_at": expires_at,
            })
        );
        Ok(())
    })();
    finish_result("user provisioning", result)
}

fn run_user_status(args: &[OsString]) -> ExitCode {
    let Ok(pairs) = parse_pair_args(args, &["--database", "--id", "--status"]) else {
        eprintln!("Usage: {USER_STATUS}");
        return ExitCode::from(2);
    };
    let (Some(path), Some(id), Some(active)) = (
        get(&pairs, "--database").filter(|p| !p.is_empty()),
        get(&pairs, "--id").and_then(require_non_control),
        get(&pairs, "--status").and_then(|v| match v.to_str() {
            Some("active") => Some(true),
            Some("disabled") => Some(false),
            _ => None,
        }),
    ) else {
        eprintln!("Usage: {USER_STATUS}");
        return ExitCode::from(2);
    };
    let result = (|| -> Result<(), &'static str> {
        let admin = operator_token()?;
        let mut store =
            Store::open_existing(Path::new(path)).map_err(|_| "current database unavailable")?;
        store
            .set_user_status_as(OperatorAuth::Token(&admin), id, active)
            .map_err(map_error)?;
        let status = if active { "active" } else { "disabled" };
        println!("{}", json!({ "id": id, "status": status }));
        Ok(())
    })();
    finish_result("user status update", result)
}

fn run_provision_device(args: &[OsString]) -> ExitCode {
    let Ok(pairs) = parse_pair_args(
        args,
        &["--database", "--id", "--user", "--vlan", "--name", "--type"],
    ) else {
        eprintln!("Usage: {PROVISION_DEVICE}");
        return ExitCode::from(2);
    };
    let (Some(path), Some(id), Some(user), Some(vlan)) = (
        get(&pairs, "--database").filter(|p| !p.is_empty()),
        get(&pairs, "--id").and_then(require_non_control),
        get(&pairs, "--user").and_then(require_non_control),
        get(&pairs, "--vlan").and_then(|v| {
            v.to_str()
                .and_then(|s| s.parse::<u16>().ok())
                .filter(|vlan| (1..=4094).contains(vlan))
        }),
    ) else {
        eprintln!("Usage: {PROVISION_DEVICE}");
        return ExitCode::from(2);
    };
    let name = match get(&pairs, "--name") {
        Some(value) => match require_non_control(value) {
            Some(text) => Some(text),
            None => {
                eprintln!("Usage: {PROVISION_DEVICE}");
                return ExitCode::from(2);
            }
        },
        None => None,
    };
    let kind = match get(&pairs, "--type") {
        Some(value) => match require_non_control(value) {
            Some(text) => Some(text),
            None => {
                eprintln!("Usage: {PROVISION_DEVICE}");
                return ExitCode::from(2);
            }
        },
        None => None,
    };
    let result = (|| -> Result<(), &'static str> {
        let admin = operator_token()?;
        let mut store =
            Store::open_existing(Path::new(path)).map_err(|_| "current database unavailable")?;
        store
            .create_device_as(OperatorAuth::Token(&admin), id, user, vlan, name, kind)
            .map_err(map_error)?;
        println!(
            "{}",
            json!({ "id": id, "user_id": user, "vlan": vlan, "policy_version": 1 })
        );
        Ok(())
    })();
    finish_result("device provisioning", result)
}

pub(crate) fn finish_result(name: &str, result: Result<(), &'static str>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            eprintln!("{name} failed: {reason}");
            ExitCode::FAILURE
        }
    }
}
