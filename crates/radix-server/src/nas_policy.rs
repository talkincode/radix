//! Local CLI for inspecting, setting and clearing per-NAS VLAN overrides.
use crate::{
    admin::operator_token,
    local_admin::{finish_result, get, parse_pair_args},
};
use radix_store::{PolicyError, Store};
use serde_json::json;
use std::{ffi::OsString, path::Path, process::ExitCode};

pub const LIST: &str =
    "nas-policy-list --database PATH --device ID [--nas SUBSTRING] [--history-offset N]";
pub const GET: &str = "nas-policy-get --database PATH --nas ID --device ID";
pub const SET: &str =
    "nas-policy-set --database PATH --nas ID --device ID --expected-version N --vlan N";
pub const CLEAR: &str =
    "nas-policy-clear --database PATH --nas ID --device ID --expected-version N";
pub const ROLLBACK: &str = "nas-policy-rollback --database PATH --nas ID --device ID --expected-version N --restore-version N";
const LIST_LIMIT: u16 = 100;
/// Largest number of newer override revisions a history page may skip.
const MAX_HISTORY_OFFSET: u32 = radix_store::MAX_NAS_POLICY_HISTORY_OFFSET;

fn map_error(err: PolicyError) -> &'static str {
    match err {
        PolicyError::Forbidden => "permission denied",
        PolicyError::Invalid => "invalid NAS, device, version or VLAN",
        PolicyError::Conflict => {
            "stale version, existing override, unknown NAS or unavailable device"
        }
        PolicyError::Storage => "database operation failed",
    }
}

fn usage(text: &str) -> ExitCode {
    eprintln!("Usage: {text}");
    ExitCode::from(2)
}

fn text<'a>(pairs: &[(&str, &'a OsString)], key: &str) -> Option<&'a str> {
    get(pairs, key)
        .and_then(|value| value.to_str())
        .filter(|value| !value.is_empty())
}

fn number<T: std::str::FromStr>(pairs: &[(&str, &OsString)], key: &str) -> Option<T> {
    text(pairs, key).and_then(|value| value.parse::<T>().ok())
}

fn run_list(args: &[OsString]) -> ExitCode {
    let Ok(pairs) = parse_pair_args(
        args,
        &["--database", "--device", "--nas", "--history-offset"],
    ) else {
        return usage(LIST);
    };
    let (Some(database), Some(device)) = (text(&pairs, "--database"), text(&pairs, "--device"))
    else {
        return usage(LIST);
    };
    let result = (|| -> Result<(), &'static str> {
        let token = operator_token()?;
        let store = Store::open_readonly(Path::new(database))
            .map_err(|_| "current database unavailable")?;
        let auth = radix_store::OperatorAuth::Token(&token);
        let nas_filter = text(&pairs, "--nas");
        let list = store
            .search_nas_policies_for_device_as(auth, device, nas_filter, LIST_LIMIT)
            .map_err(map_error)?;
        // An absent flag keeps the newest page; a present flag must be a number.
        let history_offset = match get(&pairs, "--history-offset") {
            None => 0,
            Some(_) => number::<u32>(&pairs, "--history-offset")
                .filter(|offset| *offset <= MAX_HISTORY_OFFSET)
                .ok_or("invalid NAS, device, version or VLAN")?,
        };
        let history = store
            .nas_policy_history_page_for_device_as(
                auth,
                device,
                nas_filter,
                LIST_LIMIT,
                history_offset,
            )
            .map_err(map_error)?;
        let entries: Vec<_> = list
            .entries
            .iter()
            .map(|entry| {
                json!({
                    "nas_id": entry.nas_id,
                    "nas_enabled": entry.nas_enabled,
                    "override": entry.override_policy.map(|p| json!({
                        "vlan": p.vlan,
                        "policy_version": p.version,
                    })),
                })
            })
            .collect();
        println!(
            "{}",
            json!({
                "device": device,
                "nas_filter": nas_filter,
                "nas": entries,
                "truncated": list.truncated,
                "history_offset": history.offset,
                "history_truncated": history.truncated,
                "history": history.entries
                    .iter()
                    .map(|entry| json!({
                        "nas_id": entry.nas_id,
                        "policy_version": entry.version,
                        "vlan": entry.vlan,
                        "state": entry.state.as_str(),
                    }))
                    .collect::<Vec<_>>(),
            })
        );
        Ok(())
    })();
    finish_result("NAS policy list", result)
}

fn run_get(args: &[OsString]) -> ExitCode {
    let Ok(pairs) = parse_pair_args(args, &["--database", "--nas", "--device"]) else {
        return usage(GET);
    };
    let (Some(database), Some(nas), Some(device)) = (
        text(&pairs, "--database"),
        text(&pairs, "--nas"),
        text(&pairs, "--device"),
    ) else {
        return usage(GET);
    };
    let result = (|| -> Result<(), &'static str> {
        let token = operator_token()?;
        let store = Store::open_readonly(Path::new(database))
            .map_err(|_| "current database unavailable")?;
        let policy = store
            .nas_policy_for_device(&token, nas, device)
            .map_err(map_error)?;
        println!(
            "{}",
            json!({
                "nas_id": nas,
                "device": device,
                "override": policy.map(|p| json!({"vlan": p.vlan, "policy_version": p.version})),
            })
        );
        Ok(())
    })();
    finish_result("NAS policy get", result)
}

fn run_set(args: &[OsString]) -> ExitCode {
    let Ok(pairs) = parse_pair_args(
        args,
        &[
            "--database",
            "--nas",
            "--device",
            "--expected-version",
            "--vlan",
        ],
    ) else {
        return usage(SET);
    };
    let (Some(database), Some(nas), Some(device)) = (
        text(&pairs, "--database"),
        text(&pairs, "--nas"),
        text(&pairs, "--device"),
    ) else {
        return usage(SET);
    };
    let (Some(expected_version), Some(vlan @ 1..=4094)) = (
        number::<i64>(&pairs, "--expected-version").filter(|version| *version >= 0),
        number::<u16>(&pairs, "--vlan"),
    ) else {
        return usage(SET);
    };
    let result = (|| -> Result<(), &'static str> {
        let token = operator_token()?;
        let mut store = Store::open_existing(Path::new(database))
            .map_err(|_| "current database unavailable")?;
        let policy = store
            .set_nas_policy(&token, nas, device, expected_version, vlan)
            .map_err(map_error)?;
        println!(
            "{}",
            json!({
                "nas_id": nas,
                "device": device,
                "vlan": policy.vlan,
                "policy_version": policy.version,
            })
        );
        Ok(())
    })();
    finish_result("NAS policy set", result)
}

fn run_clear(args: &[OsString]) -> ExitCode {
    let Ok(pairs) = parse_pair_args(
        args,
        &["--database", "--nas", "--device", "--expected-version"],
    ) else {
        return usage(CLEAR);
    };
    let (Some(database), Some(nas), Some(device)) = (
        text(&pairs, "--database"),
        text(&pairs, "--nas"),
        text(&pairs, "--device"),
    ) else {
        return usage(CLEAR);
    };
    let Some(expected_version) =
        number::<i64>(&pairs, "--expected-version").filter(|version| *version > 0)
    else {
        return usage(CLEAR);
    };
    let result = (|| -> Result<(), &'static str> {
        let token = operator_token()?;
        let mut store = Store::open_existing(Path::new(database))
            .map_err(|_| "current database unavailable")?;
        store
            .clear_nas_policy(&token, nas, device, expected_version)
            .map_err(map_error)?;
        println!(
            "{}",
            json!({"nas_id": nas, "device": device, "cleared": true})
        );
        Ok(())
    })();
    finish_result("NAS policy clear", result)
}

fn run_rollback(args: &[OsString]) -> ExitCode {
    let Ok(pairs) = parse_pair_args(
        args,
        &[
            "--database",
            "--nas",
            "--device",
            "--expected-version",
            "--restore-version",
        ],
    ) else {
        return usage(ROLLBACK);
    };
    let (Some(database), Some(nas), Some(device)) = (
        text(&pairs, "--database"),
        text(&pairs, "--nas"),
        text(&pairs, "--device"),
    ) else {
        return usage(ROLLBACK);
    };
    let (Some(expected_version), Some(restore_version)) = (
        number::<i64>(&pairs, "--expected-version").filter(|version| *version >= 0),
        number::<i64>(&pairs, "--restore-version").filter(|version| *version > 0),
    ) else {
        return usage(ROLLBACK);
    };
    let result = (|| -> Result<(), &'static str> {
        let token = operator_token()?;
        let mut store = Store::open_existing(Path::new(database))
            .map_err(|_| "current database unavailable")?;
        let policy = store
            .rollback_nas_policy(&token, nas, device, expected_version, restore_version)
            .map_err(map_error)?;
        println!(
            "{}",
            json!({
                "nas_id": nas,
                "device": device,
                "vlan": policy.vlan,
                "policy_version": policy.version,
                "restored_from": restore_version,
            })
        );
        Ok(())
    })();
    finish_result("NAS policy rollback", result)
}

pub fn run(command: &str, args: &[OsString]) -> ExitCode {
    match command {
        "nas-policy-list" => run_list(args),
        "nas-policy-get" => run_get(args),
        "nas-policy-set" => run_set(args),
        "nas-policy-clear" => run_clear(args),
        "nas-policy-rollback" => run_rollback(args),
        _ => ExitCode::from(2),
    }
}
