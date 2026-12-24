//! Shared application entry point. Certificate authentication requires explicit configuration.
mod admin;
mod config;
mod console;
mod disconnect;
mod eap;
mod fleet_sync;
mod fragments;
mod https;
mod issuer;
mod local_admin;
mod maintenance;
mod management;
mod nas_policy;
mod operations;
mod operator_admin;
mod radsec;
mod service;
mod tls;
use radix_policy::{Credential, Deny, Enrollment, authorize};
use radix_radius::{Code, Packet};
use std::process::ExitCode;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Exercise framing and policy with synthetic fixtures, without network or disk I/O.
fn self_check() -> bool {
    let mut wire = [0; 20];
    wire[0] = Code::AccessRequest as u8;
    wire[3] = 20;
    if Packet::decode(&wire).and_then(|p| p.encode()).as_deref() != Ok(wire.as_slice()) {
        return false;
    }
    let fixture = |serial, vlan| Enrollment {
        credential: Credential {
            issuer_id: "demo",
            serial,
        },
        user_enabled: true,
        device_enabled: true,
        revoked: false,
        vlan: Some(vlan),
    };
    let mut a = fixture(&[1], 10);
    let b = fixture(&[2], 20);
    let before =
        authorize(a.credential, Some(&a)) == Ok(10) && authorize(b.credential, Some(&b)) == Ok(20);
    a.revoked = true;
    before
        && authorize(a.credential, Some(&a)) == Err(Deny::Revoked)
        && authorize(b.credential, Some(&b)) == Ok(20)
        && !radix_store::MIGRATION_001.is_empty()
}

/// Public extension hook allowing downstream editions (such as `radix-ee`)
/// to mount additional CLI commands without duplicating Core dispatch or checks.
pub trait CliExtension {
    fn usage_lines(&self) -> &'static [&'static str] {
        &[]
    }

    fn handle(&self, _command: &str, _args: &[std::ffi::OsString]) -> Option<ExitCode> {
        None
    }

    /// Optional fail-closed pre-flight check invoked once before `--config` binds
    /// any listener. Never called on packet-handling hot paths.
    fn before_start(&self, _config_path: &std::path::Path) -> Result<(), &'static str> {
        Ok(())
    }
}

struct NoExtension;
impl CliExtension for NoExtension {}

/// Both binaries use this CLI. Fail before startup on a version mismatch.
pub fn run_cli(name: &str, package_version: &str) -> ExitCode {
    run_cli_with_extension(name, package_version, &NoExtension)
}

/// Run the shared CLI with an optional downstream extension hook.
pub fn run_cli_with_extension(
    name: &str,
    package_version: &str,
    extension: &dyn CliExtension,
) -> ExitCode {
    if package_version != VERSION {
        eprintln!("incompatible package {package_version} and core {VERSION}");
        return ExitCode::FAILURE;
    }
    let mut args = std::env::args_os().skip(1);
    let flag = args.next();
    if let Some(command @ ("operator-bootstrap" | "operator-recover")) =
        flag.as_deref().and_then(|value| value.to_str())
    {
        return operator_admin::run(command == "operator-recover", &args.collect::<Vec<_>>());
    }
    if let Some(
        command @ ("local-operator-bootstrap"
        | "local-operator-create"
        | "local-operator-rotate"
        | "local-operator-status"
        | "provision-user"
        | "user-status"
        | "provision-device"),
    ) = flag.as_deref().and_then(|value| value.to_str())
    {
        return local_admin::run(command, &args.collect::<Vec<_>>());
    }
    if let Some(
        command @ ("prune-retention" | "checkpoint" | "backup" | "restore-check"
        | "record-observation"),
    ) = flag.as_deref().and_then(|value| value.to_str())
    {
        return maintenance::run(command, &args.collect::<Vec<_>>());
    }
    if let Some(command @ ("tls-review" | "tls-approve")) = flag.as_deref().and_then(|v| v.to_str())
    {
        return admin::tls::run(command == "tls-approve", &args.collect::<Vec<_>>());
    }
    if flag.as_deref().is_some_and(|v| v == "mcp-stdio") {
        return admin::mcp(&args.collect::<Vec<_>>());
    }
    if flag.as_deref().is_some_and(|v| v == "audit-search") {
        return admin::audit(&args.collect::<Vec<_>>());
    }
    if let Some(command @ ("fleet-sync-export" | "fleet-sync-import")) =
        flag.as_deref().and_then(|v| v.to_str())
    {
        return fleet_sync::run(command, &args.collect::<Vec<_>>());
    }
    if let Some(
        command @ ("nas-policy-list"
        | "nas-policy-get"
        | "nas-policy-set"
        | "nas-policy-clear"
        | "nas-policy-rollback"),
    ) = flag.as_deref().and_then(|v| v.to_str())
    {
        return nas_policy::run(command, &args.collect::<Vec<_>>());
    }
    if flag.as_deref().is_some_and(|v| v == "disconnect-session") {
        return disconnect::run(&args.collect::<Vec<_>>());
    }
    if let Some(command @ ("revoke-device" | "invite-device")) =
        flag.as_deref().and_then(|v| v.to_str())
    {
        return admin::run(command == "invite-device", &args.collect::<Vec<_>>());
    }
    match (flag.as_deref().and_then(|v| v.to_str()), args.next()) {
        (Some("--version" | "-V"), None) => println!("{name} {package_version} (core {VERSION})"),
        (Some("--help" | "-h"), None) => {
            println!(
                "Usage: {name} --version | --self-check | --config PATH\n       {name} {}\n       {name} {}\n       {name} {}\n       {name} {}\n       {name} {}\n       {name} {}\n       {name} {}\nMCP requires a private viewer token file on Unix. Other operator commands read credentials from redirected stdin. Redirect invitations to a private file.\nWithout [eap_tls], all verified authentication requests are rejected.",
                admin::REVOKE,
                admin::INVITE,
                admin::AUDIT,
                admin::MCP,
                admin::tls::REVIEW,
                admin::tls::APPROVE,
                disconnect::USAGE
            );
            println!(
                "       {name} {}\n       {name} {}\nBrowser operator commands read a password from redirected stdin.",
                operator_admin::BOOTSTRAP,
                operator_admin::RECOVER
            );
            println!(
                "       {name} {}\n       {name} {}\n       {name} {}\n       {name} {}\n       {name} {}\n       {name} {}\n       {name} {}\nLocal provisioning commands read an administrator token from redirected stdin where required and redirect newly generated tokens to a private file.",
                local_admin::BOOTSTRAP_LOCAL,
                local_admin::CREATE_LOCAL,
                local_admin::ROTATE_LOCAL,
                local_admin::STATUS_LOCAL,
                local_admin::PROVISION_USER,
                local_admin::USER_STATUS,
                local_admin::PROVISION_DEVICE
            );
            println!(
                "       {name} {}\n       {name} {}\n       {name} {}\n       {name} {}\n       {name} {}\nStorage maintenance commands read an administrator token from redirected stdin and never overwrite existing backup or checkpoint targets.",
                maintenance::PRUNE_RETENTION,
                maintenance::CHECKPOINT,
                maintenance::BACKUP,
                maintenance::RESTORE_CHECK,
                maintenance::RECORD_OBSERVATION
            );
            println!(
                "       {name} {}\n       {name} {}\nKeyless fleet snapshot commands read an operator token from redirected stdin. Export never overwrites an existing file.",
                fleet_sync::EXPORT,
                fleet_sync::IMPORT
            );
            println!(
                "       {name} {}\n       {name} {}\n       {name} {}\n       {name} {}\nPer-NAS VLAN override commands read an operator token from redirected stdin. Reads accept any enabled operator; changes require the Change policies permission.",
                nas_policy::LIST,
                nas_policy::GET,
                nas_policy::SET,
                nas_policy::CLEAR
            );
            for line in extension.usage_lines() {
                println!("       {name} {line}");
            }
        }
        (Some("--config"), Some(path)) if args.next().is_none() => {
            if let Err(reason) = extension.before_start(path.as_ref()) {
                eprintln!("startup or service failure: {reason}");
                return ExitCode::FAILURE;
            }
            if let Err(reason) = service::run(path.as_ref()) {
                eprintln!("startup or service failure: {reason}");
                return ExitCode::FAILURE;
            }
        }
        (Some("--self-check"), None) => {
            if !self_check() {
                eprintln!("offline self-check failed");
                return ExitCode::FAILURE;
            }
            println!(
                "offline self-check passed: RADIUS framing, two-device policy, embedded schema"
            );
        }
        (Some(command), first_arg) => {
            let mut rest = Vec::new();
            if let Some(arg) = first_arg {
                rest.push(arg);
            }
            rest.extend(args);
            if let Some(code) = extension.handle(command, &rest) {
                return code;
            }
            eprintln!(
                "Usage: {name} --version | --self-check | --config PATH | --help | {} | {} | {} | {} | {} | {} | {}",
                admin::REVOKE,
                admin::INVITE,
                admin::AUDIT,
                admin::MCP,
                admin::tls::REVIEW,
                admin::tls::APPROVE,
                disconnect::USAGE
            );
            return ExitCode::from(2);
        }
        _ => {
            eprintln!(
                "Usage: {name} --version | --self-check | --config PATH | --help | {} | {} | {} | {} | {} | {} | {}",
                admin::REVOKE,
                admin::INVITE,
                admin::AUDIT,
                admin::MCP,
                admin::tls::REVIEW,
                admin::tls::APPROVE,
                disconnect::USAGE
            );
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mismatched_downstream_fails_before_startup() {
        assert_eq!(run_cli("test", "incompatible"), ExitCode::FAILURE);
    }

    #[test]
    fn cli_extension_handles_custom_commands_without_weakening_core() {
        struct Custom;
        impl CliExtension for Custom {
            fn usage_lines(&self) -> &'static [&'static str] {
                &["custom-cmd --flag VALUE"]
            }

            fn handle(&self, command: &str, args: &[std::ffi::OsString]) -> Option<ExitCode> {
                (command == "custom-cmd" && args.is_empty()).then_some(ExitCode::SUCCESS)
            }
        }
        let custom = Custom;
        assert_eq!(custom.handle("custom-cmd", &[]), Some(ExitCode::SUCCESS));
        assert_eq!(custom.handle("unknown-cmd", &[]), None);
        assert_eq!(custom.before_start(std::path::Path::new("x.toml")), Ok(()));
        assert_eq!(
            run_cli_with_extension("test", "incompatible", &custom),
            ExitCode::FAILURE
        );
    }
}
