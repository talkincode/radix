//! Local TLS approval. No changes to trust files or active connections.
use crate::{
    config::{Config, hex32},
    service::tls_policy::Services,
};
use radix_store::{Store, TlsApprovalError};
use serde_json::{Value, json};
use std::{
    ffi::OsString,
    io::{self, Write},
    path::Path,
    process::ExitCode,
};

pub const REVIEW: &str = "tls-review --config PATH";
pub const APPROVE: &str = "tls-approve --config PATH --expected-version N --sha256 HEX";

fn error(e: TlsApprovalError) -> &'static str {
    match e {
        TlsApprovalError::Forbidden => "permission denied",
        TlsApprovalError::Conflict => "conflicting TLS policy version or unchanged policy",
        TlsApprovalError::Storage => "TLS approval storage unavailable",
    }
}

fn hex(bytes: &[u8; 32]) -> String {
    use std::fmt::Write;
    let mut result = String::with_capacity(64);
    for b in bytes {
        write!(result, "{b:02x}").expect("writing to a string");
    }
    result
}

fn execute(path: &Path, request: Option<(i64, [u8; 32])>) -> Result<Value, &'static str> {
    let token = super::operator_token()?;
    let config = Config::load(path)?;
    if !config.require_tls_approval {
        return Err("set require_tls_approval = true in the staged configuration");
    }
    let mut db = if request.is_some() {
        Store::open_existing(&config.database)
    } else {
        Store::open_readonly(&config.database)
    }
    .map_err(|_| "current database unavailable")?;
    let current = db.review_tls(&token, request.is_some()).map_err(error)?;
    let services = Services::load(&config)?;
    let policy = services.policy(&config);
    let digest = policy.digest()?;
    if let Some((version, reviewed)) = request {
        if digest != reviewed {
            return Err("TLS policy changed since review");
        }
        let approved = db.approve_tls(&token, version, &digest).map_err(error)?;
        Ok(json!({
            "approved_version":approved.version,
            "approved_sha256":hex(&approved.digest),
            "restart_required":true,
        }))
    } else {
        Ok(json!({
            "approved_version":current.map_or(0, |a| a.version),
            "approved_sha256":current.map(|a| hex(&a.digest)),
            "candidate_sha256":hex(&digest),
            "policy":policy,
        }))
    }
}

pub fn run(approve: bool, args: &[OsString]) -> ExitCode {
    let usage = || {
        eprintln!("Usage: {}", if approve { APPROVE } else { REVIEW });
        ExitCode::from(2)
    };
    let [flag, path, rest @ ..] = args else {
        return usage();
    };
    if flag != "--config" || path.is_empty() {
        return usage();
    }
    let request = match rest {
        [] if !approve => None,
        [expected, version, sha, digest]
            if approve && expected == "--expected-version" && sha == "--sha256" =>
        {
            let Some(n @ 0..) = version.to_str().and_then(|v| v.parse::<i64>().ok()) else {
                return usage();
            };
            let Some(bytes) = hex32(digest.as_encoded_bytes()) else {
                return usage();
            };
            Some((n, bytes))
        }
        _ => return usage(),
    };
    match execute(path.as_ref(), request) {
        Ok(value) => {
            let mut out = io::stdout().lock();
            if writeln!(out, "{value}").and_then(|_| out.flush()).is_ok() {
                return ExitCode::SUCCESS;
            }
            eprintln!("TLS output failed. Check the approval with tls-review.");
        }
        Err(reason) => eprintln!("TLS policy operation failed: {reason}"),
    }
    ExitCode::FAILURE
}
