//! The CLI, HTTPS and optional tools share a single allowlist of public diagnostic fields.
use crate::https::{Response, Route};
use radix_store::{
    AuditError, AuditEvent, AuditFilter, PolicyAction, PolicyError, PolicySnapshot, Store,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::Path;

pub(crate) fn search(
    database: &Path,
    token: &[u8; 32],
    address: AuditFilter,
    limit: u16,
) -> Result<Value, AuditError> {
    search_with_nas(database, token, address, None, limit)
}

pub(crate) fn search_with_nas(
    database: &Path,
    token: &[u8; 32],
    address: AuditFilter,
    nas_id: Option<&str>,
    limit: u16,
) -> Result<Value, AuditError> {
    let store = Store::open_readonly(database)?;
    let events = store.audit_search_for_nas(token, address, nas_id, limit)?;
    Ok(project(events, true))
}

pub(crate) fn project(events: Vec<AuditEvent>, include_nas: bool) -> Value {
    Value::Array(
        events
            .into_iter()
            .map(|e| {
                let mut row = json!({
                    "trace_id": e.trace_id, "family": e.family,
                    "transport": e.transport, "vlan": e.vlan, "policy_version": e.policy_version,
                    "closed": e.closed, "revoked": e.revoked,
                    "tls_version": e.tls_version, "tls_group": e.tls_group,
                    "transport_tls_version": e.transport_tls_version,
                    "transport_tls_group": e.transport_tls_group,
                });
                if include_nas {
                    row["nas_id"] = Value::String(e.nas_id);
                }
                row
            })
            .collect(),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Search {
    address: String,
    limit: u16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GetPolicy {
    device: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Set {
    device: String,
    expected_version: i64,
    vlan: u16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rollback {
    device: String,
    expected_version: i64,
    restore_version: i64,
}

// Serde's struct visitor also accepts positional arrays. Require a named object.
fn object<T: serde::de::DeserializeOwned>(body: &[u8]) -> Option<T> {
    if !body.trim_ascii_start().starts_with(b"{") {
        return None;
    }
    serde_json::from_slice(body).ok()
}

pub(crate) fn audit(database: &Path, token: &[u8; 32], body: &[u8]) -> Response {
    let Some(query) = object::<Search>(body) else {
        return Response::Malformed;
    };
    let Ok(filter) = query.address.parse() else {
        return Response::Malformed;
    };
    match search(database, token, filter, query.limit) {
        Ok(rows) => Response::Json(rows),
        Err(AuditError::Forbidden) => Response::Denied,
        Err(AuditError::Invalid) => Response::Malformed,
        Err(AuditError::Storage) => Response::Unavailable,
    }
}

pub(crate) fn get_policy(database: &Path, token: &[u8; 32], body: &[u8]) -> Response {
    let Some(query) = object::<GetPolicy>(body) else {
        return Response::Malformed;
    };
    let Ok(db) = Store::open_readonly(database) else {
        return Response::Unavailable;
    };
    policy_response(db.current_policy(token, &query.device))
}

pub(crate) fn change(db: &mut Store, token: &[u8; 32], route: Route, body: &[u8]) -> Response {
    let (device, expected, action) = match route {
        Route::Set => {
            let Some(q) = object::<Set>(body) else {
                return Response::Malformed;
            };
            (q.device, q.expected_version, PolicyAction::Set(q.vlan))
        }
        Route::Rollback => {
            let Some(q) = object::<Rollback>(body) else {
                return Response::Malformed;
            };
            (
                q.device,
                q.expected_version,
                PolicyAction::Rollback(q.restore_version),
            )
        }
        _ => return Response::Malformed,
    };
    if device.is_empty() || device.chars().any(char::is_control) {
        return Response::Malformed;
    }
    policy_response(db.change_policy(token, &device, expected, action))
}

fn policy_response(result: Result<PolicySnapshot, PolicyError>) -> Response {
    match result {
        Ok(policy) => Response::Json(json!({"vlan":policy.vlan, "policy_version":policy.version})),
        Err(PolicyError::Forbidden) => Response::Denied,
        Err(PolicyError::Invalid) => Response::Malformed,
        Err(PolicyError::Conflict) => Response::Conflict,
        Err(PolicyError::Storage) => Response::Unavailable,
    }
}
