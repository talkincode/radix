//! The CLI, HTTPS and optional tools share a single allowlist of public diagnostic fields.
use crate::https::{Response, Route};
use radix_store::{
    AuditError, AuditEvent, AuditFilter, PolicyAction, PolicyError, PolicySnapshot, Store,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::Path;

pub(crate) fn search_with_nas_page(
    database: &Path,
    token: &[u8; 32],
    address: AuditFilter,
    nas_id: Option<&str>,
    limit: u16,
    offset: u32,
) -> Result<Value, AuditError> {
    let store = Store::open_readonly(database)?;
    let events = store.audit_search_for_nas_page(token, address, nas_id, limit, offset)?;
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
    #[serde(default)]
    nas_id: Option<String>,
    #[serde(default)]
    offset: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GetNasPolicy {
    nas_id: String,
    device: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListNasPolicies {
    device: String,
    /// Optional literal, case-sensitive NAS ID substring.
    #[serde(default)]
    nas: Option<String>,
    /// Optional bound from 1 to 100 for both the NAS list and the history.
    #[serde(default)]
    limit: Option<u16>,
    /// Optional number of newer override revisions to skip, 0 to 1,000,000.
    #[serde(default)]
    history_offset: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetNasPolicy {
    nas_id: String,
    device: String,
    expected_version: i64,
    vlan: u16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClearNasPolicy {
    nas_id: String,
    device: String,
    expected_version: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RollbackNasPolicy {
    nas_id: String,
    device: String,
    expected_version: i64,
    restore_version: i64,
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
    match search_with_nas_page(
        database,
        token,
        filter,
        query.nas_id.as_deref(),
        query.limit,
        query.offset.unwrap_or(0),
    ) {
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

pub(crate) fn get_nas_policy(database: &Path, token: &[u8; 32], body: &[u8]) -> Response {
    let Some(query) = object::<GetNasPolicy>(body) else {
        return Response::Malformed;
    };
    let Ok(db) = Store::open_readonly(database) else {
        return Response::Unavailable;
    };
    match db.nas_policy_for_device(token, &query.nas_id, &query.device) {
        Ok(policy) => Response::Json(json!({
            "override": policy.map(|p| json!({"vlan": p.vlan, "policy_version": p.version}))
        })),
        Err(err) => policy_error_response(err),
    }
}

/// List registered NAS devices with their active per-NAS VLAN override for one
/// device, plus the most recent override revisions, as the local
/// nas-policy-list command does. Any enabled operator may read this view,
/// and the read never writes.
pub(crate) fn list_nas_policies(database: &Path, token: &[u8; 32], body: &[u8]) -> Response {
    let Some(query) = object::<ListNasPolicies>(body) else {
        return Response::Malformed;
    };
    let limit = query.limit.unwrap_or(100);
    if !(1..=100).contains(&limit) {
        return Response::Malformed;
    }
    // An empty substring would silently list every NAS; reject it as malformed.
    if query.nas.as_deref() == Some("") {
        return Response::Malformed;
    }
    let Ok(db) = Store::open_readonly(database) else {
        return Response::Unavailable;
    };
    let auth = radix_store::OperatorAuth::Token(token);
    let filter = query.nas.as_deref();
    let list = match db.search_nas_policies_for_device_as(auth, &query.device, filter, limit) {
        Ok(list) => list,
        Err(err) => return policy_error_response(err),
    };
    let history_offset = query.history_offset.unwrap_or(0);
    if history_offset > radix_store::MAX_NAS_POLICY_HISTORY_OFFSET {
        return Response::Malformed;
    }
    let history = match db.nas_policy_history_page_for_device_as(
        auth,
        &query.device,
        filter,
        limit,
        history_offset,
    ) {
        Ok(history) => history,
        Err(err) => return policy_error_response(err),
    };
    Response::Json(json!({
        "nas_filter": query.nas,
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

pub(crate) fn change(db: &mut Store, token: &[u8; 32], route: Route, body: &[u8]) -> Response {
    match route {
        Route::SetNasPolicy => {
            let Some(q) = object::<SetNasPolicy>(body) else {
                return Response::Malformed;
            };
            return policy_response(db.set_nas_policy(
                token,
                &q.nas_id,
                &q.device,
                q.expected_version,
                q.vlan,
            ));
        }
        Route::RollbackNasPolicy => {
            let Some(q) = object::<RollbackNasPolicy>(body) else {
                return Response::Malformed;
            };
            return policy_response(db.rollback_nas_policy(
                token,
                &q.nas_id,
                &q.device,
                q.expected_version,
                q.restore_version,
            ));
        }
        Route::ClearNasPolicy => {
            let Some(q) = object::<ClearNasPolicy>(body) else {
                return Response::Malformed;
            };
            return match db.clear_nas_policy(token, &q.nas_id, &q.device, q.expected_version) {
                Ok(()) => Response::Json(json!({"cleared": true})),
                Err(err) => policy_error_response(err),
            };
        }
        _ => {}
    }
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

fn policy_error_response(err: PolicyError) -> Response {
    match err {
        PolicyError::Forbidden => Response::Denied,
        PolicyError::Invalid => Response::Malformed,
        PolicyError::Conflict => Response::Conflict,
        PolicyError::Storage => Response::Unavailable,
    }
}

fn policy_response(result: Result<PolicySnapshot, PolicyError>) -> Response {
    match result {
        Ok(policy) => Response::Json(json!({"vlan":policy.vlan, "policy_version":policy.version})),
        Err(err) => policy_error_response(err),
    }
}
