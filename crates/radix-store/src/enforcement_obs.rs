//! Append-only structured enforcement observations for revoked devices.
use crate::{
    ConsoleError, OperatorAuth, OperatorCapability, Store, lifecycle::audit,
    operator_with_capability,
};
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObservationKind {
    DisconnectReply,
    NasSessionRemoval,
    EndpointIpv4Probe,
    EndpointIpv6Probe,
}

impl ObservationKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DisconnectReply => "disconnect_reply",
            Self::NasSessionRemoval => "nas_session_removal",
            Self::EndpointIpv4Probe => "endpoint_ipv4_probe",
            Self::EndpointIpv6Probe => "endpoint_ipv6_probe",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "disconnect_reply" => Some(Self::DisconnectReply),
            "nas_session_removal" => Some(Self::NasSessionRemoval),
            "endpoint_ipv4_probe" => Some(Self::EndpointIpv4Probe),
            "endpoint_ipv6_probe" => Some(Self::EndpointIpv6Probe),
            _ => None,
        }
    }

    pub const ALL: [Self; 4] = [
        Self::DisconnectReply,
        Self::NasSessionRemoval,
        Self::EndpointIpv4Probe,
        Self::EndpointIpv6Probe,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObservationOutcome {
    Ack,
    Nak,
    Timeout,
    Unavailable,
    Removed,
    StillPresent,
    Blocked,
    Reachable,
    Unknown,
}

impl ObservationOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ack => "ack",
            Self::Nak => "nak",
            Self::Timeout => "timeout",
            Self::Unavailable => "unavailable",
            Self::Removed => "removed",
            Self::StillPresent => "still_present",
            Self::Blocked => "blocked",
            Self::Reachable => "reachable",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "ack" => Some(Self::Ack),
            "nak" => Some(Self::Nak),
            "timeout" => Some(Self::Timeout),
            "unavailable" => Some(Self::Unavailable),
            "removed" => Some(Self::Removed),
            "still_present" => Some(Self::StillPresent),
            "blocked" => Some(Self::Blocked),
            "reachable" => Some(Self::Reachable),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }

    pub fn valid_for(self, kind: ObservationKind) -> bool {
        match kind {
            ObservationKind::DisconnectReply => matches!(
                self,
                Self::Ack | Self::Nak | Self::Timeout | Self::Unavailable | Self::Unknown
            ),
            ObservationKind::NasSessionRemoval => {
                matches!(self, Self::Removed | Self::StillPresent | Self::Unknown)
            }
            ObservationKind::EndpointIpv4Probe | ObservationKind::EndpointIpv6Probe => {
                matches!(self, Self::Blocked | Self::Reachable | Self::Unknown)
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct ObservationInput<'a> {
    pub cert_id: &'a str,
    pub device_id: &'a str,
    pub nas_id: Option<&'a str>,
    pub grant_id: Option<&'a str>,
    pub kind: ObservationKind,
    pub outcome: ObservationOutcome,
    pub transport: Option<&'a str>,
    pub source: &'a str,
    pub detail: Option<&'a str>,
    pub observed_at: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservationRecord {
    pub id: i64,
    pub cert_id: String,
    pub device_id: String,
    pub nas_id: Option<String>,
    pub grant_id: Option<String>,
    pub kind: ObservationKind,
    pub outcome: ObservationOutcome,
    pub transport: Option<String>,
    pub source: String,
    pub detail: Option<String>,
    pub actor: String,
    pub observed_at: i64,
    pub recorded_at: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EnforcementSummary {
    pub disconnect_reply: Option<ObservationRecord>,
    pub nas_session_removal: Option<ObservationRecord>,
    pub endpoint_ipv4_probe: Option<ObservationRecord>,
    pub endpoint_ipv6_probe: Option<ObservationRecord>,
}

fn valid_text(value: &str, max: usize) -> Result<&str, ConsoleError> {
    if value.is_empty()
        || value.len() > max
        || value.trim() != value
        || value.chars().any(char::is_control)
    {
        return Err(ConsoleError::Invalid);
    }
    Ok(value)
}

fn map_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ObservationRecord> {
    let kind_str: String = row.get(5)?;
    let outcome_str: String = row.get(6)?;
    Ok(ObservationRecord {
        id: row.get(0)?,
        cert_id: row.get(1)?,
        device_id: row.get(2)?,
        nas_id: row.get(3)?,
        grant_id: row.get(4)?,
        kind: ObservationKind::parse(&kind_str).ok_or(rusqlite::Error::InvalidColumnType(
            5,
            "kind".into(),
            rusqlite::types::Type::Text,
        ))?,
        outcome: ObservationOutcome::parse(&outcome_str).ok_or(
            rusqlite::Error::InvalidColumnType(6, "outcome".into(), rusqlite::types::Type::Text),
        )?,
        transport: row.get(7)?,
        source: row.get(8)?,
        detail: row.get(9)?,
        actor: row.get(10)?,
        observed_at: row.get(11)?,
        recorded_at: row.get(12)?,
    })
}

pub(crate) fn latest_for_device(
    tx: &Transaction<'_>,
    device_id: &str,
) -> rusqlite::Result<EnforcementSummary> {
    let mut summary = EnforcementSummary::default();
    for kind in ObservationKind::ALL {
        let record = tx
            .query_row(
                "SELECT id,cert_id,device_id,nas_id,grant_id,kind,outcome,transport,source,detail,actor,observed_at,recorded_at
                 FROM enforcement_observations
                 WHERE device_id=?1 AND kind=?2
                 ORDER BY observed_at DESC, id DESC LIMIT 1",
                params![device_id, kind.as_str()],
                map_row,
            )
            .optional()?;
        match kind {
            ObservationKind::DisconnectReply => summary.disconnect_reply = record,
            ObservationKind::NasSessionRemoval => summary.nas_session_removal = record,
            ObservationKind::EndpointIpv4Probe => summary.endpoint_ipv4_probe = record,
            ObservationKind::EndpointIpv6Probe => summary.endpoint_ipv6_probe = record,
        }
    }
    Ok(summary)
}

impl Store {
    /// Record one append-only enforcement observation against a revoked
    /// certificate. Protocol replies never populate NAS removal or traffic rows.
    pub fn record_enforcement_observation_as<'a>(
        &mut self,
        auth: impl Into<OperatorAuth<'a>>,
        input: &ObservationInput<'_>,
    ) -> Result<ObservationRecord, ConsoleError> {
        let cert_id = valid_text(input.cert_id, 128)?;
        let device_id = valid_text(input.device_id, 128)?;
        let source = valid_text(input.source, 128)?;
        let detail = input.detail.map(|d| valid_text(d, 256)).transpose()?;
        let nas_id = input.nas_id.map(|n| valid_text(n, 128)).transpose()?;
        let grant_id = input.grant_id.map(|g| valid_text(g, 64)).transpose()?;
        if !input.outcome.valid_for(input.kind) {
            return Err(ConsoleError::Invalid);
        }
        let transport = match input.transport {
            Some("udp") => Some("udp"),
            Some("radsec") => Some("radsec"),
            Some(_) => return Err(ConsoleError::Invalid),
            None => None,
        };
        if input.kind == ObservationKind::DisconnectReply
            && input.outcome != ObservationOutcome::Unknown
            && transport.is_none()
        {
            return Err(ConsoleError::Invalid);
        }

        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let actor = operator_with_capability(&tx, auth.into(), OperatorCapability::RevokeDevice)?
            .ok_or(ConsoleError::Forbidden)?;

        let recorded_at: i64 = tx.query_row("SELECT unixepoch()", [], |r| r.get(0))?;
        let observed_at = input.observed_at.unwrap_or(recorded_at);
        if observed_at <= 0 || observed_at > recorded_at.saturating_add(60) {
            return Err(ConsoleError::Invalid);
        }

        let revoked_at: Option<i64> = tx
            .query_row(
                "SELECT r.revoked_at FROM certificate_revocations r
                 JOIN certificates c ON c.id=r.cert_id
                 WHERE r.cert_id=?1 AND c.device_id=?2",
                params![cert_id, device_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(revoked_at) = revoked_at else {
            return Err(ConsoleError::Conflict);
        };
        if observed_at < revoked_at {
            return Err(ConsoleError::Conflict);
        }

        if let Some(gid) = grant_id {
            let grant_nas: Option<String> = tx
                .query_row(
                    "SELECT nas_id FROM grants WHERE id=?1 AND cert_id=?2",
                    params![gid, cert_id],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(grant_nas) = grant_nas else {
                return Err(ConsoleError::Conflict);
            };
            if nas_id.is_some_and(|expected| expected != grant_nas) {
                return Err(ConsoleError::Conflict);
            }
        } else if let Some(nid) = nas_id {
            let exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM nas_devices WHERE id=?1)",
                params![nid],
                |r| r.get(0),
            )?;
            if !exists {
                return Err(ConsoleError::Conflict);
            }
        }

        tx.execute(
            "INSERT INTO enforcement_observations(
                 cert_id,device_id,nas_id,grant_id,kind,outcome,transport,source,detail,actor,observed_at,recorded_at
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
            params![
                cert_id,
                device_id,
                nas_id,
                grant_id,
                input.kind.as_str(),
                input.outcome.as_str(),
                transport,
                source,
                detail,
                actor,
                observed_at,
                recorded_at,
            ],
        )?;
        let id = tx.last_insert_rowid();
        let reason = format!("{}={}", input.kind.as_str(), input.outcome.as_str());
        audit(&tx, &actor, "enforcement_observed", cert_id, &reason)?;
        tx.commit()?;

        Ok(ObservationRecord {
            id,
            cert_id: cert_id.to_owned(),
            device_id: device_id.to_owned(),
            nas_id: nas_id.map(str::to_owned),
            grant_id: grant_id.map(str::to_owned),
            kind: input.kind,
            outcome: input.outcome,
            transport: transport.map(str::to_owned),
            source: source.to_owned(),
            detail: detail.map(str::to_owned),
            actor,
            observed_at,
            recorded_at,
        })
    }

    pub fn enforcement_summary_for_device<'a>(
        &self,
        auth: impl Into<OperatorAuth<'a>>,
        device_id: &str,
    ) -> Result<EnforcementSummary, ConsoleError> {
        let device_id = valid_text(device_id, 128)?;
        let tx = self.0.unchecked_transaction()?;
        if crate::operators::resolve_operator(&tx, auth.into())?.is_none() {
            return Err(ConsoleError::Forbidden);
        }
        Ok(latest_for_device(&tx, device_id)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ConsoleRole;
    use std::path::Path;

    #[test]
    fn observations_enforce_kind_outcome_roles_rollback_and_family_independence() {
        let dir = std::env::temp_dir().join(format!("radix-obs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut store = Store::open(&dir.join("test.db")).unwrap();
        let admin = [0x11; 32];
        let viewer = [0x22; 32];
        store.bootstrap_local_operator("admin-1", &admin).unwrap();
        store
            .create_local_operator_as(
                OperatorAuth::Token(&admin),
                "viewer-1",
                ConsoleRole::Viewer,
                &viewer,
            )
            .unwrap();
        store
            .0
            .execute("INSERT INTO nas_devices VALUES ('nas-1',1)", [])
            .unwrap();
        store
            .create_user_as(OperatorAuth::Token(&admin), "alice", "Alice")
            .unwrap();
        store
            .create_device_as(
                OperatorAuth::Token(&admin),
                "dev-a",
                "alice",
                10,
                None,
                None,
            )
            .unwrap();
        store
            .create_device_as(
                OperatorAuth::Token(&admin),
                "dev-b",
                "alice",
                20,
                None,
                None,
            )
            .unwrap();
        let now: i64 = store
            .0
            .query_row("SELECT unixepoch()", [], |r| r.get(0))
            .unwrap();
        store
            .0
            .execute_batch(&format!(
                "INSERT INTO certificates VALUES ('cert-a','ca',X'01','alice','dev-a',{},{}),
                                                  ('cert-b','ca',X'02','alice','dev-b',{},{}),
                                                  ('cert-active','ca',X'03','alice','dev-a',{},{});
                 INSERT INTO certificate_fingerprints VALUES ('cert-a',randomblob(32)),('cert-b',randomblob(32)),('cert-active',randomblob(32));
                 INSERT INTO certificate_revocations VALUES ('cert-a','admin-1','lost',{});",
                now - 1000,
                now + 1000,
                now - 1000,
                now + 1000,
                now - 1000,
                now + 1000,
                now - 100,
            ))
            .unwrap();

        let ack_input = ObservationInput {
            cert_id: "cert-a",
            device_id: "dev-a",
            nas_id: Some("nas-1"),
            grant_id: None,
            kind: ObservationKind::DisconnectReply,
            outcome: ObservationOutcome::Ack,
            transport: Some("udp"),
            source: "rb4011-lab",
            detail: Some("Disconnect-ACK received"),
            observed_at: Some(now - 10),
        };

        // Viewer denied.
        assert_eq!(
            store.record_enforcement_observation_as(OperatorAuth::Token(&viewer), &ack_input),
            Err(ConsoleError::Forbidden)
        );
        // Reject mismatched kind/outcome (protocol ACK cannot be recorded as IPv4 traffic loss).
        assert_eq!(
            store.record_enforcement_observation_as(
                OperatorAuth::Token(&admin),
                &ObservationInput {
                    kind: ObservationKind::EndpointIpv4Probe,
                    outcome: ObservationOutcome::Ack,
                    ..ack_input
                }
            ),
            Err(ConsoleError::Invalid)
        );
        // Reject disconnect_reply without transport unless outcome is unknown.
        assert_eq!(
            store.record_enforcement_observation_as(
                OperatorAuth::Token(&admin),
                &ObservationInput {
                    transport: None,
                    ..ack_input
                }
            ),
            Err(ConsoleError::Invalid)
        );
        // Reject pre-revocation observation.
        assert_eq!(
            store.record_enforcement_observation_as(
                OperatorAuth::Token(&admin),
                &ObservationInput {
                    observed_at: Some(now - 500),
                    ..ack_input
                }
            ),
            Err(ConsoleError::Conflict)
        );
        // Reject unrevoked cert or mismatched device.
        assert_eq!(
            store.record_enforcement_observation_as(
                OperatorAuth::Token(&admin),
                &ObservationInput {
                    cert_id: "cert-active",
                    ..ack_input
                }
            ),
            Err(ConsoleError::Conflict)
        );
        assert_eq!(
            store.record_enforcement_observation_as(
                OperatorAuth::Token(&admin),
                &ObservationInput {
                    device_id: "dev-b",
                    ..ack_input
                }
            ),
            Err(ConsoleError::Conflict)
        );

        // Audit failure rolls back observation atomically.
        store
            .0
            .execute_batch(
                "CREATE TRIGGER fail_obs_audit BEFORE INSERT ON audit_logs
                 WHEN NEW.action='enforcement_observed'
                 BEGIN SELECT RAISE(ABORT, 'audit failure'); END;",
            )
            .unwrap();
        assert!(
            store
                .record_enforcement_observation_as(OperatorAuth::Token(&admin), &ack_input)
                .is_err()
        );
        assert_eq!(
            store
                .0
                .query_row("SELECT count(*) FROM enforcement_observations", [], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap(),
            0
        );
        store.0.execute("DROP TRIGGER fail_obs_audit", []).unwrap();

        // Recording Disconnect-ACK leaves NAS removal, IPv4, and IPv6 strictly None (unknown).
        let rec = store
            .record_enforcement_observation_as(OperatorAuth::Token(&admin), &ack_input)
            .unwrap();
        assert_eq!(rec.outcome, ObservationOutcome::Ack);
        let summary = store
            .enforcement_summary_for_device(OperatorAuth::Token(&viewer), "dev-a")
            .unwrap();
        assert!(summary.disconnect_reply.is_some());
        assert!(summary.nas_session_removal.is_none());
        assert!(summary.endpoint_ipv4_probe.is_none());
        assert!(summary.endpoint_ipv6_probe.is_none());

        // Recording IPv4 probe blocked leaves IPv6 independently unknown.
        store
            .record_enforcement_observation_as(
                OperatorAuth::Token(&admin),
                &ObservationInput {
                    kind: ObservationKind::EndpointIpv4Probe,
                    outcome: ObservationOutcome::Blocked,
                    transport: None,
                    source: "probe-v4",
                    detail: None,
                    observed_at: Some(now - 5),
                    ..ack_input
                },
            )
            .unwrap();
        let summary = store
            .enforcement_summary_for_device(OperatorAuth::Token(&viewer), "dev-a")
            .unwrap();
        assert_eq!(
            summary.endpoint_ipv4_probe.as_ref().unwrap().outcome,
            ObservationOutcome::Blocked
        );
        assert!(summary.endpoint_ipv6_probe.is_none());

        // Append-only triggers block UPDATE and DELETE.
        assert!(
            store
                .0
                .execute(
                    "UPDATE enforcement_observations SET outcome='unknown' WHERE id=?1",
                    params![rec.id]
                )
                .is_err()
        );
        assert!(
            store
                .0
                .execute(
                    "DELETE FROM enforcement_observations WHERE id=?1",
                    params![rec.id]
                )
                .is_err()
        );

        let _ = Path::new("");
        let _ = std::fs::remove_dir_all(dir);
    }
}
