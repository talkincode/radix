//! EAP authentication decisions. Transport code must verify proof of possession
//! and the certificate chain before constructing an identity.

use crate::{Store, Transport};
use radix_policy::{Credential, Deny, Enrollment, authorize};
use rusqlite::{Connection, OptionalExtension, Result, TransactionBehavior, params};

pub struct Identity<'a> {
    pub issuer_id: &'a str,
    /// Unsigned magnitude without DER sign padding.
    pub serial: &'a [u8],
    /// SHA-256 of the entire DER leaf.
    pub fingerprint: &'a [u8],
}

pub struct EapTrace<'a> {
    pub nas_id: &'a str,
    pub family: u8,
    pub identifier: u8,
    pub tls_version: Option<&'a str>,
    pub tls_group: Option<&'a str>,
    pub mode: &'a str,
}

/// The VLAN and policy revision used to construct a pending RADIUS reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicySnapshot {
    pub vlan: u16,
    pub version: i64,
}

struct Policy {
    cert_id: String,
    snapshot: PolicySnapshot,
}

type Decision<T> = std::result::Result<T, &'static str>;

fn policy_for_nas(
    db: &Connection,
    nas_id: Option<&str>,
    identity: &Identity<'_>,
) -> Result<Decision<Policy>> {
    let decision = db
        .query_row(
            "SELECT e.cert_id, e.fingerprint, unixepoch()<e.not_before, unixepoch()>e.not_after,
                e.user_enabled, e.device_enabled, e.revoked,
                COALESCE(np.vlan_id, e.vlan_id),
                COALESCE(np.policy_version, e.policy_version)
         FROM eap_enrollments e
         JOIN certificates c ON c.id = e.cert_id
         LEFT JOIN nas_device_policies np
           ON ?3 IS NOT NULL AND np.nas_id = ?3 AND np.device_id = c.device_id
         WHERE e.issuer_id=?1 AND e.serial=?2",
            params![identity.issuer_id, identity.serial, nas_id],
            |row| {
                let Some(pin) = row.get::<_, Option<Vec<u8>>>(1)? else {
                    return Ok(Err("reject_unregistered"));
                };
                if pin != identity.fingerprint {
                    return Ok(Err("reject_mismatched"));
                }
                if row.get(2)? {
                    return Ok(Err("reject_not_yet_valid"));
                }
                if row.get(3)? {
                    return Ok(Err("reject_expired"));
                }
                let credential = Credential {
                    issuer_id: identity.issuer_id,
                    serial: identity.serial,
                };
                let enrollment = Enrollment {
                    credential,
                    user_enabled: row.get(4)?,
                    device_enabled: row.get(5)?,
                    revoked: row.get(6)?,
                    vlan: row.get(7)?,
                };
                match authorize(credential, Some(&enrollment)) {
                    Ok(vlan) => Ok(Ok(Policy {
                        cert_id: row.get(0)?,
                        snapshot: PolicySnapshot {
                            vlan,
                            version: row.get(8)?,
                        },
                    })),
                    Err(reason) => Ok(Err(match reason {
                        Deny::Unregistered => "reject_unregistered",
                        Deny::Revoked => "reject_revoked",
                        Deny::Disabled => "reject_disabled",
                        Deny::NoMatchingPolicy => "reject_no_policy",
                    })),
                }
            },
        )
        .optional()?;
    Ok(decision.unwrap_or(Err("reject_unregistered")))
}

fn insert_trace(
    db: &Connection,
    t: &EapTrace<'_>,
    decision: &str,
    transport: Transport<'_>,
) -> Result<i64> {
    let (kind, version, group, mode) = transport.columns();
    let count = db.execute(
        "INSERT INTO auth_traces(nas_id,family,identifier,decision,eap,framed_count,tls_version,tls_group,mode,
            transport,transport_tls_version,transport_tls_group,transport_mode)
         VALUES (?1,?2,?3,?4,1,0,?5,?6,?7,?8,?9,?10,?11)",
        params![t.nas_id,t.family,t.identifier,decision,t.tls_version,t.tls_group,t.mode,
            kind,version,group,mode],
    )?;
    if count != 1 {
        return Err(rusqlite::Error::InvalidQuery);
    }
    Ok(db.last_insert_rowid())
}

impl Store {
    /// Record a challenge or a redacted rejection. Success requires a grant.
    pub fn eap_trace(&self, t: &EapTrace<'_>, decision: &str) -> Result<i64> {
        self.eap_trace_over(t, decision, Transport::Udp)
    }

    pub fn eap_trace_over(
        &self,
        t: &EapTrace<'_>,
        decision: &str,
        transport: Transport<'_>,
    ) -> Result<i64> {
        if decision != "challenge" && !decision.starts_with("reject_") {
            return Err(rusqlite::Error::InvalidQuery);
        }
        insert_trace(&self.0, t, decision, transport)
    }

    /// Preliminary check before protected success. This never creates a grant.
    pub fn check_identity(&self, id: &Identity<'_>) -> Result<Decision<()>> {
        Ok(self.policy_snapshot(id)?.map(|_| ()))
    }

    /// Select the attributes for a pending reply. Pass this snapshot to
    /// `admit_checked` before releasing the reply to the NAS.
    pub fn policy_snapshot(&self, id: &Identity<'_>) -> Result<Decision<PolicySnapshot>> {
        Ok(policy_for_nas(&self.0, None, id)?.map(|p| p.snapshot))
    }

    /// Select the attributes for a pending reply on a specific NAS, applying
    /// any per-NAS roaming VLAN override before falling back to device_policies.
    pub fn policy_snapshot_for_nas(
        &self,
        nas_id: &str,
        id: &Identity<'_>,
    ) -> Result<Decision<PolicySnapshot>> {
        Ok(policy_for_nas(&self.0, Some(nas_id), id)?.map(|p| p.snapshot))
    }

    /// Re-evaluate the credential under the same write lock that commits the
    /// grant and trace. A denial is returned for the caller to trace separately.
    pub fn admit(
        &mut self,
        t: &EapTrace<'_>,
        id: &Identity<'_>,
        grant_id: &str,
    ) -> Result<Decision<i64>> {
        self.commit_grant(t, id, grant_id, None, Transport::Udp)
    }

    /// Recheck enrollment and the exact policy used by the signed reply.
    /// Discard the pending response on any denial or storage error.
    pub fn admit_checked(
        &mut self,
        t: &EapTrace<'_>,
        id: &Identity<'_>,
        grant_id: &str,
        expected: PolicySnapshot,
    ) -> Result<Decision<i64>> {
        self.admit_checked_over(t, id, grant_id, expected, Transport::Udp)
    }

    pub fn admit_checked_over(
        &mut self,
        t: &EapTrace<'_>,
        id: &Identity<'_>,
        grant_id: &str,
        expected: PolicySnapshot,
        transport: Transport<'_>,
    ) -> Result<Decision<i64>> {
        self.commit_grant(t, id, grant_id, Some(expected), transport)
    }

    fn commit_grant(
        &mut self,
        t: &EapTrace<'_>,
        id: &Identity<'_>,
        grant_id: &str,
        expected: Option<PolicySnapshot>,
        transport: Transport<'_>,
    ) -> Result<Decision<i64>> {
        if grant_id.is_empty() || grant_id.len() > 253 {
            return Err(rusqlite::Error::InvalidQuery);
        }
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let policy = match policy_for_nas(&tx, Some(t.nas_id), id)? {
            Ok(policy) => policy,
            Err(reason) => return Ok(Err(reason)),
        };
        if expected.is_some_and(|snapshot| snapshot != policy.snapshot) {
            return Ok(Err("reject_policy_changed"));
        }
        let trace_id = insert_trace(&tx, t, "accept", transport)?;
        // Legacy grants use text IDs. Store the canonical decimal trace reference.
        let count = tx.execute(
            "INSERT INTO grants(id,nas_id,cert_id,trace_id,policy_version,vlan_id,issued_at)
             VALUES (?1,?2,?3,?4,?5,?6,unixepoch())",
            params![
                grant_id,
                t.nas_id,
                policy.cert_id,
                trace_id.to_string(),
                policy.snapshot.version,
                policy.snapshot.vlan
            ],
        )?;
        if count != 1 {
            return Err(rusqlite::Error::InvalidQuery);
        }
        tx.commit()?;
        Ok(Ok(trace_id))
    }

    /// Check all live enrollment and grant conditions before replaying success.
    /// A lookup failure must suppress the cached reply.
    pub fn grant_valid(&self, nas_id: &str, grant_id: &str) -> Result<bool> {
        self.0
            .prepare_cached(
                "SELECT 1 FROM grants g
             JOIN nas_devices n ON n.id=g.nas_id
             JOIN auth_traces t ON t.id=CAST(g.trace_id AS INTEGER) AND t.nas_id=g.nas_id
             JOIN eap_enrollments e ON e.cert_id=g.cert_id
             JOIN certificates c ON c.id=g.cert_id
             LEFT JOIN nas_device_policies np ON np.nas_id=g.nas_id AND np.device_id=c.device_id
             WHERE g.nas_id=?1 AND g.id=?2 AND n.enabled AND t.decision='accept'
               AND CAST(t.id AS TEXT)=g.trace_id
               AND e.fingerprint IS NOT NULL AND e.user_enabled AND e.device_enabled
               AND NOT e.revoked AND unixepoch() BETWEEN e.not_before AND e.not_after
               AND COALESCE(np.policy_version, e.policy_version)=g.policy_version
               AND COALESCE(np.vlan_id, e.vlan_id)=g.vlan_id
               AND NOT EXISTS (SELECT 1 FROM accounting_bindings b
                   WHERE b.grant_id=g.id AND b.closed_at IS NOT NULL)",
            )?
            .exists(params![nas_id, grant_id])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changed_vlan_or_revision_cancels_pending_reply_and_allows_fresh_retry() -> Result<()> {
        let mut db = Connection::open_in_memory()?;
        db.execute_batch(crate::MIGRATION_001)?;
        crate::migrate_v1(&mut db)?;
        crate::migrate_v2(&mut db)?;
        crate::migrate_v3(&mut db)?;
        crate::migrate_v16(&mut db)?;
        db.execute_batch(
            "INSERT INTO nas_devices VALUES ('nas',1);
             INSERT INTO users VALUES ('u','user','active');
             INSERT INTO devices VALUES ('d','u','active');
             INSERT INTO certificates VALUES ('c','ca',x'01','u','d',0,unixepoch()+3600);
             INSERT INTO certificate_fingerprints VALUES ('c',zeroblob(32));
             INSERT INTO device_policies VALUES ('d',10,1);",
        )?;
        let mut store = Store(db);
        let id = Identity {
            issuer_id: "ca",
            serial: &[1],
            fingerprint: &[0; 32],
        };
        let t = EapTrace {
            nas_id: "nas",
            family: 6,
            identifier: 12,
            tls_version: Some("TLS1.3"),
            tls_group: Some("X25519MLKEM768"),
            mode: "preferred",
        };
        let expected = store.policy_snapshot(&id)?.unwrap();
        assert_eq!(
            expected,
            PolicySnapshot {
                vlan: 10,
                version: 1
            }
        );

        // Change each field independently between reply construction and commit.
        for (vlan, version) in [(20, 1), (10, 2)] {
            store.0.execute(
                "UPDATE device_policies SET vlan_id=?1,policy_version=?2",
                [vlan, version],
            )?;
            assert_eq!(
                store.admit_checked(&t, &id, "g", expected)?,
                Err("reject_policy_changed")
            );
            assert!(
                !store
                    .0
                    .prepare("SELECT 1 FROM auth_traces WHERE decision='accept'")?
                    .exists([])?
            );
            assert!(!store.0.prepare("SELECT 1 FROM grants")?.exists([])?);
        }

        let fresh = store.policy_snapshot(&id)?.unwrap();
        let trace_id = store.admit_checked(&t, &id, "g", fresh)?.unwrap();
        assert!(store.0.prepare(
            "SELECT 1 FROM grants WHERE id='g' AND trace_id=?1 AND vlan_id=10 AND policy_version=2",
        )?.exists([trace_id.to_string()])?);

        store.0.execute(
            "INSERT INTO certificate_revocations VALUES ('c','admin','lost',unixepoch())",
            [],
        )?;
        assert_eq!(
            store.admit_checked(&t, &id, "other", fresh)?,
            Err("reject_revoked")
        );
        assert!(!store.grant_valid("nas", "g")?);
        Ok(())
    }
}
