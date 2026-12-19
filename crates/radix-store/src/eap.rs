//! EAP authentication decisions. Transport code must verify proof of possession
//! and the certificate chain before constructing an identity.

use crate::Store;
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

struct Policy {
    cert_id: String,
    vlan: u16,
    version: i64,
}

type Decision<T> = std::result::Result<T, &'static str>;

fn policy(db: &Connection, identity: &Identity<'_>) -> Result<Decision<Policy>> {
    let decision = db
        .query_row(
            "SELECT cert_id, fingerprint, unixepoch()<not_before, unixepoch()>not_after,
                user_enabled, device_enabled, revoked, vlan_id, policy_version
         FROM eap_enrollments WHERE issuer_id=?1 AND serial=?2",
            params![identity.issuer_id, identity.serial],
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
                        vlan,
                        version: row.get(8)?,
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

fn insert_trace(db: &Connection, t: &EapTrace<'_>, decision: &str) -> Result<i64> {
    let count = db.execute(
        "INSERT INTO auth_traces(nas_id,family,identifier,decision,eap,framed_count,tls_version,tls_group,mode)
         VALUES (?1,?2,?3,?4,1,0,?5,?6,?7)",
        params![t.nas_id,t.family,t.identifier,decision,t.tls_version,t.tls_group,t.mode],
    )?;
    if count != 1 {
        return Err(rusqlite::Error::InvalidQuery);
    }
    Ok(db.last_insert_rowid())
}

impl Store {
    /// Record a challenge or a redacted rejection. Success requires a grant.
    pub fn eap_trace(&self, t: &EapTrace<'_>, decision: &str) -> Result<i64> {
        if decision != "challenge" && !decision.starts_with("reject_") {
            return Err(rusqlite::Error::InvalidQuery);
        }
        insert_trace(&self.0, t, decision)
    }

    /// Preliminary check before protected success. This never creates a grant.
    pub fn check_identity(&self, id: &Identity<'_>) -> Result<Decision<()>> {
        Ok(policy(&self.0, id)?.map(|_| ()))
    }

    /// Re-evaluate the credential under the same write lock that commits the
    /// grant and trace. A denial is returned for the caller to trace separately.
    pub fn admit(
        &mut self,
        t: &EapTrace<'_>,
        id: &Identity<'_>,
        grant_id: &str,
    ) -> Result<Decision<i64>> {
        if grant_id.is_empty() || grant_id.len() > 253 {
            return Err(rusqlite::Error::InvalidQuery);
        }
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let policy = match policy(&tx, id)? {
            Ok(policy) => policy,
            Err(reason) => return Ok(Err(reason)),
        };
        let trace_id = insert_trace(&tx, t, "accept")?;
        // Legacy grants use text IDs. Store the canonical decimal trace reference.
        let count = tx.execute(
            "INSERT INTO grants(id,nas_id,cert_id,trace_id,policy_version,vlan_id,issued_at)
             VALUES (?1,?2,?3,?4,?5,?6,unixepoch())",
            params![
                grant_id,
                t.nas_id,
                policy.cert_id,
                trace_id.to_string(),
                policy.version,
                policy.vlan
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
             WHERE g.nas_id=?1 AND g.id=?2 AND n.enabled AND t.decision='accept'
               AND CAST(t.id AS TEXT)=g.trace_id
               AND e.fingerprint IS NOT NULL AND e.user_enabled AND e.device_enabled
               AND NOT e.revoked AND unixepoch() BETWEEN e.not_before AND e.not_after
               AND e.policy_version=g.policy_version AND e.vlan_id=g.vlan_id",
            )?
            .exists(params![nas_id, grant_id])
    }
}
