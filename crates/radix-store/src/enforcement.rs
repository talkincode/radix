//! Check pending revocation evidence without consuming work or changing sessions.
use crate::{RevokeError, Store};
use rusqlite::params;

/// An independently observed session. The token is the same opaque digest
/// used by accounting. Neither an address nor a user name establishes ownership.
pub struct SessionClaim<'a> {
    pub device_id: &'a str,
    pub nas_id: &'a str,
    pub grant_id: &'a str,
    pub session_token: &'a [u8; 32],
}

impl Store {
    /// Check one claim against a fresh, read-only snapshot. A positive result
    /// expires with the snapshot. A peer must still compare the full current
    /// owner at the point of removal. Never dispatch on a cached result.
    pub fn recheck_revoked_session(
        &self,
        operator: &[u8; 32],
        claim: &SessionClaim<'_>,
    ) -> Result<bool, RevokeError> {
        let tx = self.0.unchecked_transaction()?;
        crate::administrator(&tx, operator)?.ok_or(RevokeError::Forbidden)?;
        // Require the canonical Class format accepted by the accounting parser.
        if claim.grant_id.len() != 32
            || !claim
                .grant_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || [claim.device_id, claim.nas_id]
                .iter()
                .any(|id| id.trim().is_empty() || id.contains(char::is_control))
        {
            return Ok(false);
        }

        // Trace IDs order events even within a single second. Schema v8
        // retains Class on bindings but not on individual accounting traces.
        // Require one Start and no competing Start, Stop or NAS restart
        // since acceptance. An ambiguous retransmission suppresses eligibility.
        let eligible = tx.prepare(
            "SELECT 1 FROM grants g
             JOIN nas_devices n ON n.id=g.nas_id AND n.enabled=1
             JOIN certificates c ON c.id=g.cert_id
             JOIN certificate_fingerprints f ON f.cert_id=c.id
             JOIN devices d ON d.id=c.device_id AND d.user_id=c.user_id
             JOIN certificate_revocations r ON r.cert_id=c.id
             JOIN revocation_outbox o ON o.cert_id=r.cert_id AND o.queued_at=r.revoked_at
             JOIN audit_logs a ON a.action='certificate_revoked' AND a.target_id=r.cert_id
               AND a.actor=r.actor AND a.reason=r.reason AND a.created_at=r.revoked_at
             JOIN accounting_bindings b ON b.grant_id=g.id AND b.nas_id=g.nas_id
             JOIN online_sessions s ON s.grant_id=b.grant_id AND s.nas_id=b.nas_id
               AND s.acct_session_id=b.acct_session_id
             JOIN auth_traces t ON t.id=b.accept_trace_id AND t.nas_id=g.nas_id
               AND CAST(t.id AS TEXT)=g.trace_id
             WHERE d.id=?1 AND d.status='disabled' AND g.nas_id=?2 AND g.id=?3
               AND b.acct_session_id=lower(hex(?4)) AND b.closed_at IS NULL
               AND t.id>0 AND t.decision='accept' AND t.eap=1 AND t.session_token IS NULL
               AND length(t.tls_version)>0 AND length(t.tls_group)>0
               AND g.issued_at BETWEEN c.not_before AND c.not_after
               AND t.created_at<=g.issued_at AND s.started_at BETWEEN g.issued_at AND r.revoked_at
               AND r.revoked_at<=unixepoch()
               AND NOT EXISTS (
                   SELECT 1 FROM accounting_bindings newer
                   WHERE newer.nas_id=b.nas_id AND newer.acct_session_id=b.acct_session_id
                     AND newer.accept_trace_id>b.accept_trace_id)
               AND (
                   SELECT count(*)=1 AND max(e.acct_status=1 AND e.eap=0
                       AND e.session_token=?4 AND e.created_at BETWEEN g.issued_at AND s.started_at)
                   FROM auth_traces e
                   WHERE e.nas_id=t.nas_id AND e.id>t.id AND e.decision='accounting_recorded'
                     AND (e.acct_status IN (7,8)
                       OR (e.acct_status IN (1,2) AND (e.session_token=?4 OR e.session_token IS NULL))))",
        )?.exists(params![claim.device_id, claim.nas_id, claim.grant_id, claim.session_token])?;
        tx.commit()?;
        Ok(eligible)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Accounting, EapTrace, Identity, RevocationReason, Trace};
    use rusqlite::{Connection, Result};
    use sha2::{Digest, Sha256};

    const ADMIN: [u8; 32] = [1; 32];
    const TOKEN: [u8; 32] = [0xab; 32];
    const A: SessionClaim<'_> = SessionClaim {
        device_id: "a",
        nas_id: "nas",
        grant_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        session_token: &TOKEN,
    };
    const B: SessionClaim<'_> = SessionClaim {
        device_id: "b",
        grant_id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        ..A
    };

    fn fixture() -> Result<Store> {
        let mut db = Connection::open_in_memory()?;
        db.execute_batch(crate::MIGRATION_001)?;
        crate::migrate_v1(&mut db)?;
        crate::migrate_v2(&mut db)?;
        crate::migrate_v3(&mut db)?;
        crate::migrate_v4(&mut db)?;
        crate::migrate_v5(&mut db)?;
        crate::migrate_v6(&mut db)?;
        crate::migrate_v16(&mut db)?;
        db.execute_batch(
            "INSERT INTO nas_devices VALUES ('nas',1),('other',1);
             INSERT INTO users VALUES ('u','user','active');
             INSERT INTO devices VALUES ('a','u','active'),('b','u','active');
             INSERT INTO certificates VALUES
               ('ca','issuer-a',x'01','u','a',0,unixepoch()+3600),
               ('cb','issuer-b',x'01','u','b',0,unixepoch()+3600);
             INSERT INTO device_policies VALUES ('a',10,1),('b',10,1);",
        )?;
        db.execute(
            "INSERT INTO certificate_fingerprints VALUES ('ca',zeroblob(32)),('cb',?1)",
            [[1_u8; 32]],
        )?;
        for (actor, token, role, enabled) in [
            ("operator", ADMIN, "admin", true),
            ("reader", [2; 32], "viewer", true),
            ("former", [3; 32], "admin", false),
        ] {
            db.execute(
                "INSERT INTO local_operators VALUES (?1,?2,?3,?4)",
                params![actor, &Sha256::digest(token)[..], role, enabled],
            )?;
        }
        let mut store = Store(db);
        for (grant, issuer, pin) in [(A.grant_id, "issuer-a", 0), (B.grant_id, "issuer-b", 1)] {
            store
                .admit(
                    &EapTrace {
                        nas_id: A.nas_id,
                        family: 6,
                        identifier: 1,
                        tls_version: Some("TLS1.3"),
                        tls_group: Some("X25519"),
                        mode: "preferred",
                    },
                    &Identity {
                        issuer_id: issuer,
                        serial: &[1],
                        fingerprint: &[pin; 32],
                    },
                    grant,
                )?
                .unwrap();
        }
        event(&mut store, "nas", TOKEN, 1, Some(A.grant_id))?;
        assert!(!store.recheck_revoked_session(&ADMIN, &A).unwrap());
        store
            .revoke_device(&ADMIN, "a", RevocationReason::Lost)
            .unwrap();
        assert!(store.recheck_revoked_session(&ADMIN, &A).unwrap());
        Ok(store)
    }

    fn event(
        store: &mut Store,
        nas_id: &str,
        token: [u8; 32],
        status: u32,
        grant_id: Option<&str>,
    ) -> Result<i64> {
        store.record_accounting(
            &Trace {
                nas_id,
                family: 4,
                identifier: 2,
                eap: false,
                status: Some(status),
                session_token: (status <= 3).then_some(token),
                framed_count: 0,
            },
            &Accounting {
                grant_id,
                addresses: &[],
            },
        )
    }

    #[test]
    fn exact_claim_is_read_only_and_permissions_precede_lookup() -> Result<()> {
        let store = fixture()?;
        store.0.execute_batch("PRAGMA query_only=ON")?;
        for wrong in [
            SessionClaim {
                nas_id: "other",
                ..A
            },
            SessionClaim {
                grant_id: B.grant_id,
                ..A
            },
            SessionClaim {
                device_id: "b",
                ..A
            },
            SessionClaim {
                session_token: &[4; 32],
                ..A
            },
        ] {
            assert_eq!(store.recheck_revoked_session(&ADMIN, &wrong), Ok(false));
        }
        assert_eq!(store.recheck_revoked_session(&ADMIN, &A), Ok(true));
        store
            .0
            .execute_batch("PRAGMA query_only=OFF; DROP TABLE revocation_outbox")?;
        for denied in [[2; 32], [3; 32], [4; 32]] {
            assert_eq!(
                store.recheck_revoked_session(&denied, &A),
                Err(RevokeError::Forbidden)
            );
        }
        assert_eq!(
            store.recheck_revoked_session(&ADMIN, &A),
            Err(RevokeError::Storage)
        );
        Ok(())
    }

    #[test]
    fn ambiguous_events_invalidate_only_the_matching_session_or_nas() -> Result<()> {
        for status in [1, 2, 7, 8] {
            let mut store = fixture()?;
            event(&mut store, "other", TOKEN, status, None)?;
            event(&mut store, "nas", [5; 32], 1, None)?;
            event(&mut store, "nas", [5; 32], 2, None)?;
            event(&mut store, "nas", TOKEN, 3, Some(A.grant_id))?;
            assert_eq!(store.recheck_revoked_session(&ADMIN, &A), Ok(true));
            event(&mut store, "nas", TOKEN, status, None)?;
            assert_eq!(store.recheck_revoked_session(&ADMIN, &A), Ok(false));
        }
        Ok(())
    }

    #[test]
    fn immediate_reuse_and_delayed_stop_preserve_the_other_device() -> Result<()> {
        for stop_first in [false, true] {
            let mut store = fixture()?;
            if stop_first {
                event(&mut store, "nas", TOKEN, 2, Some(A.grant_id))?;
            }
            event(&mut store, "nas", TOKEN, 1, Some(B.grant_id))?;
            assert_eq!(store.recheck_revoked_session(&ADMIN, &A), Ok(false));
            event(&mut store, "nas", TOKEN, 2, Some(A.grant_id))?;
            event(&mut store, "nas", TOKEN, 1, Some(A.grant_id))?;
            for claim in [A, B] {
                assert_eq!(store.recheck_revoked_session(&ADMIN, &claim), Ok(false));
            }
            assert!(store.grant_valid("nas", B.grant_id)?);
            assert!(
                store
                    .0
                    .prepare("SELECT 1 FROM online_sessions WHERE grant_id=?1")?
                    .exists([B.grant_id])?
            );
        }
        Ok(())
    }

    #[test]
    fn missing_or_inconsistent_evidence_blocks_a_still_open_session() -> Result<()> {
        for change in [
            "DELETE FROM revocation_outbox",
            "UPDATE revocation_outbox SET queued_at=queued_at+1",
            "DELETE FROM audit_logs WHERE action='certificate_revoked'",
            "UPDATE devices SET status='active'",
            "UPDATE nas_devices SET enabled=0",
            "UPDATE auth_traces SET decision='challenge' WHERE decision='accept'",
            "UPDATE accounting_bindings SET accept_trace_id=2",
            "UPDATE accounting_bindings SET closed_at=unixepoch()",
            "UPDATE online_sessions SET acct_session_id=upper(acct_session_id)",
            "DELETE FROM auth_traces WHERE acct_status=1",
            "INSERT INTO accounting_bindings SELECT g.id,g.nas_id,s.acct_session_id,2,unixepoch()
                FROM grants g,online_sessions s WHERE g.cert_id='cb'",
            "DROP TRIGGER fixed_grant; UPDATE grants SET trace_id='01' WHERE cert_id='ca'",
        ] {
            let store = fixture()?;
            store.0.execute_batch(change)?;
            assert_eq!(
                store.recheck_revoked_session(&ADMIN, &A),
                Ok(false),
                "{change}"
            );
        }
        Ok(())
    }
}
