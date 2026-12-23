//! Session ownership comes from a verified NAS, its session token and the
//! exact Class echoed from a grant. Address attributes are observations only.
use crate::{Store, Trace, Transport};
use rusqlite::{Connection, OptionalExtension, Result, Transaction, TransactionBehavior, params};
use std::net::IpAddr;

pub struct Accounting<'a> {
    /// Missing, malformed or ambiguous Class values are uncorrelated.
    pub grant_id: Option<&'a str>,
    pub addresses: &'a [(IpAddr, u8)],
}

fn expect_one(changed: usize) -> Result<()> {
    if changed == 1 {
        Ok(())
    } else {
        Err(rusqlite::Error::InvalidQuery)
    }
}

impl Store {
    /// Commit the verified trace and any session change together. A trace can
    /// be recorded without evidence to open, move or close a session.
    pub fn record_accounting(&mut self, trace: &Trace<'_>, event: &Accounting<'_>) -> Result<i64> {
        self.record_accounting_over(trace, event, Transport::Udp)
    }

    pub fn record_accounting_over(
        &mut self,
        trace: &Trace<'_>,
        event: &Accounting<'_>,
        transport: Transport<'_>,
    ) -> Result<i64> {
        self.record_accounting_with_binding(trace, event, transport)
            .map(|(id, _)| id)
    }

    /// Report whether this event opened a new binding in the committed transaction.
    pub fn record_accounting_with_binding(
        &mut self,
        trace: &Trace<'_>,
        event: &Accounting<'_>,
        transport: Transport<'_>,
    ) -> Result<(i64, bool)> {
        let Some(status @ (1..=3 | 7 | 8)) = trace.status else {
            return Err(rusqlite::Error::InvalidQuery);
        };
        // Share the same connection with record_over() and grant_valid(). The
        // exclusive mutable borrow of Store serializes this transaction.
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        let id = self.record_over(trace, transport)?;
        let opened = if let (Some(grant), Some(token), 1..=3) =
            (event.grant_id, trace.session_token, status)
        {
            let session: String = tx.query_row("SELECT lower(hex(?1))", [token], |r| r.get(0))?;
            self.apply_accounting(trace.nas_id, &session, grant, status, event.addresses)?
        } else {
            false
        };
        tx.commit()?;
        Ok((id, opened))
    }

    fn apply_accounting(
        &self,
        nas: &str,
        session: &str,
        grant: &str,
        status: u32,
        addresses: &[(IpAddr, u8)],
    ) -> Result<bool> {
        let db = &self.0;
        // An established grant cannot migrate to a different session token.
        let binding: Option<bool> = db
            .query_row(
                "SELECT acct_session_id=?3 AND closed_at IS NULL FROM accounting_bindings
                 WHERE nas_id=?1 AND grant_id=?2",
                [nas, grant, session],
                |r| r.get(0),
            )
            .optional()?;
        let opened = match binding {
            Some(false) => return Ok(false),
            Some(true) => {
                if status == 2 {
                    // Even after revocation the NAS can report the bound Stop.
                    return close(db, nas, session, grant).map(|()| false);
                }
                false
            }
            None => {
                // An Interim-Update alone cannot establish ownership.
                if status == 3 {
                    return Ok(false);
                }
                let accepted: Option<i64> = db
                    .query_row(
                        "SELECT t.id FROM grants g JOIN auth_traces t
                          ON t.id=CAST(g.trace_id AS INTEGER) AND CAST(t.id AS TEXT)=g.trace_id
                         WHERE g.nas_id=?1 AND g.id=?2 AND t.nas_id=?1 AND t.decision='accept'",
                        [nas, grant],
                        |r| r.get(0),
                    )
                    .optional()?;
                let Some(order) = accepted else {
                    return Ok(false);
                };
                // A Stop or a newer grant's Start can arrive before this
                // grant's first Start. Keep the superseded grant closed so
                // it cannot be replayed or rebound to another session.
                if status == 2
                    || db
                        .prepare_cached(
                            "SELECT 1 FROM accounting_bindings
                             WHERE nas_id=?1 AND acct_session_id=?2 AND accept_trace_id>?3",
                        )?
                        .exists(params![nas, session, order])?
                {
                    expect_one(db.execute(
                        "INSERT INTO accounting_bindings VALUES (?1,?2,?3,?4,unixepoch())",
                        params![grant, nas, session, order],
                    )?)?;
                    return Ok(false);
                }
                if !self.grant_valid(nas, grant)? || !open(db, nas, session, grant, order)? {
                    return Ok(false);
                }
                true
            }
        };
        observe(db, grant, addresses)?;
        Ok(opened)
    }
}

fn open(db: &Connection, nas: &str, session: &str, grant: &str, order: i64) -> Result<bool> {
    let owner: Option<(String, bool)> = db
        .query_row(
            "SELECT s.grant_id,b.grant_id IS NOT NULL FROM online_sessions s
             LEFT JOIN accounting_bindings b ON b.grant_id=s.grant_id AND b.nas_id=s.nas_id
               AND b.acct_session_id=s.acct_session_id AND b.closed_at IS NULL
             WHERE s.nas_id=?1 AND s.acct_session_id=?2",
            [nas, session],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if let Some((previous, verified)) = owner {
        if !verified {
            return Ok(false);
        }
        close(db, nas, session, &previous)?;
    }
    expect_one(db.execute(
        "INSERT INTO accounting_bindings VALUES (?1,?2,?3,?4,NULL)",
        params![grant, nas, session, order],
    )?)?;
    expect_one(db.execute(
        "INSERT INTO online_sessions(nas_id,acct_session_id,grant_id,started_at)
         VALUES (?1,?2,?3,unixepoch())",
        [nas, session, grant],
    )?)?;
    Ok(true)
}

fn close(db: &Connection, nas: &str, session: &str, grant: &str) -> Result<()> {
    expect_one(db.execute(
        "DELETE FROM online_sessions WHERE nas_id=?1 AND acct_session_id=?2 AND grant_id=?3",
        [nas, session, grant],
    )?)?;
    expect_one(db.execute(
        "UPDATE accounting_bindings SET closed_at=unixepoch() WHERE grant_id=?1 AND closed_at IS NULL",
        [grant],
    )?)?;
    db.execute(
        "UPDATE session_addresses SET expires_at=max(last_seen,unixepoch())
         WHERE grant_id=?1 AND source='accounting' AND expires_at IS NULL",
        [grant],
    )?;
    Ok(())
}

fn observe(db: &Connection, grant: &str, addresses: &[(IpAddr, u8)]) -> Result<()> {
    // NAS reports need not be complete snapshots. Absence never expires an
    // earlier address. Multiple grants may legitimately report the same IP.
    let mut update = db.prepare_cached(
        "UPDATE session_addresses SET last_seen=max(last_seen,unixepoch())
         WHERE grant_id=?1 AND family=?2 AND address=?3 AND prefix_len=?4
           AND source='accounting' AND expires_at IS NULL",
    )?;
    let mut insert = db.prepare_cached(
        "INSERT INTO session_addresses VALUES (?1,?2,?3,?4,'accounting',unixepoch(),unixepoch(),NULL)",
    )?;
    for &(ip, prefix) in addresses {
        let (family, address) = match ip {
            IpAddr::V4(v) => (4, v.octets().to_vec()),
            IpAddr::V6(v) => (6, v.octets().to_vec()),
        };
        let args = params![grant, family, address, prefix];
        if update.execute(args)? == 0 {
            expect_one(insert.execute(args)?)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn legacy() -> Result<Store> {
        let mut db = Connection::open_in_memory()?;
        db.execute_batch(crate::MIGRATION_001)?;
        crate::migrate_v1(&mut db)?;
        crate::migrate_v2(&mut db)?;
        db.execute_batch(
            "INSERT INTO nas_devices VALUES ('a',1),('b',1);
             INSERT INTO users VALUES ('u','user','active');
             INSERT INTO devices VALUES ('d','u','active');
             INSERT INTO certificates VALUES ('c','ca',x'01','u','d',0,unixepoch()+3600);
             INSERT INTO certificate_fingerprints VALUES ('c',zeroblob(32));
             INSERT INTO device_policies VALUES ('d',10,1);",
        )?;
        // Seed the v3 shape directly. The current writer requires v4 columns.
        for (nas_id, grant) in [("a", "old"), ("a", "first"), ("a", "next"), ("b", "other")] {
            db.execute(
                "INSERT INTO auth_traces(nas_id,family,identifier,decision,eap,framed_count,tls_version,tls_group,mode)
                 VALUES (?1,4,1,'accept',1,0,'TLS1.3','X25519','preferred')",
                [nas_id],
            )?;
            db.execute(
                "INSERT INTO grants VALUES (?1,?2,'c',?3,1,10,unixepoch())",
                params![grant, nas_id, db.last_insert_rowid().to_string()],
            )?;
        }
        Ok(Store(db))
    }

    fn fixture() -> Result<Store> {
        let mut store = legacy()?;
        crate::migrate_v3(&mut store.0)?;
        crate::migrate_v16(&mut store.0)?;
        Ok(store)
    }

    #[test]
    fn migration_retries_without_losing_a_legacy_owner() -> Result<()> {
        let mut store = legacy()?;
        store.0.execute_batch(
            "INSERT INTO online_sessions VALUES ('a',lower(hex(zeroblob(32))),'first',123);
             CREATE INDEX accounting_order ON grants(issued_at);",
        )?;
        assert!(crate::migrate_v3(&mut store.0).is_err());
        assert_eq!(
            store
                .0
                .query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))?,
            3
        );
        assert!(
            store
                .0
                .prepare("SELECT * FROM accounting_bindings")
                .is_err()
        );
        assert!(
            store
                .0
                .prepare("SELECT transport FROM auth_traces")
                .is_err()
        );
        assert_eq!(owners(&store)?, ["first"]);
        store.0.execute_batch("DROP INDEX accounting_order")?;
        crate::migrate_v3(&mut store.0)?;
        let retained: usize = store.0.query_row(
            "SELECT count(*) FROM auth_traces WHERE transport='udp'
                AND transport_tls_version IS NULL AND transport_tls_group IS NULL
                AND transport_mode IS NULL AND tls_group='X25519' AND mode='preferred'",
            [],
            |r| r.get(0),
        )?;
        assert_eq!(retained, 4);
        assert_eq!(owners(&store)?, ["first"]);
        record(&mut store, "a", "first", 0, 2, &[])?;
        assert!(owners(&store)?.is_empty());
        Ok(())
    }

    fn record(
        store: &mut Store,
        nas: &str,
        grant: &str,
        token: u8,
        status: u32,
        addresses: &[(IpAddr, u8)],
    ) -> Result<i64> {
        let t = Trace {
            nas_id: nas,
            family: 6,
            identifier: 2,
            eap: false,
            status: Some(status),
            session_token: Some([token; 32]),
            framed_count: addresses.len(),
        };
        store.record_accounting(
            &t,
            &Accounting {
                grant_id: Some(grant),
                addresses,
            },
        )
    }

    fn owners(store: &Store) -> Result<Vec<String>> {
        store
            .0
            .prepare("SELECT grant_id FROM online_sessions ORDER BY nas_id")?
            .query_map([], |row| row.get(0))?
            .collect()
    }

    #[test]
    fn grant_order_survives_late_start_stop_and_address_reuse() -> Result<()> {
        let mut store = fixture()?;
        let a = [
            ("192.0.2.1".parse().unwrap(), 32),
            ("2001:db8::1".parse().unwrap(), 128),
        ];
        record(&mut store, "a", "first", 1, 3, &a)?;
        record(&mut store, "b", "first", 1, 1, &a)?;
        assert!(owners(&store)?.is_empty());
        for _ in 0..2 {
            record(&mut store, "a", "first", 1, 1, &a)?;
        }
        record(&mut store, "a", "first", 2, 2, &[])?;
        record(
            &mut store,
            "a",
            "first",
            1,
            3,
            &[("2001:db8::2".parse().unwrap(), 128)],
        )?;
        record(&mut store, "b", "other", 1, 1, &a)?;
        assert_eq!(owners(&store)?, ["first", "other"]);
        record(&mut store, "a", "next", 1, 1, &a)?;
        for status in [1, 2, 3] {
            record(&mut store, "a", "first", 1, status, &a)?;
        }
        assert_eq!(owners(&store)?, ["next", "other"]);
        assert!(!store.grant_valid("a", "first")?);
        assert!(store.grant_valid("a", "next")?);
        let expired: usize = store.0.query_row(
            "SELECT count(*) FROM session_addresses
             WHERE grant_id='first' AND expires_at IS NOT NULL",
            [],
            |r| r.get(0),
        )?;
        assert_eq!(expired, 3);
        record(&mut store, "a", "next", 1, 2, &[])?;
        assert!(!store.grant_valid("a", "next")?);
        assert!(store.grant_valid("b", "other")?);
        for grant in ["old", "first", "next"] {
            record(&mut store, "a", grant, 1, 1, &a)?;
        }
        // The first Start for "old" arrived after the replacement's Stop.
        // It must no longer be usable for EAP replay or a different session.
        assert!(!store.grant_valid("a", "old")?);
        record(&mut store, "a", "old", 2, 1, &a)?;
        assert_eq!(owners(&store)?, ["other"]);
        Ok(())
    }

    #[test]
    fn failed_replacement_rolls_back_trace_owner_and_addresses() -> Result<()> {
        let mut store = fixture()?;
        let a = [("2001:db8::".parse().unwrap(), 64)];
        let id = record(&mut store, "a", "first", 1, 1, &a)?;
        store.0.execute_batch(
            "CREATE TRIGGER fail BEFORE INSERT ON session_addresses BEGIN SELECT RAISE(ABORT,'failure'); END;"
        )?;
        assert!(record(&mut store, "a", "next", 1, 1, &a).is_err());
        assert_eq!(owners(&store)?, ["first"]);
        assert!(
            store
                .0
                .prepare(
                    "SELECT 1 FROM session_addresses WHERE grant_id='first' AND expires_at IS NULL"
                )?
                .exists([])?
        );
        assert_eq!(
            store
                .0
                .query_row("SELECT max(id) FROM auth_traces", [], |r| r
                    .get::<_, i64>(0))?,
            id
        );
        store.0.execute_batch("DROP TRIGGER fail")?;
        record(&mut store, "a", "next", 1, 1, &a)?;
        assert_eq!(owners(&store)?, ["next"]);
        Ok(())
    }

    #[test]
    fn early_stop_and_revocation_prevent_reopen_without_losing_current_owner() -> Result<()> {
        let mut store = fixture()?;
        record(&mut store, "a", "first", 1, 2, &[])?;
        record(&mut store, "a", "first", 1, 1, &[])?;
        assert!(owners(&store)?.is_empty());
        record(&mut store, "a", "next", 1, 1, &[])?;
        store.0.execute_batch(
            "INSERT INTO certificate_revocations VALUES ('c','operator','lost',unixepoch())",
        )?;
        record(&mut store, "b", "other", 1, 1, &[])?;
        assert_eq!(owners(&store)?, ["next"]);
        record(&mut store, "a", "next", 1, 2, &[])?;
        assert!(owners(&store)?.is_empty());
        Ok(())
    }
}
