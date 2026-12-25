use super::*;

fn setup() -> Connection {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(MIGRATION_001).unwrap();
    db.execute_batch(
        "
        INSERT INTO nas_devices VALUES ('n','2001:db8::1',1);
        INSERT INTO users VALUES ('u','user','active');
        INSERT INTO devices VALUES ('d','u','active');
        INSERT INTO certificates VALUES ('c','ca',x'01','u','d',0,100);
        INSERT INTO grants VALUES ('g','n','c','42',1,10,5);
        INSERT INTO online_sessions VALUES ('n','s','g',5);
        INSERT INTO certificate_revocations VALUES ('c','operator','lost',7);
    ",
    )
    .unwrap();
    db
}

#[test]
fn upgrade_preserves_ownership_revocation_and_address_history() {
    let mut db = setup();
    migrate_v1(&mut db).unwrap();
    db.execute_batch(
        "
        INSERT INTO session_addresses VALUES
            ('g',6,zeroblob(16),64,'prefix',1,2,3),
            ('g',6,x'20010db8000000000000000000000001',128,'framed',2,4,NULL),
            ('g',4,x'c0000201',32,'framed',2,4,NULL);",
    )
    .unwrap();
    assert!(
        db.prepare(
            "SELECT 1 FROM online_sessions s JOIN session_addresses a ON s.grant_id=a.grant_id
      JOIN nas_endpoints n ON n.nas_id=s.nas_id WHERE n.family=6 AND length(n.address)=16
      GROUP BY s.grant_id HAVING count(*)=3"
        )
        .unwrap()
        .exists([])
        .unwrap()
    );
    for sql in [
        "INSERT INTO session_addresses VALUES ('g',4,zeroblob(4),33,'framed',2,3,NULL)",
        "DELETE FROM nas_devices",
        "INSERT INTO grants VALUES ('g2','n','c','t2',1,20,9)",
    ] {
        assert!(
            matches!(db.execute(sql,[]).unwrap_err(),rusqlite::Error::SqliteFailure(e,_) if e.code==rusqlite::ErrorCode::ConstraintViolation)
        );
    }
    assert!(
        db.prepare("SELECT 1 FROM revocation_outbox WHERE cert_id='c'")
            .unwrap()
            .exists([])
            .unwrap()
    );
    migrate_v2(&mut db).unwrap();
    migrate_v3(&mut db).unwrap();
    migrate_v4(&mut db).unwrap();
    migrate_v5(&mut db).unwrap();
    migrate_v6(&mut db).unwrap();
    migrate_v7(&mut db).unwrap();
    let mut store = Store(db);
    let nas = |id: &str| Nas {
        id: id.to_string(),
        enabled: true,
        endpoints: vec!["::1".parse().unwrap()],
    };
    assert!(store.configure(&[nas("a"), nas("b")]).is_err());
    assert!(
        store
            .0
            .prepare("SELECT 1 FROM nas_endpoints WHERE nas_id='n' AND enabled=1")
            .unwrap()
            .exists([])
            .unwrap()
    );
    store.configure(&[nas("n")]).unwrap();
}

#[test]
fn invalid_or_ambiguous_legacy_rows_roll_back() {
    for bad in ["not-an-ip", "2001:db8:0:0::1", "fe80::1"] {
        let mut db = setup();
        db.execute("INSERT INTO nas_devices VALUES ('x',?1,1)", [bad])
            .unwrap();
        assert!(migrate_v1(&mut db).is_err());
        assert_eq!(
            db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            1
        );
        assert_eq!(
            db.query_row("SELECT count(address) FROM nas_devices", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            2
        );
    }
}

#[test]
fn trace_upgrade_rolls_back_then_preserves_old_rows() {
    let mut db = setup();
    migrate_v1(&mut db).unwrap();
    db.execute_batch(
        "INSERT INTO auth_traces(id,created_at,nas_id,family,identifier,decision,eap,acct_status,session_token,framed_count)
         VALUES (10,123,'n',4,3,'reject_unsupported',1,NULL,NULL,0),
                (11,124,'n',6,4,'accounting_recorded',0,1,zeroblob(32),2);
         CREATE TABLE eap_enrollments(id INTEGER);",
    ).unwrap();
    // The conflict occurs after the replacement table has been created.
    assert!(migrate_v2(&mut db).is_err());
    assert_eq!(
        db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        2
    );
    assert!(db.prepare("SELECT mode FROM auth_traces").is_err());
    db.execute_batch("DROP TABLE eap_enrollments").unwrap();
    migrate_v2(&mut db).unwrap();
    assert_eq!(
        db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        3
    );
    for query in [
        "SELECT 1 FROM auth_traces WHERE id=10 AND created_at=123 AND decision='reject_unsupported' AND mode IS NULL",
        "SELECT 1 FROM auth_traces WHERE id=11 AND session_token=zeroblob(32) AND acct_status=1 AND framed_count=2",
        "SELECT 1 FROM grants g JOIN certificate_revocations r ON r.cert_id=g.cert_id WHERE g.id='g' AND r.cert_id='c'",
    ] {
        assert!(db.prepare(query).unwrap().exists([]).unwrap());
    }
    assert!(
        !db.prepare("PRAGMA foreign_key_check")
            .unwrap()
            .exists([])
            .unwrap()
    );
}

fn lab_store() -> Store {
    let mut db = setup();
    migrate_v1(&mut db).unwrap();
    migrate_v2(&mut db).unwrap();
    migrate_v3(&mut db).unwrap();
    migrate_v16(&mut db).unwrap();
    db.execute_batch(
        "INSERT INTO certificates VALUES
           ('a','issuer-a',x'01','u','d',0,unixepoch()+3600),
           ('b','issuer-b',x'01','u','d',0,unixepoch()+3600);
         INSERT INTO certificate_fingerprints VALUES ('a',zeroblob(32)), ('b',randomblob(32));
         INSERT INTO device_policies VALUES ('d',10,7);",
    )
    .unwrap();
    Store(db)
}

fn identity() -> Identity<'static> {
    Identity {
        issuer_id: "issuer-a",
        serial: &[1],
        fingerprint: &[0; 32],
    }
}

fn eap_trace() -> EapTrace<'static> {
    EapTrace {
        nas_id: "n",
        family: 6,
        identifier: 12,
        tls_version: Some("1.3"),
        tls_group: Some("X25519MLKEM768"),
        mode: "preferred",
    }
}

#[test]
fn radsec_and_eap_evidence_stay_separate_and_commit_with_their_decisions() -> Result<()> {
    let mut store = lab_store();
    let eap = eap_trace();
    let peer = identity();
    let policy = store.policy_snapshot(&peer)?.unwrap();
    let radsec = Transport::RadSec {
        version: "TLS1.2",
        group: "X25519",
        mode: "disabled",
    };
    let missing_group = Transport::RadSec {
        version: "TLS1.2",
        group: "",
        mode: "disabled",
    };

    let challenge = store.eap_trace_over(&eap, "challenge", radsec)?;
    let reject = store.eap_trace_over(&eap, "reject_unregistered", radsec)?;
    assert!(
        store
            .admit_checked_over(&eap, &peer, "fresh", policy, missing_group)
            .is_err()
    );
    assert!(
        !store
            .0
            .prepare("SELECT 1 FROM grants WHERE id='fresh'")?
            .exists([])?
    );
    let accept = store
        .admit_checked_over(&eap, &peer, "fresh", policy, radsec)?
        .unwrap();
    let trace = Trace {
        nas_id: "n",
        family: 6,
        identifier: 7,
        eap: false,
        status: Some(1),
        session_token: Some([7; 32]),
        framed_count: 0,
    };
    let start = Accounting {
        grant_id: Some("fresh"),
        addresses: &[],
    };
    assert!(
        store
            .record_accounting_over(&trace, &start, missing_group)
            .is_err()
    );
    assert!(
        !store
            .0
            .prepare("SELECT 1 FROM online_sessions WHERE grant_id='fresh'")?
            .exists([])?
    );
    let accounting = store.record_accounting_over(&trace, &start, radsec)?;
    let unsupported = Trace {
        status: None,
        session_token: None,
        ..trace
    };
    let baseline = store.record_over(&unsupported, radsec)?;
    let udp = store.record(&unsupported)?;

    for id in [challenge, reject, accept, accounting, baseline] {
        assert!(
            store
                .0
                .prepare(
                    "SELECT 1 FROM auth_traces WHERE id=?1 AND transport='radsec'
             AND transport_tls_version='TLS1.2' AND transport_tls_group='X25519'
             AND transport_mode='disabled'
             AND ((eap=1 AND tls_version='1.3' AND tls_group='X25519MLKEM768' AND mode='preferred')
               OR (eap=0 AND tls_version IS NULL AND tls_group IS NULL AND mode IS NULL))",
                )?
                .exists([id])?
        );
    }
    assert!(store.0.prepare(
        "SELECT 1 FROM auth_traces WHERE id=?1 AND transport='udp'
          AND transport_tls_version IS NULL AND transport_tls_group IS NULL AND transport_mode IS NULL",
    )?.exists([udp])?);
    assert_eq!(
        store
            .0
            .query_row("SELECT count(*) FROM auth_traces", [], |row| row
                .get::<_, usize>(0))?,
        6
    );
    assert!(
        store
            .0
            .prepare("SELECT 1 FROM online_sessions WHERE grant_id='fresh'")?
            .exists([])?
    );
    Ok(())
}

#[test]
fn enrollment_is_explicit_and_scoped_to_the_issuer() {
    let store = lab_store();
    let check = |id: Identity<'_>| store.check_identity(&id).unwrap();
    assert_eq!(check(identity()), Ok(()));
    assert_eq!(
        check(Identity {
            issuer_id: "issuer-b",
            ..identity()
        }),
        Err("reject_mismatched")
    );
    assert_eq!(
        check(Identity {
            serial: &[2],
            ..identity()
        }),
        Err("reject_unregistered")
    );
    assert_eq!(
        check(Identity {
            issuer_id: "ca",
            ..identity()
        }),
        Err("reject_unregistered")
    );
    store.0.execute("DELETE FROM device_policies", []).unwrap();
    assert_eq!(check(identity()), Err("reject_no_policy"));
    store
        .0
        .execute("UPDATE users SET status='disabled'", [])
        .unwrap();
    assert_eq!(check(identity()), Err("reject_disabled"));
}

#[test]
fn failed_grant_rolls_back_accept_trace_and_rechecks_revocation() {
    let mut store = lab_store();
    let t = eap_trace();
    assert!(store.eap_trace(&t, "accept").is_err());
    let challenge = store.eap_trace(&t, "challenge").unwrap();
    assert!(challenge > 42); // Legacy grant already references this trace ID.
    assert!(store.admit(&t, &identity(), "g").is_err()); // Duplicate grant ID.
    assert!(
        !store
            .0
            .prepare("SELECT 1 FROM auth_traces WHERE decision='accept'")
            .unwrap()
            .exists([])
            .unwrap()
    );
    let success = store.admit(&t, &identity(), "new").unwrap().unwrap();
    assert!(success > challenge);
    assert!(store.0.prepare(
        "SELECT 1 FROM grants g JOIN auth_traces t ON t.id=g.trace_id
         WHERE g.id='new' AND g.cert_id='a' AND g.vlan_id=10 AND g.policy_version=7
           AND t.id=?1 AND t.decision='accept' AND t.mode='preferred' AND t.tls_group='X25519MLKEM768'",
    ).unwrap().exists([success]).unwrap());
    assert!(store.grant_valid("n", "new").unwrap());
    assert!(!store.grant_valid("other", "new").unwrap());
    assert!(store.check_identity(&identity()).unwrap().is_ok());
    store
        .0
        .execute(
            "INSERT INTO certificate_revocations VALUES ('a','admin','test',unixepoch())",
            [],
        )
        .unwrap();
    assert!(!store.grant_valid("n", "new").unwrap());
    let reason = store.admit(&t, &identity(), "again").unwrap().unwrap_err();
    assert_eq!(reason, "reject_revoked");
    store.eap_trace(&t, reason).unwrap();
    assert!(
        !store
            .0
            .prepare("SELECT 1 FROM grants WHERE id='again'")
            .unwrap()
            .exists([])
            .unwrap()
    );
}

#[test]
fn replay_requires_unchanged_policy_and_active_bindings() {
    let mut store = lab_store();
    store
        .admit(&eap_trace(), &identity(), "new")
        .unwrap()
        .unwrap();
    for change in [
        "UPDATE nas_devices SET enabled=0",
        "UPDATE users SET status='disabled'",
        "UPDATE devices SET status='disabled'",
        "UPDATE device_policies SET vlan_id=11",
        "UPDATE device_policies SET policy_version=8",
        "DELETE FROM device_policies",
    ] {
        store.0.execute_batch("SAVEPOINT test").unwrap();
        store.0.execute(change, []).unwrap();
        assert!(!store.grant_valid("n", "new").unwrap(), "{change}");
        store
            .0
            .execute_batch("ROLLBACK TO test; RELEASE test")
            .unwrap();
        assert!(store.grant_valid("n", "new").unwrap());
    }
}

#[test]
fn operator_upgrade_preserves_revocations_and_requires_explicit_provisioning() {
    let mut db = setup();
    migrate_v1(&mut db).unwrap();
    migrate_v2(&mut db).unwrap();
    migrate_v3(&mut db).unwrap();
    db.execute_batch("CREATE TABLE local_operators(legacy TEXT)")
        .unwrap();
    assert!(migrate_v4(&mut db).is_err());
    assert_eq!(
        db.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
            .unwrap(),
        4
    );
    db.execute_batch("DROP TABLE local_operators").unwrap();
    migrate_v4(&mut db).unwrap();
    assert_eq!(
        db.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
            .unwrap(),
        5
    );
    assert!(
        !db.prepare("SELECT 1 FROM local_operators")
            .unwrap()
            .exists([])
            .unwrap()
    );
    assert!(
        db.prepare(
            "SELECT 1 FROM certificate_revocations r JOIN revocation_outbox o
                        ON o.cert_id=r.cert_id WHERE r.cert_id='c' AND r.revoked_at=7"
        )
        .unwrap()
        .exists([])
        .unwrap()
    );
    for sql in [
        "INSERT INTO local_operators VALUES ('viewer',zeroblob(31),'viewer',1)",
        "INSERT INTO local_operators VALUES ('',zeroblob(32),'admin',1)",
        "INSERT INTO local_operators VALUES ('other',zeroblob(32),'owner',1)",
    ] {
        assert!(db.execute(sql, []).is_err());
    }
}

#[test]
fn local_administration_cannot_upgrade_or_create_the_service_database() {
    let root = std::env::temp_dir().join(format!("radix-admin-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    let path = root.join("lab.db");
    assert!(Store::open_existing(&path).is_err());
    assert!(!path.exists());
    Connection::open(&path)
        .unwrap()
        .execute_batch(MIGRATION_001)
        .unwrap();
    assert!(Store::open_existing(&path).is_err());
    let version = Connection::open(&path)
        .unwrap()
        .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
        .unwrap();
    assert_eq!(version, 1);
    drop(Store::open(&path).unwrap());
    drop(Store::open_existing(&path).unwrap());
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn failed_issuance_upgrade_preserves_v5_then_retries() -> Result<()> {
    let mut db = setup();
    migrate_v1(&mut db)?;
    migrate_v2(&mut db)?;
    migrate_v3(&mut db)?;
    migrate_v4(&mut db)?;
    db.execute_batch(
        "INSERT INTO local_operators VALUES ('viewer',zeroblob(32),'viewer',1);
         CREATE TABLE certificate_issuances(legacy TEXT);",
    )?;
    assert!(migrate_v5(&mut db).is_err());
    assert_eq!(
        db.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))?,
        5
    );
    assert!(db.prepare("SELECT 1 FROM enrollment_invitations").is_err());
    db.execute_batch("DROP TABLE certificate_issuances")?;
    migrate_v5(&mut db)?;
    assert_eq!(
        db.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))?,
        6
    );
    assert!(
        db.prepare("SELECT 1 FROM local_operators WHERE id='viewer' AND role='viewer'")?
            .exists([])?
    );
    assert!(db.prepare("SELECT 1 FROM certificate_revocations JOIN revocation_outbox USING(cert_id) WHERE cert_id='c'")?.exists([])?);
    Ok(())
}

#[test]
fn policy_upgrade_retries_and_keeps_only_provisioned_revisions() -> Result<()> {
    let mut db = lab_store().0;
    migrate_v4(&mut db)?;
    migrate_v5(&mut db)?;
    // Force a failure after the initial history has been populated.
    db.execute_batch(
        "CREATE TRIGGER keep_policy_history BEFORE DELETE ON device_policies
         BEGIN SELECT RAISE(ABORT, 'simulated name conflict'); END;",
    )?;
    assert!(migrate_v6(&mut db).is_err());
    assert_eq!(
        db.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))?,
        6
    );
    assert!(db.prepare("SELECT 1 FROM policy_history").is_err());
    db.execute_batch("DROP TRIGGER keep_policy_history;")?;
    migrate_v6(&mut db)?;
    assert_eq!(
        db.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))?,
        7
    );
    for sql in [
        "UPDATE policy_history SET vlan_id=20",
        "DELETE FROM policy_history",
        "INSERT OR REPLACE INTO policy_history VALUES ('d',7,20)",
    ] {
        assert!(db.execute(sql, []).is_err(), "{sql}");
    }
    // The legacy grant for version 1 does not create a rollback target.
    assert!(db.prepare(
        "SELECT 1 FROM policy_history h JOIN device_policies p USING(device_id,policy_version,vlan_id)
         WHERE h.device_id='d' AND h.policy_version=7 AND h.vlan_id=10
           AND (SELECT count(*) FROM policy_history)=1
           AND EXISTS (SELECT 1 FROM certificate_revocations JOIN revocation_outbox USING(cert_id)
                       WHERE cert_id='c' AND revoked_at=7)",
    )?.exists([])?);
    Ok(())
}

#[test]
fn tls_upgrade_rolls_back_then_preserves_policy_and_revocations() -> Result<()> {
    let mut db = lab_store().0;
    migrate_v4(&mut db)?;
    migrate_v5(&mut db)?;
    migrate_v6(&mut db)?;
    db.execute_batch(
        "CREATE TRIGGER keep_tls_approval BEFORE DELETE ON local_operators
         BEGIN SELECT RAISE(ABORT, 'simulated name conflict'); END;",
    )?;
    assert!(migrate_v7(&mut db).is_err());
    assert_eq!(
        db.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))?,
        7
    );
    assert!(db.prepare("SELECT 1 FROM tls_approvals").is_err());
    db.execute_batch("DROP TRIGGER keep_tls_approval")?;
    migrate_v7(&mut db)?;
    assert_eq!(
        db.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))?,
        8
    );
    assert!(
        db.prepare(
            "SELECT 1 FROM policy_history WHERE device_id='d' AND policy_version=7 AND vlan_id=10
         AND EXISTS (SELECT 1 FROM certificate_revocations JOIN revocation_outbox USING(cert_id)
                     WHERE cert_id='c' AND revoked_at=7)",
        )?
        .exists([])?
    );
    assert_eq!(Store(db).approved_tls()?, None);
    Ok(())
}

#[test]
fn approved_tls_service_upgrades_v8_only_with_matching_digest() -> Result<()> {
    use sha2::{Digest, Sha256};

    let root = std::env::temp_dir().join(format!("radix-tls-migration-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    let path = root.join("lab.db");
    let mut store = Store::open(&path)?;
    let token = [1; 32];
    let digest = [2; 32];
    store.0.execute(
        "INSERT INTO local_operators VALUES ('admin',?1,'admin',1)",
        [&Sha256::digest(token)[..]],
    )?;
    let approved = store.approve_tls(&token, 0, &digest).unwrap();
    store.0.execute_batch(
        "DROP INDEX trace_access_time;
         DROP VIEW eap_enrollments;
         DROP TRIGGER require_active_binding;
         DROP TABLE nas_policy_history;
         DROP TABLE nas_device_policies;
         DROP TABLE user_profiles;
         CREATE TRIGGER require_active_binding BEFORE INSERT ON grants WHEN NOT EXISTS (SELECT 1 FROM certificates c JOIN devices d ON d.id=c.device_id AND d.user_id=c.user_id JOIN users u ON u.id=c.user_id JOIN nas_devices n ON n.id=NEW.nas_id WHERE c.id=NEW.cert_id AND u.status='active' AND d.status='active' AND n.enabled=1 AND NEW.issued_at BETWEEN c.not_before AND c.not_after AND NOT EXISTS (SELECT 1 FROM certificate_revocations r WHERE r.cert_id=c.id)) BEGIN SELECT RAISE(ABORT, 'inactive enrollment or NAS'); END;
         DROP TABLE device_profiles;
         CREATE VIEW eap_enrollments AS SELECT c.id AS cert_id, c.issuer_id, c.serial, f.fingerprint, c.not_before, c.not_after, u.status='active' AS user_enabled, d.status='active' AS device_enabled, r.cert_id IS NOT NULL AS revoked, p.vlan_id, p.policy_version FROM certificates c JOIN users u ON u.id=c.user_id JOIN devices d ON d.id=c.device_id AND d.user_id=c.user_id LEFT JOIN certificate_fingerprints f ON f.cert_id=c.id LEFT JOIN certificate_revocations r ON r.cert_id=c.id LEFT JOIN device_policies p ON p.device_id=c.device_id;
         DROP TABLE operator_passkeys;
         DROP TABLE browser_operators;
         DROP TRIGGER keep_external_event;
         DROP TRIGGER fixed_external_event;
         DROP TABLE external_events;
         DROP TRIGGER keep_enforcement_observation;
         DROP TRIGGER fixed_enforcement_observation;
         DROP TABLE enforcement_observations;
         DROP TRIGGER fixed_invitation_recovery;
         ALTER TABLE enrollment_invitations DROP COLUMN recovery;
         PRAGMA user_version=8;",
    )?;
    drop(store);

    assert!(Store::open_existing(&path).is_err());
    assert!(Store::open_for_tls_service(&path, &[3; 32]).is_err());
    {
        let db = Connection::open(&path)?;
        assert_eq!(
            db.query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))?,
            8
        );
        assert!(db.prepare("SELECT * FROM browser_operators").is_err());
    }
    let upgraded = Store::open_for_tls_service(&path, &digest)?;
    assert_eq!(upgraded.approved_tls()?, Some(approved));
    assert!(upgraded.console_operator(&token).is_ok());
    assert_eq!(
        upgraded
            .0
            .query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))?,
        17
    );
    drop(upgraded);
    std::fs::remove_dir_all(root).unwrap();
    Ok(())
}

#[test]
fn approved_v9_migration_preserves_account_rights_and_credentials() -> Result<()> {
    use sha2::{Digest, Sha256};

    let root =
        std::env::temp_dir().join(format!("radix-operator-migration-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    let path = root.join("lab.db");
    let mut db = Connection::open(&path)?;
    db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;")?;
    db.execute_batch(MIGRATION_001)?;
    migrate_v1(&mut db)?;
    migrate_v2(&mut db)?;
    migrate_v3(&mut db)?;
    migrate_v4(&mut db)?;
    migrate_v5(&mut db)?;
    migrate_v6(&mut db)?;
    migrate_v7(&mut db)?;
    migrate_v8(&mut db)?;
    let token = [1; 32];
    db.execute(
        "INSERT INTO local_operators VALUES ('local-admin',?1,'admin',1)",
        [&Sha256::digest(token)[..]],
    )?;
    db.execute_batch(
        "INSERT INTO local_operators VALUES ('browser/viewer',randomblob(32),'viewer',1),
                                            ('browser/admin',randomblob(32),'admin',1);
         INSERT INTO browser_operators VALUES
           ('browser/viewer','viewer','$argon2id$fixture-password',zeroblob(16),9,0),
           ('browser/admin','admin','$argon2id$fixture-password',randomblob(16),11,0);
         INSERT INTO operator_passkeys VALUES (X'01','browser/admin','Lab key','{}',1);",
    )?;
    let mut store = Store(db);
    let digest = [2; 32];
    let approval = store.approve_tls(&token, 0, &digest).unwrap();
    drop(store);

    assert!(Store::open_existing(&path).is_err());
    assert!(Store::open_for_tls_service(&path, &[3; 32]).is_err());
    let store = Store::open_for_tls_service(&path, &digest)?;
    for (username, level, revision) in [
        ("viewer", OperatorLevel::Viewer, 9),
        ("admin", OperatorLevel::Admin, 11),
    ] {
        let login = store.operator_login(username).unwrap().unwrap();
        assert_eq!(login.account.access, OperatorAccess::standard(level));
        assert_eq!(login.account.revision, revision);
        assert_eq!(login.password_hash, "$argon2id$fixture-password");
    }
    assert_eq!(store.operator_passkeys("browser/admin").unwrap()[0].id, [1]);
    assert_eq!(store.approved_tls()?, Some(approval));
    drop(store);
    std::fs::remove_dir_all(root).unwrap();
    Ok(())
}

#[test]
fn v10_device_profile_migration_is_atomic_and_preserves_credentials() -> Result<()> {
    use sha2::{Digest, Sha256};

    let path = std::env::temp_dir().join(format!("radix-device-profile-{}.db", std::process::id()));
    let mut store = Store::open(&path)?;
    let token = [1; 32];
    let digest = [2; 32];
    store.0.execute(
        "INSERT INTO local_operators VALUES ('local-admin',?1,'admin',1)",
        [&Sha256::digest(token)[..]],
    )?;
    store.0.execute_batch(
        "INSERT INTO users VALUES ('u','lab-owner','active');
         INSERT INTO devices VALUES ('d','u','active');
         INSERT INTO local_operators VALUES ('browser/admin',randomblob(32),'admin',1);
         INSERT INTO browser_operators VALUES
           ('browser/admin','admin','$argon2id$fixture-password',zeroblob(16),11,0,'admin',31);
         INSERT INTO operator_passkeys VALUES (X'01','browser/admin','Lab key','{}',7);
         DROP VIEW eap_enrollments;
         DROP TRIGGER require_active_binding;
         DROP TABLE nas_policy_history;
         DROP TABLE nas_device_policies;
         DROP TABLE user_profiles;
         CREATE TRIGGER require_active_binding BEFORE INSERT ON grants WHEN NOT EXISTS (SELECT 1 FROM certificates c JOIN devices d ON d.id=c.device_id AND d.user_id=c.user_id JOIN users u ON u.id=c.user_id JOIN nas_devices n ON n.id=NEW.nas_id WHERE c.id=NEW.cert_id AND u.status='active' AND d.status='active' AND n.enabled=1 AND NEW.issued_at BETWEEN c.not_before AND c.not_after AND NOT EXISTS (SELECT 1 FROM certificate_revocations r WHERE r.cert_id=c.id)) BEGIN SELECT RAISE(ABORT, 'inactive enrollment or NAS'); END;
         DROP TABLE device_profiles;
         CREATE VIEW eap_enrollments AS SELECT c.id AS cert_id, c.issuer_id, c.serial, f.fingerprint, c.not_before, c.not_after, u.status='active' AS user_enabled, d.status='active' AS device_enabled, r.cert_id IS NOT NULL AS revoked, p.vlan_id, p.policy_version FROM certificates c JOIN users u ON u.id=c.user_id JOIN devices d ON d.id=c.device_id AND d.user_id=c.user_id LEFT JOIN certificate_fingerprints f ON f.cert_id=c.id LEFT JOIN certificate_revocations r ON r.cert_id=c.id LEFT JOIN device_policies p ON p.device_id=c.device_id;
         DROP INDEX trace_access_time;
         CREATE INDEX trace_access_time ON auth_traces(id);
         DROP TRIGGER keep_external_event;
         DROP TRIGGER fixed_external_event;
         DROP TABLE external_events;
         DROP TRIGGER keep_enforcement_observation;
         DROP TRIGGER fixed_enforcement_observation;
         DROP TABLE enforcement_observations;
         DROP TRIGGER fixed_invitation_recovery;
         ALTER TABLE enrollment_invitations DROP COLUMN recovery;
         PRAGMA user_version=10;",
    )?;
    let approval = store.approve_tls(&token, 0, &digest).unwrap();
    drop(store);

    assert!(Store::open_for_tls_service(&path, &digest).is_err());
    {
        let db = Connection::open(&path)?;
        assert_eq!(
            db.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))?,
            10
        );
        assert!(db.prepare("SELECT 1 FROM device_profiles").is_err());
        db.execute_batch("DROP INDEX trace_access_time")?;
    }
    let store = Store::open_for_tls_service(&path, &digest)?;
    assert_eq!(store.approved_tls()?, Some(approval));
    let devices = store.console_devices(&token, None, Some("d"), 1).unwrap();
    assert_eq!(devices[0].display_name, None);
    assert_eq!(devices[0].profile_version, 0);
    let login = store.operator_login("admin").unwrap().unwrap();
    assert_eq!(login.account.revision, 11);
    assert_eq!(login.password_hash, "$argon2id$fixture-password");
    let keys = store.operator_passkeys("browser/admin").unwrap();
    assert_eq!(keys[0].id, [1]);
    assert_eq!(keys[0].label, "Lab key");
    assert_eq!(keys[0].created_at, 7);
    drop(store);
    std::fs::remove_file(path).unwrap();
    Ok(())
}

#[test]
fn v11_recovery_migration_is_atomic_and_preserves_credentials() -> Result<()> {
    use sha2::{Digest, Sha256};

    let path = std::env::temp_dir().join(format!(
        "radix-recovery-migration-{}.db",
        std::process::id()
    ));
    let mut store = Store::open(&path)?;
    let token = [1; 32];
    let digest = [2; 32];
    store.0.execute(
        "INSERT INTO local_operators VALUES ('local-admin',?1,'admin',1)",
        [&Sha256::digest(token)[..]],
    )?;
    store.0.execute_batch(
        "INSERT INTO users VALUES ('u','lab-owner','active');
         INSERT INTO devices VALUES ('d','u','active');
         INSERT INTO device_policies VALUES ('d',10,1);
         INSERT INTO policy_history VALUES ('d',1,10);",
    )?;
    let approval = store.approve_tls(&token, 0, &digest).unwrap();
    store.0.execute_batch(
        "CREATE TABLE old_invitations (
            token_hash BLOB PRIMARY KEY CHECK (length(token_hash)=32),
            csr_hash BLOB NOT NULL CHECK (length(csr_hash)=32),
            device_id TEXT NOT NULL,
            user_id TEXT NOT NULL,
            actor TEXT NOT NULL REFERENCES local_operators(id),
            renewal INTEGER NOT NULL CHECK (renewal IN (0,1)),
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL CHECK (expires_at-created_at BETWEEN 1 AND 3600),
            FOREIGN KEY (device_id,user_id) REFERENCES devices(id,user_id),
            UNIQUE (token_hash,csr_hash)
         ) STRICT;
         DROP VIEW eap_enrollments;
         DROP TRIGGER require_active_binding;
         DROP TABLE nas_policy_history;
         DROP TABLE nas_device_policies;
         DROP TABLE user_profiles;
         CREATE TRIGGER require_active_binding BEFORE INSERT ON grants WHEN NOT EXISTS (SELECT 1 FROM certificates c JOIN devices d ON d.id=c.device_id AND d.user_id=c.user_id JOIN users u ON u.id=c.user_id JOIN nas_devices n ON n.id=NEW.nas_id WHERE c.id=NEW.cert_id AND u.status='active' AND d.status='active' AND n.enabled=1 AND NEW.issued_at BETWEEN c.not_before AND c.not_after AND NOT EXISTS (SELECT 1 FROM certificate_revocations r WHERE r.cert_id=c.id)) BEGIN SELECT RAISE(ABORT, 'inactive enrollment or NAS'); END;
         CREATE VIEW eap_enrollments AS SELECT c.id AS cert_id, c.issuer_id, c.serial, f.fingerprint, c.not_before, c.not_after, u.status='active' AS user_enabled, d.status='active' AS device_enabled, r.cert_id IS NOT NULL AS revoked, p.vlan_id, p.policy_version FROM certificates c JOIN users u ON u.id=c.user_id JOIN devices d ON d.id=c.device_id AND d.user_id=c.user_id LEFT JOIN certificate_fingerprints f ON f.cert_id=c.id LEFT JOIN certificate_revocations r ON r.cert_id=c.id LEFT JOIN device_policies p ON p.device_id=c.device_id;
         DROP TRIGGER keep_external_event;
         DROP TRIGGER fixed_external_event;
         DROP TABLE external_events;
         DROP TRIGGER keep_enforcement_observation;
         DROP TRIGGER fixed_enforcement_observation;
         DROP TABLE enforcement_observations;
         DROP TRIGGER check_issuance_csr;
         DROP TRIGGER fixed_invitation_recovery;
         DROP TABLE enrollment_invitations;
         ALTER TABLE old_invitations RENAME TO enrollment_invitations;
         PRAGMA user_version=11;",
    )?;
    drop(store);

    let store = Store::open_for_tls_service(&path, &digest)?;
    assert_eq!(store.approved_tls()?, Some(approval));
    assert_eq!(
        store
            .0
            .query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))?,
        17
    );
    drop(store);
    std::fs::remove_file(path).unwrap();
    Ok(())
}

#[test]
fn v12_enforcement_observation_migration_is_atomic_and_preserves_credentials() -> Result<()> {
    use sha2::{Digest, Sha256};

    let path = std::env::temp_dir().join(format!("radix-obs-migration-{}.db", std::process::id()));
    let mut store = Store::open(&path)?;
    let token = [1; 32];
    let digest = [2; 32];
    store.0.execute(
        "INSERT INTO local_operators VALUES ('local-admin',?1,'admin',1)",
        [&Sha256::digest(token)[..]],
    )?;
    store.0.execute_batch(
        "INSERT INTO users VALUES ('u','lab-owner','active');
         INSERT INTO devices VALUES ('d','u','active');
         INSERT INTO device_policies VALUES ('d',10,1);
         INSERT INTO policy_history VALUES ('d',1,10);",
    )?;
    let approval = store.approve_tls(&token, 0, &digest).unwrap();
    store.0.execute_batch(
        "DROP TABLE nas_policy_history;
         DROP TABLE nas_device_policies;
         DROP TABLE user_profiles;
         DROP TRIGGER keep_external_event;
         DROP TRIGGER fixed_external_event;
         DROP TABLE external_events;
         DROP TRIGGER keep_enforcement_observation;
         DROP TRIGGER fixed_enforcement_observation;
         DROP TABLE enforcement_observations;
         PRAGMA user_version=12;",
    )?;
    drop(store);

    let store = Store::open_for_tls_service(&path, &digest)?;
    assert_eq!(store.approved_tls()?, Some(approval));
    assert_eq!(
        store
            .0
            .query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))?,
        17
    );
    drop(store);
    std::fs::remove_file(path).unwrap();
    Ok(())
}

#[test]
fn device_reassignment_revokes_former_owner_and_allows_self_service_reenrollment() -> Result<()> {
    use sha2::{Digest, Sha256};

    let path = std::env::temp_dir().join(format!(
        "radix-reassign-self-enroll-{}.db",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let mut store = Store::open(&path)?;
    let admin = [1u8; 32];
    let viewer = [2u8; 32];
    store.0.execute(
        "INSERT INTO local_operators VALUES ('admin',?1,'admin',1),('viewer',?2,'viewer',1)",
        params![&Sha256::digest(admin)[..], &Sha256::digest(viewer)[..]],
    )?;
    store
        .create_user_as(OperatorAuth::Token(&admin), "alice", "Alice Lin")
        .unwrap();
    store
        .create_user_as(OperatorAuth::Token(&admin), "bob", "Bob Chen")
        .unwrap();
    store
        .create_device_as(
            OperatorAuth::Token(&admin),
            "laptop-1",
            "alice",
            10,
            Some("Shared Laptop"),
            Some("laptop"),
        )
        .unwrap();

    let ticket_a = [0x11u8; 32];
    assert_eq!(
        store.invite_ticket_as(
            OperatorAuth::Token(&viewer),
            "laptop-1",
            &ticket_a,
            600,
            false
        ),
        Err(EnrollmentError::Forbidden)
    );
    assert_eq!(
        store.reassign_device_as(OperatorAuth::Token(&viewer), "laptop-1", "bob"),
        Err(ConsoleError::Forbidden)
    );

    store
        .invite_ticket_as(
            OperatorAuth::Token(&admin),
            "laptop-1",
            &ticket_a,
            600,
            false,
        )
        .unwrap();
    let info = store.lookup_self_enrollment(&ticket_a).unwrap();
    assert_eq!(info.device_id, "laptop-1");
    assert_eq!(info.owner_username, "Alice Lin");
    assert_eq!(info.vlan, 10);

    let csr_1 = [0xAAu8; 32];
    let der_1 = vec![0x30; 48];
    let issued_1 = store
        .issue(&ticket_a, &csr_1, "issuer-a", None, || {
            Ok(IssuedCertificate {
                serial: vec![1],
                der: der_1.clone(),
                not_before: 0,
                not_after: i64::MAX,
            })
        })
        .unwrap();
    assert_eq!(issued_1, der_1);

    assert_eq!(
        store.lookup_self_enrollment(&ticket_a),
        Err(EnrollmentError::Forbidden)
    );
    let csr_2 = [0xBBu8; 32];
    assert_eq!(
        store.issue(&ticket_a, &csr_2, "issuer-a", None, || unreachable!()),
        Err(EnrollmentError::Forbidden)
    );
    assert_eq!(
        store
            .issue(&ticket_a, &csr_1, "issuer-a", None, || unreachable!())
            .unwrap(),
        der_1
    );

    let revoked_count = store
        .reassign_device_as(OperatorAuth::Token(&admin), "laptop-1", "bob")
        .unwrap();
    assert_eq!(revoked_count, 1);

    let hist_owner: String = store.0.query_row(
        "SELECT user_id FROM certificates WHERE device_id='laptop-1'",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(hist_owner, "alice");
    let dev = store
        .console_devices(OperatorAuth::Token(&admin), None, Some("laptop-1"), 10)
        .unwrap();
    assert_eq!(dev[0].owner_id, "bob");
    assert_eq!(dev[0].readiness, ConsoleReadiness::NoCertificate);

    let ticket_b = [0x22u8; 32];
    store
        .invite_ticket_as(
            OperatorAuth::Token(&admin),
            "laptop-1",
            &ticket_b,
            600,
            false,
        )
        .unwrap();
    let der_2 = vec![0x31; 48];
    let issued_2 = store
        .issue(&ticket_b, &csr_2, "issuer-a", None, || {
            Ok(IssuedCertificate {
                serial: vec![2],
                der: der_2.clone(),
                not_before: 0,
                not_after: i64::MAX,
            })
        })
        .unwrap();
    assert_eq!(issued_2, der_2);

    let bob_devs = store
        .console_owner_devices_page(OperatorAuth::Token(&admin), "bob", ConsolePage::first(10))
        .unwrap();
    assert_eq!(bob_devs.data.len(), 1);
    assert_eq!(bob_devs.data[0].readiness, ConsoleReadiness::Ready);
    let alice_devs = store
        .console_owner_devices_page(OperatorAuth::Token(&admin), "alice", ConsolePage::first(10))
        .unwrap();
    assert!(alice_devs.data.is_empty());

    drop(store);
    let _ = std::fs::remove_file(&path);
    Ok(())
}

#[test]
fn user_profiles_enforce_guest_expiry_pii_redaction_and_rollback() -> Result<()> {
    use sha2::{Digest, Sha256};

    let path = std::env::temp_dir().join(format!("radix-user-profiles-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let mut store = Store::open(&path)?;
    let admin = [1u8; 32];
    let viewer = [2u8; 32];
    store.0.execute(
        "INSERT INTO local_operators VALUES ('admin',?1,'admin',1),('viewer',?2,'viewer',1)",
        params![&Sha256::digest(admin)[..], &Sha256::digest(viewer)[..]],
    )?;

    let now: i64 = store.0.query_row("SELECT unixepoch()", [], |r| r.get(0))?;
    let guest_exp = now + 3600;
    let secret_contact = "guest-phone-555-0199@example.com";

    // Reject control characters in department/contact.
    assert_eq!(
        store.create_user_with_profile_as(
            OperatorAuth::Token(&admin),
            "bad-guest",
            "Bad Guest",
            &UserProfileInput {
                kind: UserKind::Guest,
                department: Some("Lobby\nBad"),
                contact: Some(secret_contact),
                expires_at: Some(guest_exp),
            },
        ),
        Err(ConsoleError::Invalid)
    );

    // Create a time-bounded guest owner.
    store
        .create_user_with_profile_as(
            OperatorAuth::Token(&admin),
            "guest-1",
            "Guest Visitor",
            &UserProfileInput {
                kind: UserKind::Guest,
                department: Some("Partner Team"),
                contact: Some(secret_contact),
                expires_at: Some(guest_exp),
            },
        )
        .unwrap();

    // Viewer cannot mutate profile and receives redacted contact=None.
    assert_eq!(
        store.update_user_profile_as(
            OperatorAuth::Token(&viewer),
            "guest-1",
            1,
            &UserProfileInput {
                kind: UserKind::Employee,
                department: Some("R&D"),
                contact: None,
                expires_at: None,
            },
        ),
        Err(ConsoleError::Forbidden)
    );
    let viewer_view = store
        .console_user_detail(OperatorAuth::Token(&viewer), "guest-1")
        .unwrap()
        .unwrap();
    assert_eq!(viewer_view.kind, UserKind::Guest);
    assert_eq!(viewer_view.department.as_deref(), Some("Partner Team"));
    assert_eq!(viewer_view.contact, None);

    let admin_view = store
        .console_user_detail(OperatorAuth::Token(&admin), "guest-1")
        .unwrap()
        .unwrap();
    assert_eq!(admin_view.contact.as_deref(), Some(secret_contact));
    assert_eq!(admin_view.profile_version, 1);

    // Audit log must never contain raw contact PII.
    let audit_leak: i64 = store.0.query_row(
        "SELECT count(*) FROM audit_logs WHERE instr(reason, ?1) > 0",
        [secret_contact],
        |r| r.get(0),
    )?;
    assert_eq!(audit_leak, 0);

    // Stale expected_version fails with Conflict.
    assert_eq!(
        store.update_user_profile_as(
            OperatorAuth::Token(&admin),
            "guest-1",
            0,
            &UserProfileInput::default(),
        ),
        Err(ConsoleError::Conflict)
    );

    // Provision device and verify issuance clamps/enforces guest expiry.
    store
        .create_device_as(
            OperatorAuth::Token(&admin),
            "guest-laptop",
            "guest-1",
            99,
            Some("Visitor Laptop"),
            Some("laptop"),
        )
        .unwrap();
    let ticket = [0x55u8; 32];
    store
        .invite_ticket_as(
            OperatorAuth::Token(&admin),
            "guest-laptop",
            &ticket,
            600,
            false,
        )
        .unwrap();
    let info = store.lookup_self_enrollment(&ticket).unwrap();
    assert_eq!(info.owner_kind, UserKind::Guest);
    assert_eq!(info.owner_department.as_deref(), Some("Partner Team"));
    assert_eq!(info.owner_expires_at, Some(guest_exp));

    // Reject a certificate whose not_after exceeds guest expires_at.
    let csr = [0x66u8; 32];
    assert_eq!(
        store.issue_with_owner_cap(&ticket, &csr, "ca", None, |_| {
            Ok(IssuedCertificate {
                serial: vec![1],
                der: vec![0x30; 48],
                not_before: now - 10,
                not_after: guest_exp + 3600,
            })
        }),
        Err(EnrollmentError::Forbidden)
    );

    // Accept when clamped to guest expires_at.
    let leaf = store
        .issue_with_owner_cap(&ticket, &csr, "ca", None, |cap| {
            assert_eq!(cap, Some(guest_exp));
            Ok(IssuedCertificate {
                serial: vec![1],
                der: vec![0x30; 48],
                not_before: now - 10,
                not_after: cap.unwrap(),
            })
        })
        .unwrap();
    let ident = Identity {
        issuer_id: "ca",
        serial: &[1],
        fingerprint: &Sha256::digest(&leaf),
    };
    assert!(store.check_identity(&ident)?.is_ok());

    // After guest expires_at passes, EAP admission immediately denies the certificate.
    store
        .update_user_profile_as(
            OperatorAuth::Token(&admin),
            "guest-1",
            1,
            &UserProfileInput {
                kind: UserKind::Guest,
                department: Some("Partner Team"),
                contact: Some(secret_contact),
                expires_at: Some(now - 60),
            },
        )
        .unwrap();
    assert_eq!(store.check_identity(&ident)?, Err("reject_disabled"));
    let devs = store
        .console_devices(OperatorAuth::Token(&admin), None, Some("guest-laptop"), 1)
        .unwrap();
    assert!(!devs[0].owner_active);
    assert_eq!(devs[0].owner_kind, UserKind::Guest);

    // Audit failure rolls back profile update cleanly.
    store.0.execute_batch(
        "CREATE TEMP TRIGGER skip_up_audit BEFORE INSERT ON audit_logs
         WHEN NEW.action='user_profile_updated'
         BEGIN SELECT RAISE(IGNORE); END;",
    )?;
    assert_eq!(
        store.update_user_profile_as(
            OperatorAuth::Token(&admin),
            "guest-1",
            2,
            &UserProfileInput {
                kind: UserKind::Employee,
                department: Some("R&D"),
                contact: None,
                expires_at: None,
            },
        ),
        Err(ConsoleError::Storage)
    );
    store.0.execute_batch("DROP TRIGGER skip_up_audit")?;
    let still_guest = store
        .console_user_detail(OperatorAuth::Token(&admin), "guest-1")
        .unwrap()
        .unwrap();
    assert_eq!(still_guest.kind, UserKind::Guest);
    assert_eq!(still_guest.profile_version, 2);

    drop(store);
    let _ = std::fs::remove_file(&path);
    Ok(())
}

#[test]
fn v17_nas_policy_overrides_and_scoped_audit_search() -> rusqlite::Result<()> {
    use sha2::{Digest, Sha256};

    let path = std::env::temp_dir().join(format!("radix-v17-nas-policy-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let mut store = Store::open(&path)?;
    let admin = [0x11u8; 32];
    let viewer = [0x22u8; 32];
    store.0.execute(
        "INSERT INTO local_operators VALUES ('admin',?1,'admin',1),('viewer',?2,'viewer',1)",
        params![&Sha256::digest(admin)[..], &Sha256::digest(viewer)[..]],
    )?;
    store.configure(&[
        Nas {
            id: "hq".to_owned(),
            enabled: true,
            endpoints: vec!["127.0.0.1".parse().unwrap()],
        },
        Nas {
            id: "branch-a".to_owned(),
            enabled: true,
            endpoints: vec!["127.0.0.2".parse().unwrap()],
        },
        Nas {
            id: "branch-b".to_owned(),
            enabled: true,
            endpoints: vec!["::1".parse().unwrap()],
        },
    ])?;
    store.0.execute_batch(
        "INSERT INTO users VALUES ('u1','alice','active');
         INSERT INTO devices VALUES ('d1','u1','active');
         INSERT INTO certificates VALUES ('c1','ca',x'01','u1','d1',0,unixepoch()+3600);
         INSERT INTO certificate_fingerprints VALUES ('c1',zeroblob(32));
         INSERT INTO device_policies VALUES ('d1',20,1);",
    )?;

    let id = Identity {
        issuer_id: "ca",
        serial: &[1],
        fingerprint: &[0; 32],
    };
    // Default fallback before any per-NAS override.
    assert_eq!(
        store.policy_snapshot_for_nas("hq", &id)?,
        Ok(PolicySnapshot {
            vlan: 20,
            version: 1
        })
    );
    assert_eq!(
        store.policy_snapshot_for_nas("branch-a", &id)?,
        Ok(PolicySnapshot {
            vlan: 20,
            version: 1
        })
    );

    // Viewer cannot write per-NAS overrides; admin creates override for branch-a.
    assert_eq!(
        store.set_nas_policy_as(OperatorAuth::Token(&viewer), "branch-a", "d1", 0, 120),
        Err(PolicyError::Forbidden)
    );
    assert_eq!(
        store.set_nas_policy_as(OperatorAuth::Token(&admin), "branch-a", "d1", 0, 120),
        Ok(PolicySnapshot {
            vlan: 120,
            version: 1
        })
    );
    // Duplicate initial creation fails with Conflict.
    assert_eq!(
        store.set_nas_policy_as(OperatorAuth::Token(&admin), "branch-a", "d1", 0, 130),
        Err(PolicyError::Conflict)
    );
    // Unknown NAS or invalid VLAN rejected.
    assert_eq!(
        store.set_nas_policy_as(OperatorAuth::Token(&admin), "missing", "d1", 0, 120),
        Err(PolicyError::Conflict)
    );
    assert_eq!(
        store.set_nas_policy_as(OperatorAuth::Token(&admin), "branch-a", "d1", 1, 0),
        Err(PolicyError::Invalid)
    );

    // Roaming resolution: branch-a gets override 120, hq keeps default 20.
    let snap_a = store.policy_snapshot_for_nas("branch-a", &id)?.unwrap();
    let snap_hq = store.policy_snapshot_for_nas("hq", &id)?.unwrap();
    assert_eq!(snap_a.vlan, 120);
    assert_eq!(snap_hq.vlan, 20);

    // Audit failure rolls back NAS override update cleanly.
    store.0.execute_batch(
        "CREATE TEMP TRIGGER abort_nas_policy_audit BEFORE INSERT ON audit_logs
         WHEN NEW.action='nas_policy_set'
         BEGIN SELECT RAISE(ABORT, 'audit full'); END;",
    )?;
    assert_eq!(
        store.set_nas_policy_as(OperatorAuth::Token(&admin), "branch-a", "d1", 1, 140),
        Err(PolicyError::Storage)
    );
    store
        .0
        .execute_batch("DROP TRIGGER abort_nas_policy_audit")?;
    assert_eq!(
        store.nas_policy_for_device_as(OperatorAuth::Token(&viewer), "branch-a", "d1"),
        Ok(Some(PolicySnapshot {
            vlan: 120,
            version: 1
        }))
    );

    // Admit grants on branch-a and branch-b with overlapping IPv4 192.168.10.5.
    let trace_a = EapTrace {
        nas_id: "branch-a",
        family: 4,
        identifier: 1,
        tls_version: Some("TLS1.3"),
        tls_group: Some("X25519MLKEM768"),
        mode: "preferred",
    };
    let trace_b = EapTrace {
        nas_id: "branch-b",
        family: 4,
        identifier: 2,
        tls_version: Some("TLS1.3"),
        tls_group: Some("X25519MLKEM768"),
        mode: "preferred",
    };
    assert!(
        store
            .admit_checked_over(&trace_a, &id, "grant-a", snap_a, Transport::Udp)?
            .is_ok()
    );
    assert!(
        store
            .admit_checked_over(&trace_b, &id, "grant-b", snap_hq, Transport::Udp)?
            .is_ok()
    );
    assert!(store.grant_valid("branch-a", "grant-a")?);
    assert!(store.grant_valid("branch-b", "grant-b")?);

    // Updating branch-a override invalidates replay of grant-a while leaving grant-b valid.
    assert_eq!(
        store.set_nas_policy_as(OperatorAuth::Token(&admin), "branch-a", "d1", 1, 125),
        Ok(PolicySnapshot {
            vlan: 125,
            version: 2
        })
    );
    assert!(!store.grant_valid("branch-a", "grant-a")?);
    assert!(store.grant_valid("branch-b", "grant-b")?);

    // Default device_policies change remains unaffected by branch-a override grants.
    assert_eq!(
        store.change_policy_as(OperatorAuth::Token(&admin), "d1", 1, PolicyAction::Set(25)),
        Ok(PolicySnapshot {
            vlan: 25,
            version: 2
        })
    );

    // Record identical IPv4 192.168.10.5 on both branches and verify --nas scoping.
    store.0.execute_batch(
        "INSERT INTO session_addresses VALUES ('grant-a',4,x'c0a80a05',32,'acct',100,100,NULL);
         INSERT INTO session_addresses VALUES ('grant-b',4,x'c0a80a05',32,'acct',100,100,NULL);",
    )?;
    let filter: AuditFilter = "192.168.10.0/24".parse().unwrap();
    let both = store
        .audit_search_for_nas(&viewer, filter, None, 10)
        .unwrap();
    assert_eq!(both.len(), 2);
    let only_a = store
        .audit_search_for_nas(&viewer, filter, Some("branch-a"), 10)
        .unwrap();
    assert_eq!(only_a.len(), 1);
    assert_eq!(only_a[0].nas_id, "branch-a");
    assert_eq!(only_a[0].vlan, 120);
    let only_b = store
        .audit_search_for_nas(&viewer, filter, Some("branch-b"), 10)
        .unwrap();
    assert_eq!(only_b.len(), 1);
    assert_eq!(only_b[0].nas_id, "branch-b");
    assert_eq!(only_b[0].vlan, 20);
    assert_eq!(
        store.audit_search_for_nas(&viewer, filter, Some("bad nas"), 10),
        Err(AuditError::Invalid)
    );

    // Console readers page the same NAS-scoped history; administrators may read too.
    let window = |offset| ConsolePage { limit: 1, offset };
    let paged_all = store
        .audit_search_page_for_nas_as(OperatorAuth::Token(&admin), filter, None, window(0))
        .unwrap();
    assert_eq!(paged_all.data.len(), 1);
    assert!(paged_all.has_next);
    let paged_b = store
        .audit_search_page_for_nas_as(
            OperatorAuth::Token(&viewer),
            filter,
            Some("branch-b"),
            window(0),
        )
        .unwrap();
    assert_eq!(paged_b.data.len(), 1);
    assert_eq!(paged_b.data[0].nas_id, "branch-b");
    assert!(!paged_b.has_next);
    assert_eq!(
        store.audit_search_page_for_nas_as(
            OperatorAuth::Token(&viewer),
            filter,
            Some("branch-b"),
            window(1)
        ),
        Ok(Paged {
            data: Vec::new(),
            has_next: false
        })
    );
    assert_eq!(
        store.audit_search_page_for_nas_as(
            OperatorAuth::Token(&viewer),
            filter,
            Some(""),
            window(0)
        ),
        Err(AuditError::Invalid)
    );
    assert_eq!(
        store.audit_search_page_for_nas_as(
            OperatorAuth::Token(&[0x33; 32]),
            filter,
            Some("branch-a"),
            window(0)
        ),
        Err(AuditError::Forbidden)
    );

    // MCP viewers scope by NAS, while administrator and unknown tokens stay refused.
    let mcp_a = store
        .viewer_audit_search_for_nas(&viewer, filter, Some("branch-a"), 10)
        .unwrap();
    assert_eq!(mcp_a.len(), 1);
    assert_eq!(mcp_a[0].nas_id, "branch-a");
    assert_eq!(
        store
            .viewer_audit_search_for_nas(&viewer, filter, None, 10)
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        store.viewer_audit_search_for_nas(&admin, filter, Some("branch-a"), 10),
        Err(AuditError::Forbidden)
    );
    assert_eq!(
        store.viewer_audit_search_for_nas(&viewer, filter, Some("bad nas"), 10),
        Err(AuditError::Invalid)
    );

    // Clear per-NAS override: viewer denied, stale version rejected, audit failure rolls back,
    // valid clear restores global fallback, and re-creating advances monotonically past history.
    assert_eq!(
        store.clear_nas_policy(&viewer, "branch-a", "d1", 2),
        Err(PolicyError::Forbidden)
    );
    assert_eq!(
        store.clear_nas_policy(&admin, "branch-a", "d1", 0),
        Err(PolicyError::Invalid)
    );
    assert_eq!(
        store.clear_nas_policy(&admin, "bad nas", "d1", 2),
        Err(PolicyError::Invalid)
    );
    assert_eq!(
        store.clear_nas_policy(&admin, "branch-a", "d1", 1),
        Err(PolicyError::Conflict)
    );
    store.0.execute_batch(
        "CREATE TEMP TRIGGER abort_nas_clear_audit BEFORE INSERT ON audit_logs
         WHEN NEW.action='nas_policy_cleared'
         BEGIN SELECT RAISE(ABORT, 'audit full'); END;",
    )?;
    assert_eq!(
        store.clear_nas_policy(&admin, "branch-a", "d1", 2),
        Err(PolicyError::Storage)
    );
    store
        .0
        .execute_batch("DROP TRIGGER abort_nas_clear_audit")?;
    assert_eq!(
        store.nas_policy_for_device(&viewer, "branch-a", "d1"),
        Ok(Some(PolicySnapshot {
            vlan: 125,
            version: 2
        }))
    );
    assert_eq!(store.clear_nas_policy(&admin, "branch-a", "d1", 2), Ok(()));
    assert_eq!(
        store.nas_policy_for_device(&viewer, "branch-a", "d1"),
        Ok(None)
    );
    // Clearing a second time fails with Conflict; admission falls back to global VLAN 25.
    assert_eq!(
        store.clear_nas_policy(&admin, "branch-a", "d1", 2),
        Err(PolicyError::Conflict)
    );
    assert_eq!(
        store.policy_snapshot_for_nas("branch-a", &id)?,
        Ok(PolicySnapshot {
            vlan: 25,
            version: 2
        })
    );
    // Re-creating an override with expected_version=0 advances monotonically past history (v3).
    assert_eq!(
        store.set_nas_policy(&admin, "branch-a", "d1", 0, 150),
        Ok(PolicySnapshot {
            vlan: 150,
            version: 3
        })
    );

    drop(store);
    let _ = std::fs::remove_file(&path);
    Ok(())
}

#[test]
fn nas_policy_filter_and_history_states_across_set_update_clear_recreate() -> rusqlite::Result<()> {
    use crate::{NasPolicyHistoryEntry, NasPolicyHistoryState::*};
    use sha2::{Digest, Sha256};

    let path = std::env::temp_dir().join(format!(
        "radix-nas-policy-history-{}.db",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let mut store = Store::open(&path)?;
    let admin = [0x11u8; 32];
    let viewer = [0x22u8; 32];
    let stranger = [0x33u8; 32];
    store.0.execute(
        "INSERT INTO local_operators VALUES ('admin',?1,'admin',1),('viewer',?2,'viewer',1)",
        params![&Sha256::digest(admin)[..], &Sha256::digest(viewer)[..]],
    )?;
    // More than 100 registered NAS devices: the unfiltered list is truncated.
    let mut nas = vec![Nas {
        id: "branch-b".to_owned(),
        enabled: true,
        endpoints: vec!["::1".parse().unwrap()],
    }];
    for index in 0..120 {
        nas.push(Nas {
            id: format!("site-{index:03}"),
            enabled: index % 2 == 0,
            endpoints: vec![
                format!("127.1.{}.{}", index / 250, index % 250 + 1)
                    .parse()
                    .unwrap(),
            ],
        });
    }
    store.configure(&nas)?;
    store.0.execute_batch(
        "INSERT INTO users VALUES ('u1','alice','active');
         INSERT INTO devices VALUES ('d1','u1','active');
         INSERT INTO device_policies VALUES ('d1',20,1);",
    )?;
    let viewer_auth = OperatorAuth::Token(&viewer);

    let all = store
        .list_nas_policies_for_device_as(viewer_auth, "d1", 100)
        .unwrap();
    assert_eq!(all.entries.len(), 100);
    assert!(all.truncated);
    assert!(!all.entries.iter().any(|entry| entry.nas_id == "site-119"));
    let filtered = store
        .search_nas_policies_for_device_as(viewer_auth, "d1", Some("site-119"), 100)
        .unwrap();
    assert_eq!(filtered.entries.len(), 1);
    assert_eq!(filtered.entries[0].nas_id, "site-119");
    assert!(!filtered.entries[0].nas_enabled);
    assert!(!filtered.truncated);
    let prefix = store
        .search_nas_policies_for_device_as(viewer_auth, "d1", Some("site-11"), 100)
        .unwrap();
    assert_eq!(prefix.entries.len(), 10);
    // Literal matching: '_' is not a wildcard, and invalid filters are rejected.
    assert!(
        store
            .search_nas_policies_for_device_as(viewer_auth, "d1", Some("site_119"), 100)
            .unwrap()
            .entries
            .is_empty()
    );
    assert_eq!(
        store.search_nas_policies_for_device_as(viewer_auth, "d1", Some("bad nas"), 100),
        Err(PolicyError::Invalid)
    );
    assert_eq!(
        store.search_nas_policies_for_device_as(
            OperatorAuth::Token(&stranger),
            "d1",
            Some("bad nas"),
            100
        ),
        Err(PolicyError::Forbidden)
    );

    let history = |store: &Store, nas: Option<&str>| {
        store
            .nas_policy_history_for_device_as(viewer_auth, "d1", nas, 100)
            .unwrap()
            .into_iter()
            .map(|e: NasPolicyHistoryEntry| (e.nas_id, e.version, e.vlan, e.state))
            .collect::<Vec<_>>()
    };
    assert!(history(&store, None).is_empty());
    store
        .set_nas_policy(&admin, "site-119", "d1", 0, 120)
        .unwrap();
    store
        .set_nas_policy(&admin, "site-119", "d1", 1, 130)
        .unwrap();
    assert_eq!(
        history(&store, None),
        vec![
            ("site-119".to_owned(), 2, 130, Active),
            ("site-119".to_owned(), 1, 120, Superseded),
        ]
    );
    store.clear_nas_policy(&admin, "site-119", "d1", 2).unwrap();
    assert_eq!(
        history(&store, None),
        vec![
            ("site-119".to_owned(), 2, 130, Cleared),
            ("site-119".to_owned(), 1, 120, Superseded),
        ]
    );
    store
        .set_nas_policy(&admin, "site-119", "d1", 0, 150)
        .unwrap();
    store
        .set_nas_policy(&admin, "branch-b", "d1", 0, 220)
        .unwrap();
    assert_eq!(
        history(&store, None),
        vec![
            ("branch-b".to_owned(), 1, 220, Active),
            ("site-119".to_owned(), 3, 150, Active),
            ("site-119".to_owned(), 2, 130, Cleared),
            ("site-119".to_owned(), 1, 120, Superseded),
        ]
    );
    assert_eq!(history(&store, Some("branch")).len(), 1);
    assert_eq!(
        store.nas_policy_history_for_device_as(OperatorAuth::Token(&stranger), "d1", None, 10),
        Err(PolicyError::Forbidden)
    );
    assert_eq!(
        store.nas_policy_history_for_device_as(viewer_auth, "d1", None, 0),
        Err(PolicyError::Invalid)
    );
    // Reads never change the database.
    let before: i64 = store
        .0
        .query_row("SELECT COUNT(*) FROM audit_logs", [], |r| r.get(0))?;
    history(&store, None);
    let after: i64 = store
        .0
        .query_row("SELECT COUNT(*) FROM audit_logs", [], |r| r.get(0))?;
    assert_eq!(before, after);

    drop(store);
    let _ = std::fs::remove_file(&path);
    Ok(())
}

#[test]
fn nas_policy_history_pages_reach_revisions_older_than_the_newest_hundred() -> rusqlite::Result<()>
{
    use crate::{MAX_NAS_POLICY_HISTORY_OFFSET, NasPolicyHistoryState::*};
    use sha2::{Digest, Sha256};

    let path = std::env::temp_dir().join(format!(
        "radix-nas-policy-history-pages-{}.db",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let mut store = Store::open(&path)?;
    let admin = [0x11u8; 32];
    let viewer = [0x22u8; 32];
    let stranger = [0x33u8; 32];
    store.0.execute(
        "INSERT INTO local_operators VALUES ('admin',?1,'admin',1),('viewer',?2,'viewer',1)",
        params![&Sha256::digest(admin)[..], &Sha256::digest(viewer)[..]],
    )?;
    store.configure(&[
        Nas {
            id: "branch-a".to_owned(),
            enabled: true,
            endpoints: vec!["127.0.0.2".parse().unwrap()],
        },
        Nas {
            id: "branch-b".to_owned(),
            enabled: true,
            endpoints: vec!["::2".parse().unwrap()],
        },
    ])?;
    store.0.execute_batch(
        "INSERT INTO users VALUES ('u1','alice','active');
         INSERT INTO devices VALUES ('d1','u1','active');
         INSERT INTO device_policies VALUES ('d1',20,1);",
    )?;
    let viewer_auth = OperatorAuth::Token(&viewer);
    // 125 revisions across two NAS devices, the newest on branch-a.
    store
        .set_nas_policy(&admin, "branch-a", "d1", 0, 100)
        .unwrap();
    store
        .set_nas_policy(&admin, "branch-b", "d1", 0, 200)
        .unwrap();
    for version in 1..60 {
        store
            .set_nas_policy(
                &admin,
                "branch-b",
                "d1",
                version,
                200 + (version % 7) as u16,
            )
            .unwrap();
    }
    for version in 1..65 {
        store
            .set_nas_policy(
                &admin,
                "branch-a",
                "d1",
                version,
                100 + (version % 5) as u16,
            )
            .unwrap();
    }
    store
        .clear_nas_policy(&admin, "branch-b", "d1", 60)
        .unwrap();
    let total: i64 = store
        .0
        .query_row("SELECT COUNT(*) FROM nas_policy_history", [], |r| r.get(0))?;
    assert_eq!(total, 125);

    let page = |nas: Option<&str>, limit: u16, offset: u32| {
        store
            .nas_policy_history_page_for_device_as(viewer_auth, "d1", nas, limit, offset)
            .unwrap()
    };
    let first = page(None, 100, 0);
    assert_eq!(first.entries.len(), 100);
    assert_eq!(first.offset, 0);
    assert!(first.truncated);
    // Offset 0 keeps the existing unpaged result.
    assert_eq!(
        first.entries,
        store
            .nas_policy_history_for_device_as(viewer_auth, "d1", None, 100)
            .unwrap()
    );
    let second = page(None, 100, 100);
    assert_eq!(second.entries.len(), 25);
    assert_eq!(second.offset, 100);
    assert!(!second.truncated);
    let oldest = second.entries.last().unwrap();
    assert_eq!((oldest.nas_id.as_str(), oldest.version), ("branch-a", 1));
    // Pages are disjoint and ordered: together they list every revision once.
    let mut seen: Vec<_> = first
        .entries
        .iter()
        .chain(&second.entries)
        .map(|e| (e.nas_id.clone(), e.version))
        .collect();
    seen.sort();
    seen.dedup();
    assert_eq!(seen.len(), 125);
    // An offset beyond the end is an empty last page.
    let beyond = page(None, 100, 125);
    assert!(beyond.entries.is_empty() && !beyond.truncated);
    // Small pages report older revisions until the last one.
    let small = page(None, 50, 100);
    assert_eq!(small.entries.len(), 25);
    assert!(!small.truncated);
    let middle = page(None, 50, 50);
    assert_eq!(middle.entries.len(), 50);
    assert!(middle.truncated);
    assert_eq!(middle.entries, first.entries[50..].to_vec());

    // Filters apply before paging; the cleared newest branch-b revision keeps its state.
    let b_first = page(Some("branch-b"), 50, 0);
    assert_eq!(b_first.entries.len(), 50);
    assert!(b_first.truncated);
    assert_eq!(b_first.entries[0].state, Cleared);
    let b_second = page(Some("branch-b"), 50, 50);
    assert_eq!(b_second.entries.len(), 10);
    assert!(!b_second.truncated);
    assert!(b_second.entries.iter().all(|e| e.nas_id == "branch-b"));

    // Authorization precedes validation; offsets above the bound are invalid.
    assert_eq!(
        store.nas_policy_history_page_for_device_as(
            OperatorAuth::Token(&stranger),
            "d1",
            None,
            100,
            MAX_NAS_POLICY_HISTORY_OFFSET + 1
        ),
        Err(PolicyError::Forbidden)
    );
    assert_eq!(
        store.nas_policy_history_page_for_device_as(
            viewer_auth,
            "d1",
            None,
            100,
            MAX_NAS_POLICY_HISTORY_OFFSET + 1
        ),
        Err(PolicyError::Invalid)
    );
    assert!(
        store
            .nas_policy_history_page_for_device_as(
                viewer_auth,
                "d1",
                None,
                100,
                MAX_NAS_POLICY_HISTORY_OFFSET
            )
            .unwrap()
            .entries
            .is_empty()
    );
    // Paging never writes.
    let audits: i64 = store
        .0
        .query_row("SELECT COUNT(*) FROM audit_logs", [], |r| r.get(0))?;
    page(None, 100, 100);
    let after: i64 = store
        .0
        .query_row("SELECT COUNT(*) FROM audit_logs", [], |r| r.get(0))?;
    assert_eq!(audits, after);

    drop(store);
    let _ = std::fs::remove_file(&path);
    Ok(())
}

#[test]
fn v17_nas_policy_rollback_records_fresh_revisions_and_rolls_back_on_audit_failure()
-> rusqlite::Result<()> {
    use sha2::{Digest, Sha256};

    let path =
        std::env::temp_dir().join(format!("radix-v17-nas-rollback-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let mut store = Store::open(&path)?;
    let admin = [0x11u8; 32];
    let viewer = [0x22u8; 32];
    store.0.execute(
        "INSERT INTO local_operators VALUES ('admin',?1,'admin',1),('viewer',?2,'viewer',1)",
        params![&Sha256::digest(admin)[..], &Sha256::digest(viewer)[..]],
    )?;
    store.configure(&[
        Nas {
            id: "branch-a".to_owned(),
            enabled: true,
            endpoints: vec!["127.0.0.2".parse().unwrap()],
        },
        Nas {
            id: "branch-b".to_owned(),
            enabled: true,
            endpoints: vec!["::1".parse().unwrap()],
        },
    ])?;
    store.0.execute_batch(
        "INSERT INTO users VALUES ('u1','alice','active');
         INSERT INTO devices VALUES ('d1','u1','active');
         INSERT INTO certificates VALUES ('c1','ca',x'01','u1','d1',0,unixepoch()+3600);
         INSERT INTO certificate_fingerprints VALUES ('c1',zeroblob(32));
         INSERT INTO device_policies VALUES ('d1',20,1);",
    )?;
    let id = Identity {
        issuer_id: "ca",
        serial: &[1],
        fingerprint: &[0; 32],
    };
    let snap = |vlan, version| PolicySnapshot { vlan, version };
    let rollback = |store: &mut Store, token: &[u8; 32], nas: &str, expected, restore| {
        store.rollback_nas_policy(token, nas, "d1", expected, restore)
    };

    // Nothing recorded yet: there is no revision to restore.
    assert_eq!(
        rollback(&mut store, &admin, "branch-a", 0, 1),
        Err(PolicyError::Conflict)
    );
    // branch-a: 120 v1 -> 130 v2; branch-b keeps its own 220 v1.
    store
        .set_nas_policy(&admin, "branch-a", "d1", 0, 120)
        .unwrap();
    store
        .set_nas_policy(&admin, "branch-a", "d1", 1, 130)
        .unwrap();
    store
        .set_nas_policy(&admin, "branch-b", "d1", 0, 220)
        .unwrap();
    let before_v2 = store.policy_snapshot_for_nas("branch-a", &id)?.unwrap();
    let trace = EapTrace {
        nas_id: "branch-a",
        family: 6,
        identifier: 1,
        tls_version: Some("TLS1.3"),
        tls_group: Some("X25519MLKEM768"),
        mode: "preferred",
    };
    assert!(
        store
            .admit_checked_over(&trace, &id, "grant-v2", before_v2, Transport::Udp)?
            .is_ok()
    );
    assert!(store.grant_valid("branch-a", "grant-v2")?);

    // Permissions and input validation.
    assert_eq!(
        rollback(&mut store, &viewer, "branch-a", 2, 1),
        Err(PolicyError::Forbidden)
    );
    for (nas, expected, restore) in [
        ("bad nas", 2, 1),
        ("branch-a", -1, 1),
        ("branch-a", 2, 0),
        ("branch-a", 2, 2),
        ("branch-a", 2, 3),
    ] {
        assert_eq!(
            rollback(&mut store, &admin, nas, expected, restore),
            Err(PolicyError::Invalid),
            "{nas} {expected} {restore}"
        );
    }
    // Stale expected versions, unknown revisions and unknown targets conflict.
    assert_eq!(
        rollback(&mut store, &admin, "branch-a", 1, 1),
        Err(PolicyError::Conflict)
    );
    assert_eq!(
        rollback(&mut store, &admin, "branch-a", 0, 1),
        Err(PolicyError::Conflict)
    );
    assert_eq!(
        rollback(&mut store, &admin, "missing", 0, 1),
        Err(PolicyError::Conflict)
    );
    assert_eq!(
        store.rollback_nas_policy(&admin, "branch-a", "missing", 2, 1),
        Err(PolicyError::Conflict)
    );
    // branch-b never recorded revision 1 of branch-a? It has its own v1 only; v2 is unknown there.
    assert_eq!(
        rollback(&mut store, &admin, "branch-b", 1, 2),
        Err(PolicyError::Invalid)
    );

    // Audit failure rolls the whole rollback back.
    let history = |store: &Store| -> rusqlite::Result<Vec<(String, i64, u16)>> {
        store
            .0
            .prepare("SELECT nas_id,policy_version,vlan_id FROM nas_policy_history ORDER BY rowid")?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect()
    };
    let before = history(&store)?;
    store.0.execute_batch(
        "CREATE TEMP TRIGGER abort_nas_rollback_audit BEFORE INSERT ON audit_logs
         WHEN NEW.action='nas_policy_rolled_back'
         BEGIN SELECT RAISE(ABORT, 'audit full'); END;",
    )?;
    assert_eq!(
        rollback(&mut store, &admin, "branch-a", 2, 1),
        Err(PolicyError::Storage)
    );
    store
        .0
        .execute_batch("DROP TRIGGER abort_nas_rollback_audit")?;
    assert_eq!(history(&store)?, before);
    assert_eq!(
        store.nas_policy_for_device(&viewer, "branch-a", "d1"),
        Ok(Some(snap(130, 2)))
    );

    // Rolling back to revision 1 restores VLAN 120 under fresh revision 3.
    assert_eq!(
        rollback(&mut store, &admin, "branch-a", 2, 1),
        Ok(snap(120, 3))
    );
    assert!(!store.grant_valid("branch-a", "grant-v2")?);
    assert_eq!(
        store.policy_snapshot_for_nas("branch-a", &id)?,
        Ok(snap(120, 3))
    );
    assert_eq!(
        store.nas_policy_for_device(&viewer, "branch-b", "d1"),
        Ok(Some(snap(220, 1)))
    );
    let reason: String = store.0.query_row(
        "SELECT reason FROM audit_logs WHERE action='nas_policy_rolled_back'",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(reason, "version=3,restored_from=1,vlan=120");

    // After a clear, expected_version 0 re-creates the override from a cleared revision.
    store.clear_nas_policy(&admin, "branch-a", "d1", 3).unwrap();
    assert_eq!(
        rollback(&mut store, &admin, "branch-a", 3, 2),
        Err(PolicyError::Conflict)
    );
    assert_eq!(
        rollback(&mut store, &admin, "branch-a", 0, 9),
        Err(PolicyError::Conflict)
    );
    assert_eq!(
        rollback(&mut store, &admin, "branch-a", 0, 2),
        Ok(snap(130, 4))
    );
    let states: Vec<_> = store
        .nas_policy_history_for_device_as(OperatorAuth::Token(&viewer), "d1", Some("branch-a"), 10)
        .unwrap()
        .into_iter()
        .map(|h| (h.version, h.vlan, h.state.as_str(), h.active_version))
        .collect();
    assert_eq!(
        states,
        vec![
            (4, 130, "active", Some(4)),
            (3, 120, "cleared", Some(4)),
            (2, 130, "superseded", Some(4)),
            (1, 120, "superseded", Some(4)),
        ]
    );
    store.clear_nas_policy(&admin, "branch-a", "d1", 4).unwrap();
    let cleared = store
        .nas_policy_history_for_device_as(OperatorAuth::Token(&viewer), "d1", Some("branch-a"), 1)
        .unwrap();
    assert_eq!(cleared[0].active_version, None);

    drop(store);
    let _ = std::fs::remove_file(&path);
    Ok(())
}

#[test]
fn audit_search_pages_with_and_without_nas_scope() -> rusqlite::Result<()> {
    use sha2::{Digest, Sha256};

    let path = std::env::temp_dir().join(format!("radix-audit-paging-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let mut store = Store::open(&path)?;
    let admin = [0x61; 32];
    let viewer = [0x62; 32];
    let unknown = [0x63; 32];
    store.0.execute(
        "INSERT INTO local_operators VALUES ('adm',?1,'admin',1),('vw',?2,'viewer',1)",
        params![&Sha256::digest(admin)[..], &Sha256::digest(viewer)[..]],
    )?;
    store.configure(&[
        Nas {
            id: "branch-a".to_owned(),
            enabled: true,
            endpoints: vec!["127.0.0.2".parse().unwrap()],
        },
        Nas {
            id: "branch-b".to_owned(),
            enabled: true,
            endpoints: vec!["::1".parse().unwrap()],
        },
    ])?;
    store.0.execute_batch(
        "INSERT INTO users VALUES ('u1','alice','active');
         INSERT INTO devices VALUES ('d1','u1','active');
         INSERT INTO certificates VALUES ('c1','ca',x'01','u1','d1',0,unixepoch()+3600);
         INSERT INTO certificate_fingerprints VALUES ('c1',zeroblob(32));
         INSERT INTO device_policies VALUES ('d1',20,1);",
    )?;
    // Insert 110 matching traces alternating between branch-a (55) and branch-b (55)
    // sharing overlapping IPv4 192.168.10.5 and IPv6 2001:db8:10::5.
    let mut expected_all = Vec::new();
    let mut expected_a = Vec::new();
    for i in 1..=110_i64 {
        let nas = if i % 2 == 1 { "branch-a" } else { "branch-b" };
        let vlan = if nas == "branch-a" { 120_i64 } else { 220_i64 };
        let trace_id = i;
        let grant = format!("g-{i}");
        store.0.execute(
            "INSERT INTO auth_traces(id,created_at,nas_id,family,identifier,decision,eap,framed_count,tls_version,tls_group,mode,transport)
             VALUES (?1,?2,?3,4,1,'accept',1,0,'TLS1.3','X25519','preferred','udp')",
            rusqlite::params![trace_id, 1000 + i, nas],
        )?;
        store.0.execute(
            "INSERT INTO grants(id,nas_id,cert_id,trace_id,policy_version,vlan_id,issued_at)
             VALUES (?1,?2,'c1',?3,1,?4,1000)",
            rusqlite::params![grant, nas, trace_id.to_string(), vlan],
        )?;
        store.0.execute(
            "INSERT INTO session_addresses VALUES (?1,4,x'c0a80a05',32,'acct',100,100,NULL)",
            rusqlite::params![grant],
        )?;
        store.0.execute(
            "INSERT INTO session_addresses VALUES (?1,6,x'20010db8001000000000000000000005',128,'acct',100,100,NULL)",
            rusqlite::params![grant],
        )?;
        expected_all.push(trace_id);
        if nas == "branch-a" {
            expected_a.push(trace_id);
        }
    }
    expected_all.reverse();
    expected_a.reverse();

    for cidr in ["192.168.10.0/24", "2001:db8:10::/64"] {
        let filter: AuditFilter = cidr.parse().unwrap();
        let page1 = store
            .audit_search_for_nas_page(&admin, filter, None, 100, 0)
            .unwrap();
        let page2 = store
            .audit_search_for_nas_page(&viewer, filter, None, 100, 100)
            .unwrap();
        let past_end = store
            .viewer_audit_search_for_nas_page(&viewer, filter, None, 10, 110)
            .unwrap();
        let got: Vec<i64> = page1.into_iter().chain(page2).map(|e| e.trace_id).collect();
        assert_eq!(got, expected_all);
        assert!(past_end.is_empty());

        let scoped_p1 = store
            .viewer_audit_search_for_nas_page(&viewer, filter, Some("branch-a"), 30, 0)
            .unwrap();
        let scoped_p2 = store
            .viewer_audit_search_for_nas_page(&viewer, filter, Some("branch-a"), 30, 30)
            .unwrap();
        assert_eq!(scoped_p1.len(), 30);
        assert_eq!(scoped_p2.len(), 25);
        let got_a: Vec<i64> = scoped_p1
            .iter()
            .chain(scoped_p2.iter())
            .map(|e| e.trace_id)
            .collect();
        assert_eq!(got_a, expected_a);
        assert!(
            scoped_p1
                .iter()
                .chain(scoped_p2.iter())
                .all(|e| e.nas_id == "branch-a" && e.vlan == 120)
        );

        // Out-of-range offset and unauthorized roles fail cleanly.
        let too_far = crate::MAX_AUDIT_SEARCH_OFFSET + 1;
        assert_eq!(
            store.audit_search_for_nas_page(&admin, filter, None, 10, too_far),
            Err(AuditError::Invalid)
        );
        assert_eq!(
            store.viewer_audit_search_for_nas_page(&viewer, filter, Some("branch-a"), 10, too_far),
            Err(AuditError::Invalid)
        );
        assert_eq!(
            store.viewer_audit_search_for_nas_page(&admin, filter, None, 10, 0),
            Err(AuditError::Forbidden)
        );
        assert_eq!(
            store.audit_search_for_nas_page(&unknown, filter, None, 10, 0),
            Err(AuditError::Forbidden)
        );
        assert_eq!(
            store.viewer_audit_search_for_nas_page(&viewer, filter, Some("bad nas"), 10, 0),
            Err(AuditError::Invalid)
        );
    }

    drop(store);
    let _ = std::fs::remove_file(&path);
    Ok(())
}
