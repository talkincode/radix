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
        INSERT INTO grants VALUES ('g','n','c','t',1,10,5);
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
