//! Public extension surface for downstream editions (idempotent offboarding events
//! and paginated read-only compliance evidence snapshots).
use crate::{
    ConsoleError, EnforcementSummary, OperatorAuth, OperatorCapability, Store, UserKind,
    lifecycle::audit, operator_with_capability,
};
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExternalEventKind {
    DisableDevice,
    DisableUser,
}

impl ExternalEventKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DisableDevice => "disable_device",
            Self::DisableUser => "disable_user",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ExternalEventInput<'a> {
    pub source: &'a str,
    pub event_id: &'a str,
    pub sequence: i64,
    pub kind: ExternalEventKind,
    pub target_id: &'a str,
    pub reason: &'a str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExternalEventOutcome {
    pub duplicate: bool,
    pub applied_sequence: i64,
    pub revoked_certs: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvidenceCursor {
    pub after_id: i64,
    pub limit: u16,
}

#[derive(Clone, Debug, Default)]
pub struct EvidenceFilter<'a> {
    pub device_id: Option<&'a str>,
    pub since: Option<i64>,
    pub until: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceSnapshotItem {
    pub cursor_id: i64,
    pub device_id: String,
    pub cert_id: String,
    pub owner_kind: UserKind,
    pub owner_department: Option<String>,
    pub revoked_at: i64,
    pub reason: String,
    pub outbox_queued_at: Option<i64>,
    pub observations: EnforcementSummary,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceSnapshotPage {
    pub items: Vec<EvidenceSnapshotItem>,
    pub next_after_id: Option<i64>,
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

fn revoke_device_certs(
    tx: &Transaction<'_>,
    device_id: &str,
    actor: &str,
    reason: &str,
    now: i64,
) -> rusqlite::Result<u64> {
    tx.execute(
        "UPDATE devices SET status='disabled' WHERE id=?1 AND status='active'",
        params![device_id],
    )?;
    let mut stmt = tx.prepare(
        "SELECT c.id FROM certificates c
         WHERE c.device_id=?1
           AND NOT EXISTS (SELECT 1 FROM certificate_revocations r WHERE r.cert_id=c.id)",
    )?;
    let cert_ids: Vec<String> = stmt
        .query_map(params![device_id], |r| r.get(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    drop(stmt);
    let mut revoked = 0u64;
    for cert_id in cert_ids {
        tx.execute(
            "INSERT INTO certificate_revocations(cert_id,actor,reason,revoked_at)
             VALUES (?1,?2,?3,?4)",
            params![cert_id, actor, reason, now],
        )?;
        revoked += 1;
    }
    Ok(revoked)
}

impl Store {
    /// Apply an idempotent, monotonically ordered external disable/offboarding
    /// event inside a single IMMEDIATE transaction. Replays return `duplicate = true`.
    /// Older sequence numbers are rejected without ever re-enabling access.
    pub fn apply_external_event_as<'a>(
        &mut self,
        auth: impl Into<OperatorAuth<'a>>,
        input: &ExternalEventInput<'_>,
    ) -> Result<ExternalEventOutcome, ConsoleError> {
        let source = valid_text(input.source, 128)?;
        let event_id = valid_text(input.event_id, 128)?;
        let target_id = valid_text(input.target_id, 128)?;
        let reason = valid_text(input.reason, 256)?;
        if input.sequence <= 0 {
            return Err(ConsoleError::Invalid);
        }

        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let actor = operator_with_capability(&tx, auth.into(), OperatorCapability::RevokeDevice)?
            .ok_or(ConsoleError::Forbidden)?;

        if let Some((existing_seq, existing_revoked)) = tx
            .query_row(
                "SELECT sequence, revoked_certs FROM external_events
                 WHERE source=?1 AND event_id=?2",
                params![source, event_id],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
            )
            .optional()?
        {
            return Ok(ExternalEventOutcome {
                duplicate: true,
                applied_sequence: existing_seq,
                revoked_certs: existing_revoked as u64,
            });
        }

        let max_seq: Option<i64> = tx.query_row(
            "SELECT max(sequence) FROM external_events WHERE source=?1 AND target_id=?2",
            params![source, target_id],
            |r| r.get(0),
        )?;
        if max_seq.is_some_and(|seen| input.sequence <= seen) {
            return Err(ConsoleError::Conflict);
        }

        let now: i64 = tx.query_row("SELECT unixepoch()", [], |r| r.get(0))?;
        let revoked_certs = match input.kind {
            ExternalEventKind::DisableDevice => {
                let exists: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM devices WHERE id=?1)",
                    params![target_id],
                    |r| r.get(0),
                )?;
                if !exists {
                    return Err(ConsoleError::Conflict);
                }
                revoke_device_certs(&tx, target_id, &actor, reason, now)?
            }
            ExternalEventKind::DisableUser => {
                let exists: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM users WHERE id=?1)",
                    params![target_id],
                    |r| r.get(0),
                )?;
                if !exists {
                    return Err(ConsoleError::Conflict);
                }
                tx.execute(
                    "UPDATE users SET status='disabled' WHERE id=?1 AND status='active'",
                    params![target_id],
                )?;
                let mut stmt = tx.prepare("SELECT id FROM devices WHERE user_id=?1 ORDER BY id")?;
                let device_ids: Vec<String> = stmt
                    .query_map(params![target_id], |r| r.get(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                drop(stmt);
                let mut total = 0u64;
                for dev_id in device_ids {
                    total += revoke_device_certs(&tx, &dev_id, &actor, reason, now)?;
                }
                total
            }
        };

        tx.execute(
            "INSERT INTO external_events(source,event_id,sequence,action,target_id,actor,reason,revoked_certs,applied_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![
                source,
                event_id,
                input.sequence,
                input.kind.as_str(),
                target_id,
                actor,
                reason,
                revoked_certs as i64,
                now,
            ],
        )?;
        let audit_reason = format!(
            "source={source} seq={} revoked={revoked_certs}",
            input.sequence
        );
        audit(
            &tx,
            &actor,
            "external_event_applied",
            target_id,
            &audit_reason,
        )?;
        tx.commit()?;

        Ok(ExternalEventOutcome {
            duplicate: false,
            applied_sequence: input.sequence,
            revoked_certs,
        })
    }

    /// Paginated read-only revocation and enforcement evidence snapshot cursor
    /// for compliance reporting. Unobserved dimensions remain `None` (`unknown`).
    pub fn evidence_snapshot<'a>(
        &self,
        auth: impl Into<OperatorAuth<'a>>,
        filter: &EvidenceFilter<'_>,
        cursor: EvidenceCursor,
    ) -> Result<EvidenceSnapshotPage, ConsoleError> {
        if cursor.after_id < 0 || !(1..=500).contains(&cursor.limit) {
            return Err(ConsoleError::Invalid);
        }
        let device_id = filter.device_id.map(|d| valid_text(d, 128)).transpose()?;
        if let (Some(since), Some(until)) = (filter.since, filter.until)
            && since > until
        {
            return Err(ConsoleError::Invalid);
        }

        let tx = self.0.unchecked_transaction()?;
        operator_with_capability(&tx, auth.into(), OperatorCapability::Audit)?
            .ok_or(ConsoleError::Forbidden)?;

        let fetch = i64::from(cursor.limit) + 1;
        let mut stmt = tx.prepare(
            "SELECT r.rowid, c.device_id, r.cert_id, r.revoked_at, r.reason, o.queued_at,
                    coalesce(up.user_kind,'employee'), up.department
             FROM certificate_revocations r
             JOIN certificates c ON c.id=r.cert_id
             LEFT JOIN user_profiles up ON up.user_id=c.user_id
             LEFT JOIN revocation_outbox o ON o.cert_id=r.cert_id
             WHERE r.rowid > ?1
               AND (?2 IS NULL OR c.device_id=?2)
               AND (?3 IS NULL OR r.revoked_at>=?3)
               AND (?4 IS NULL OR r.revoked_at<=?4)
             ORDER BY r.rowid ASC
             LIMIT ?5",
        )?;
        struct EvidenceRow {
            rowid: i64,
            device_id: String,
            cert_id: String,
            revoked_at: i64,
            reason: String,
            outbox_queued_at: Option<i64>,
            owner_kind_str: String,
            owner_department: Option<String>,
        }
        let rows: Vec<EvidenceRow> = stmt
            .query_map(
                params![
                    cursor.after_id,
                    device_id,
                    filter.since,
                    filter.until,
                    fetch
                ],
                |r| {
                    Ok(EvidenceRow {
                        rowid: r.get(0)?,
                        device_id: r.get(1)?,
                        cert_id: r.get(2)?,
                        revoked_at: r.get(3)?,
                        reason: r.get(4)?,
                        outbox_queued_at: r.get(5)?,
                        owner_kind_str: r.get(6)?,
                        owner_department: r.get(7)?,
                    })
                },
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(stmt);

        let has_next = rows.len() > usize::from(cursor.limit);
        let mut items = Vec::with_capacity(rows.len().min(usize::from(cursor.limit)));
        for row in rows.into_iter().take(usize::from(cursor.limit)) {
            let owner_kind = UserKind::parse(&row.owner_kind_str).ok_or(ConsoleError::Storage)?;
            let observations = crate::enforcement_obs::latest_for_device(&tx, &row.device_id)?;
            items.push(EvidenceSnapshotItem {
                cursor_id: row.rowid,
                device_id: row.device_id,
                cert_id: row.cert_id,
                owner_kind,
                owner_department: row.owner_department,
                revoked_at: row.revoked_at,
                reason: row.reason,
                outbox_queued_at: row.outbox_queued_at,
                observations,
            });
        }
        let next_after_id = has_next
            .then(|| items.last().map(|item| item.cursor_id))
            .flatten();
        Ok(EvidenceSnapshotPage {
            items,
            next_after_id,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ConsoleRole;

    #[test]
    fn external_events_are_idempotent_ordered_authorized_and_atomic() {
        let dir = std::env::temp_dir().join(format!("radix-ext-{}", std::process::id()));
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
                "INSERT INTO certificates VALUES ('c1','ca',X'01','alice','dev-a',{},{}),
                                                  ('c2','ca',X'02','alice','dev-b',{},{});
                 INSERT INTO certificate_fingerprints VALUES ('c1',randomblob(32)),('c2',randomblob(32));",
                now - 1000,
                now + 1000,
                now - 1000,
                now + 1000,
            ))
            .unwrap();

        let evt = ExternalEventInput {
            source: "scim-idp",
            event_id: "evt-1",
            sequence: 5,
            kind: ExternalEventKind::DisableUser,
            target_id: "alice",
            reason: "offboarded",
        };
        // Viewer denied.
        assert_eq!(
            store.apply_external_event_as(OperatorAuth::Token(&viewer), &evt),
            Err(ConsoleError::Forbidden)
        );
        // Audit failure rolls back both revocations and external_events row.
        store
            .0
            .execute_batch(
                "CREATE TRIGGER fail_ext_audit BEFORE INSERT ON audit_logs
                 WHEN NEW.action='external_event_applied'
                 BEGIN SELECT RAISE(ABORT, 'audit failure'); END;",
            )
            .unwrap();
        assert!(
            store
                .apply_external_event_as(OperatorAuth::Token(&admin), &evt)
                .is_err()
        );
        assert_eq!(
            store
                .0
                .query_row("SELECT count(*) FROM certificate_revocations", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
        store.0.execute("DROP TRIGGER fail_ext_audit", []).unwrap();

        // First application revokes both devices' certs atomically.
        let out = store
            .apply_external_event_as(OperatorAuth::Token(&admin), &evt)
            .unwrap();
        assert_eq!(
            out,
            ExternalEventOutcome {
                duplicate: false,
                applied_sequence: 5,
                revoked_certs: 2,
            }
        );
        // Replay is strictly idempotent.
        let replay = store
            .apply_external_event_as(OperatorAuth::Token(&admin), &evt)
            .unwrap();
        assert!(replay.duplicate);
        assert_eq!(replay.applied_sequence, 5);
        // Older sequence rejected without mutating state.
        assert_eq!(
            store.apply_external_event_as(
                OperatorAuth::Token(&admin),
                &ExternalEventInput {
                    event_id: "evt-old",
                    sequence: 4,
                    ..evt
                }
            ),
            Err(ConsoleError::Conflict)
        );

        // Append-only triggers block mutation/deletion.
        assert!(
            store
                .0
                .execute(
                    "UPDATE external_events SET sequence=99 WHERE source='scim-idp'",
                    []
                )
                .is_err()
        );
        assert!(
            store
                .0
                .execute("DELETE FROM external_events WHERE source='scim-idp'", [])
                .is_err()
        );

        // Paginated read-only evidence snapshot works for viewer and preserves unknowns.
        let page1 = store
            .evidence_snapshot(
                OperatorAuth::Token(&viewer),
                &EvidenceFilter::default(),
                EvidenceCursor {
                    after_id: 0,
                    limit: 1,
                },
            )
            .unwrap();
        assert_eq!(page1.items.len(), 1);
        assert!(page1.next_after_id.is_some());
        assert!(page1.items[0].observations.endpoint_ipv4_probe.is_none());
        assert!(page1.items[0].observations.endpoint_ipv6_probe.is_none());

        let page2 = store
            .evidence_snapshot(
                OperatorAuth::Token(&viewer),
                &EvidenceFilter::default(),
                EvidenceCursor {
                    after_id: page1.next_after_id.unwrap(),
                    limit: 1,
                },
            )
            .unwrap();
        assert_eq!(page2.items.len(), 1);
        assert!(page2.next_after_id.is_none());

        // Disabled/unknown token denied.
        assert_eq!(
            store.evidence_snapshot(
                OperatorAuth::Token(&[0x99; 32]),
                &EvidenceFilter::default(),
                EvidenceCursor {
                    after_id: 0,
                    limit: 10,
                },
            ),
            Err(ConsoleError::Forbidden)
        );

        // Managed operator with Diagnostics only (no Audit bit) is denied evidence_snapshot,
        // while a dedicated Audit-only operator is allowed.
        use sha2::Digest;
        store
            .0
            .execute(
                "INSERT INTO local_operators(id,token_hash,role,enabled) VALUES('browser/diag-only',?1,'viewer',1)",
                params![&sha2::Sha256::digest([0x51u8; 32])[..]],
            )
            .unwrap();
        store
            .0
            .execute(
                "INSERT INTO browser_operators(operator_id,username,password_hash,user_handle,revision,must_change_password,access_level,capabilities)
                 VALUES('browser/diag-only','diag-only','$argon2id$v=19$m=1,t=1,p=1$dummy',?1,1,0,'viewer',?2)",
                params![&[0x11u8; 16][..], OperatorCapability::Diagnostics as u8],
            )
            .unwrap();
        store
            .0
            .execute(
                "INSERT INTO local_operators(id,token_hash,role,enabled) VALUES('browser/auditor',?1,'viewer',1)",
                params![&sha2::Sha256::digest([0x52u8; 32])[..]],
            )
            .unwrap();
        store
            .0
            .execute(
                "INSERT INTO browser_operators(operator_id,username,password_hash,user_handle,revision,must_change_password,access_level,capabilities)
                 VALUES('browser/auditor','auditor','$argon2id$v=19$m=1,t=1,p=1$dummy',?1,1,0,'viewer',?2)",
                params![&[0x22u8; 16][..], OperatorCapability::Audit as u8],
            )
            .unwrap();

        assert_eq!(
            store.evidence_snapshot(
                OperatorAuth::Browser {
                    id: "browser/diag-only",
                    revision: 1,
                },
                &EvidenceFilter::default(),
                EvidenceCursor {
                    after_id: 0,
                    limit: 10,
                },
            ),
            Err(ConsoleError::Forbidden)
        );
        let audit_page = store
            .evidence_snapshot(
                OperatorAuth::Browser {
                    id: "browser/auditor",
                    revision: 1,
                },
                &EvidenceFilter::default(),
                EvidenceCursor {
                    after_id: 0,
                    limit: 10,
                },
            )
            .unwrap();
        assert_eq!(audit_page.items.len(), 2);

        let _ = std::fs::remove_dir_all(dir);
    }
}
